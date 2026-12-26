// Package relay checks the name a sandbox presents (TLS SNI or HTTP Host)
// on its allowed TCP connections, and carries them on. The sandbox connects
// to the real destination; the host firewall applies the sandbox policy and
// then REDIRECTs the connection to this relay, one per sandbox on
// 10.200.k.1. The relay recovers the original destination, checks the name
// against the allowlist, and then
//   - with an upstream HTTP proxy, tunnels the connection through it, asking
//     for the name (or the DNS-learned name, or the address);
//   - without one (the SNI check), dials the original destination itself.
//
// The proxy only ever receives targets that are allowlisted names or
// addresses inside the policy's allow_cidrs (or addresses the firewall
// already admitted), so the sandbox cannot use it to reach anything else.
package relay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anvanster/sandwall/internal/dnsproxy"
	"github.com/anvanster/sandwall/internal/flowlog"
	"github.com/anvanster/sandwall/internal/nft"
)

// Deny reasons the relay logs, in addition to nft.ReasonConnLimit.
const (
	ReasonSNIMismatch    = "sni_mismatch"
	ReasonHostMismatch   = "host_mismatch"
	ReasonBadClientHello = "bad_client_hello"
	// ReasonNoName: a connection that has to name an allowlisted site and
	// names none: TLS without SNI, or neither TLS nor HTTP.
	ReasonNoName = "no_name"
	// ReasonBadRequest: an HTTP request that cannot be read, or whose head
	// is too large.
	ReasonBadRequest   = "bad_request"
	ReasonProxyRefused = "proxy_refused"
	ReasonProxyError   = "proxy_error"
	// ReasonDialError: without an upstream proxy, the original destination
	// did not accept the relay's connection.
	ReasonDialError = "dial_error"
	// ReasonSyntheticUnmapped: a connection to a synthetic DNS address that
	// maps to no name (the mapping expired, or the daemon restarted) and that
	// carries no allowlisted SNI or Host. The address itself means nothing
	// to the proxy, so it is never used as a target.
	ReasonSyntheticUnmapped = "synthetic_unmapped"
)

// nameMismatch is decide's verdict for a name that is not allowlisted; the
// caller logs it as sni_mismatch or host_mismatch.
const nameMismatch = "name_mismatch"

// Results counted per relay decision.
const (
	ResultOK      = "ok"
	ResultDenied  = "denied"
	ResultRefused = "refused"
	ResultError   = "error"
)

const (
	// peekTimeout is how long the relay waits for the client to speak
	// first before it connects onward, on ports where the server may be the
	// one to start (SMTP, ...). See mustName for the others.
	peekTimeout  = time.Second
	helloTimeout = 10 * time.Second
)

// Settings are the policy-derived knobs that hot reload can change.
type Settings struct {
	AllowDomains []string // normalized patterns
	AllowCIDRs   []netip.Prefix
	MaxConns     int
}

// Config identifies the sandbox a relay serves.
type Config struct {
	SandboxID string
	Listen    netip.AddrPort
	// Upstream is the HTTP proxy to carry connections through; nil dials
	// the original destination directly.
	Upstream *Upstream
	// Domain returns the allowlisted name the sandbox last resolved to an
	// address, or "".
	Domain func(netip.Addr) string
	// Synthetic is the synthetic DNS pool, if that mode is on: addresses in
	// it stand for names and are only ever forwarded by name.
	Synthetic netip.Prefix
	Sink      *flowlog.Sink
	// Count is notified once per decision. reason is set for denials.
	Count func(sandboxID, result, reason string)
	Log   *slog.Logger
	// OrigDst overrides SO_ORIGINAL_DST, for tests.
	OrigDst func(*net.TCPConn) (netip.AddrPort, error)
}

// Relay is the upstream-proxy relay for one sandbox.
type Relay struct {
	cfg Config

	mu       sync.RWMutex
	allow    *dnsproxy.Allowlist
	cidrs    []netip.Prefix
	maxConns int

	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	connMu      sync.Mutex
	conns       map[*net.TCPConn]struct{}
	quarantined bool
}

// New creates a stopped relay.
func New(cfg Config, s Settings) *Relay {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.OrigDst == nil {
		cfg.OrigDst = originalDst
	}
	if cfg.Domain == nil {
		cfg.Domain = func(netip.Addr) string { return "" }
	}
	r := &Relay{cfg: cfg, conns: map[*net.TCPConn]struct{}{}}
	r.Reload(s)
	return r
}

// Reload swaps in new settings. Open connections are kept, as forwarded
// flows are on a policy reload; later HTTP requests on a kept-alive
// connection are checked against the new allowlist.
func (r *Relay) Reload(s Settings) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.allow = dnsproxy.NewAllowlist(s.AllowDomains)
	r.cidrs = append([]netip.Prefix(nil), s.AllowCIDRs...)
	r.maxConns = max(s.MaxConns, 1)
}

// SetQuarantined closes every relayed connection and refuses new ones
// (true), or accepts connections again (false).
func (r *Relay) SetQuarantined(q bool) {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	r.quarantined = q
	if q {
		for c := range r.conns {
			reset(c)
		}
	}
}

// Start binds the listener on the sandbox's host-side address.
func (r *Relay) Start() error {
	ln, err := net.Listen("tcp4", r.cfg.Listen.String())
	if err != nil {
		return fmt.Errorf("relay listen %s: %w", r.cfg.Listen, err)
	}
	r.ln = ln
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.wg.Add(1)
	go r.acceptLoop()
	return nil
}

// Addr returns the bound listener address.
func (r *Relay) Addr() net.Addr { return r.ln.Addr() }

// Stop closes the listener and every relayed connection.
func (r *Relay) Stop() {
	if r.ln == nil {
		return
	}
	r.cancel()
	_ = r.ln.Close()
	r.connMu.Lock()
	for c := range r.conns {
		_ = c.Close()
	}
	r.connMu.Unlock()
	r.wg.Wait()
}

func (r *Relay) acceptLoop() {
	defer r.wg.Done()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			r.cfg.Log.Warn("relay accept", "sandbox", r.cfg.SandboxID, "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		tc := c.(*net.TCPConn)
		if !r.track(tc) {
			reset(tc)
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer r.untrack(tc)
			r.serve(tc)
		}()
	}
}

// track registers a connection, refusing it above max_conns. The firewall
// already enforces max_conns on the sandbox leg; this is a second bound.
func (r *Relay) track(c *net.TCPConn) bool {
	r.mu.RLock()
	limit := r.maxConns
	r.mu.RUnlock()
	r.connMu.Lock()
	defer r.connMu.Unlock()
	if r.quarantined {
		return false
	}
	if len(r.conns) >= limit {
		ev := r.baseEvent(c, netip.AddrPort{})
		r.deny(ev, nft.ReasonConnLimit)
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *Relay) untrack(c *net.TCPConn) {
	r.connMu.Lock()
	delete(r.conns, c)
	r.connMu.Unlock()
	_ = c.Close()
}

func (r *Relay) serve(c *net.TCPConn) {
	dst, err := r.cfg.OrigDst(c)
	if err != nil {
		r.cfg.Log.Warn("relay: no original destination", "sandbox", r.cfg.SandboxID, "err", err)
		reset(c)
		return
	}
	ev := r.baseEvent(c, dst)
	hc := newHeadConn(c)
	br := bufio.NewReader(hc)

	// Without a name, all that is known is that the address belongs to an
	// allowlisted site, and other sites may share it.
	named := !r.allowedByAddress(dst.Addr())
	strict := named && r.mustName(dst.Port())
	wait := peekTimeout
	if strict {
		wait = idleTimeout
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	_, err = br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if isTimeout(err) {
		if !strict {
			// The client waits for the server to speak first. What it says
			// after that is still looked at.
			r.tunnel(c, br, nil, dst, "", ev, named)
		}
		return
	}
	if err != nil {
		return // closed before sending anything
	}
	what, err := readOpening(c, br)
	if err != nil {
		return
	}
	switch what {
	case openingTLS:
		sni, hello, reason := r.readName(c, br, named)
		ev.SNI = sni
		if reason != "" {
			r.deny(ev, reason)
			reset(c)
			return
		}
		r.tunnel(c, br, hello, dst, sni, ev, false)
	case openingHTTP:
		r.serveHTTP(c, hc, br, dst, ev, named)
	default:
		if (strict && what != openingSSH) || (named && what == openingHTTP2) {
			r.deny(ev, ReasonNoName)
			reset(c)
			return
		}
		r.tunnel(c, br, nil, dst, "", ev, false)
	}
}

// mustName reports whether a connection to port has to name an allowlisted
// site before anything is sent onward. That holds for the SNI check ports,
// which are for TLS and HTTP, and there the relay without a proxy gets
// nothing else. With a proxy it gets every port, and on the others the
// server may be the one to speak first.
func (r *Relay) mustName(port uint16) bool {
	return r.cfg.Upstream == nil || port == 80 || port == 443
}

// allowedByAddress reports whether the policy allows dst itself, whatever
// name a connection to it carries.
func (r *Relay) allowedByAddress(dst netip.Addr) bool {
	if r.cfg.Synthetic.IsValid() && r.cfg.Synthetic.Contains(dst) {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.ContainsFunc(r.cidrs, func(p netip.Prefix) bool { return p.Contains(dst) })
}

// readName reads the TLS ClientHello. reason is why it is refused, or "".
func (r *Relay) readName(c *net.TCPConn, br *bufio.Reader, named bool) (sni string, hello []byte, reason string) {
	_ = c.SetReadDeadline(time.Now().Add(helloTimeout))
	sni, hello, err := readClientHello(br)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return "", nil, ReasonBadClientHello
	}
	if _, err := netip.ParseAddr(sni); named && (sni == "" || err == nil) {
		return sni, nil, ReasonNoName
	}
	return sni, hello, ""
}

// checkLate looks at the first bytes of a client that let the server speak
// first, and reports whether they may go on. TLS has to name an allowlisted
// site like any other. An HTTP request can no longer be checked one by one
// here, so it is refused; the client's next try speaks at once.
func (r *Relay) checkLate(c *net.TCPConn, br *bufio.Reader, up io.Writer, dst netip.AddrPort, ev flowlog.Event) bool {
	if _, err := br.Peek(1); err != nil {
		return true // nothing to check, and the copy sees the same
	}
	what, err := readOpening(c, br)
	if err != nil {
		return false
	}
	switch what {
	case openingTLS:
		sni, hello, reason := r.readName(c, br, true)
		if reason == "" {
			if _, reason = r.decide(dst.Addr(), sni); reason == nameMismatch {
				reason = ReasonSNIMismatch
			}
		}
		if reason != "" {
			ev.SNI = sni
			r.deny(ev, reason)
			return false
		}
		_, err := up.Write(hello)
		return err == nil
	case openingHTTP, openingHTTP2:
		r.deny(ev, ReasonNoName)
		return false
	}
	return true
}

// decide picks the proxy target host for a connection to dst. name is the
// TLS SNI or HTTP Host, or "" when the client sent neither. reason is ""
// when the connection may go ahead.
//   - An allowlisted name is used as is: the proxy resolves it.
//   - A name that is not allowlisted is refused (nameMismatch), unless dst
//     is inside allow_cidrs; then the address itself is the target, as the
//     policy allows that address whatever name the client presents.
//   - An IP literal means the address itself.
//   - Without a name, the name the sandbox resolved to dst is used, else the
//     address (the firewall already admitted it).
//   - A synthetic DNS address is only ever a stand-in for its name: an IP
//     literal falls back to its mapping, and without an allowlisted name or
//     a live mapping it is refused.
func (r *Relay) decide(dst netip.Addr, name string) (host, reason string) {
	r.mu.RLock()
	allow, cidrs := r.allow, r.cidrs
	r.mu.RUnlock()
	synthetic := r.cfg.Synthetic.IsValid() && r.cfg.Synthetic.Contains(dst)
	inCIDRs := false
	for _, p := range cidrs {
		if p.Contains(dst) {
			inCIDRs = true
			break
		}
	}
	if _, err := netip.ParseAddr(name); err == nil {
		// An IP literal as Host or SNI: only the address matters, unless it
		// is a synthetic one, which only its mapped name gives meaning to.
		if !synthetic {
			return dst.String(), ""
		}
		name = ""
	} else if name != "" {
		if isHostname(name) && allow.Allows(name) {
			return strings.ToLower(strings.TrimSuffix(name, ".")), ""
		}
		if inCIDRs && !synthetic {
			return dst.String(), ""
		}
		return "", nameMismatch
	}
	if d := r.cfg.Domain(dst); d != "" && allow.Allows(d) {
		return d, ""
	}
	if synthetic {
		return "", ReasonSyntheticUnmapped
	}
	return dst.String(), ""
}

// tunnel carries a connection through a CONNECT tunnel. prefix holds bytes
// already consumed from the client (the ClientHello). late means that the
// client has said nothing yet, and that its first bytes are to be checked.
func (r *Relay) tunnel(c *net.TCPConn, br *bufio.Reader, prefix []byte, dst netip.AddrPort, name string, ev flowlog.Event, late bool) {
	first := ev
	host, reason := r.decide(dst.Addr(), name)
	if reason != "" {
		if reason == nameMismatch {
			reason = ReasonSNIMismatch
		}
		r.deny(ev, reason)
		reset(c)
		return
	}
	var (
		up     net.Conn
		upR    io.Reader
		status int
		err    error
	)
	start := time.Now()
	if r.cfg.Upstream == nil {
		ev.Target = dst.String()
		up, err = r.dialDirect(dst)
		upR = up
	} else {
		ev.Target = net.JoinHostPort(host, strconv.Itoa(int(dst.Port())))
		var br *bufio.Reader
		up, br, status, err = r.cfg.Upstream.Connect(r.ctx, ev.Target)
		upR = br
	}
	ev.ConnectMS = time.Since(start).Milliseconds()
	ev.ProxyStatus = status
	if err != nil {
		r.upstreamFailed(ev, status, err)
		reset(c)
		return
	}
	defer up.Close()
	defer context.AfterFunc(r.ctx, func() { up.Close() })()
	if len(prefix) > 0 {
		if _, err := up.Write(prefix); err != nil {
			reset(c)
			return
		}
	}
	r.allowed(ev)
	var check func() bool
	if late {
		check = func() bool { return r.checkLate(c, br, up, dst, first) }
	}
	splice(c, br, up.(*net.TCPConn), upR, check)
}

// dialDirect connects to the original destination from the host. The
// firewall already admitted dst for this sandbox.
func (r *Relay) dialDirect(dst netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: dialTimeout}
	return d.DialContext(r.ctx, "tcp4", dst.String())
}

// serveHTTP forwards plain HTTP/1.x requests, checking the Host of every
// request: to the proxy in absolute form (proxies commonly allow CONNECT
// only to port 443, so plain HTTP is not tunnelled), or without a proxy to
// the original destination as they came.
func (r *Relay) serveHTTP(c *net.TCPConn, hc *headConn, br *bufio.Reader, dst netip.AddrPort, base flowlog.Event, named bool) {
	var (
		up   net.Conn
		upHC *headConn
		upBr *bufio.Reader
	)
	defer func() {
		if up != nil {
			up.Close()
		}
	}()
	for {
		if _, err := br.Peek(1); err != nil {
			return // idle until the client closed it
		}
		req, err := readRequest(hc, br)
		if err != nil {
			if !gone(err) {
				r.deny(base, ReasonBadRequest)
				writeStatus(c, http.StatusBadRequest)
			}
			return
		}
		ev := base
		ev.HTTPHost = req.Host
		if req.Method == "PRI" && named {
			// HTTP/2 without TLS after an HTTP/1 request; see openingHTTP2.
			r.deny(ev, ReasonNoName)
			reset(c)
			return
		}
		if req.Method == http.MethodConnect {
			r.deny(ev, ReasonHostMismatch)
			writeStatus(c, http.StatusMethodNotAllowed)
			return
		}
		host, reason := r.decide(dst.Addr(), hostOnly(req.Host))
		if reason != "" {
			if reason == nameMismatch {
				reason = ReasonHostMismatch
			}
			r.deny(ev, reason)
			writeStatus(c, http.StatusForbidden)
			return
		}
		direct := r.cfg.Upstream == nil
		ev.Target = host
		if direct {
			ev.Target = dst.String()
		} else if dst.Port() != 80 {
			ev.Target = net.JoinHostPort(host, strconv.Itoa(int(dst.Port())))
		}
		start := time.Now()
		if up == nil {
			if direct {
				up, err = r.dialDirect(dst)
			} else {
				up, err = r.cfg.Upstream.Dial(r.ctx)
			}
			if err != nil {
				r.upstreamFailed(ev, 0, err)
				writeStatus(c, http.StatusBadGateway)
				return
			}
			upHC = newHeadConn(up)
			upBr = bufio.NewReader(upHC)
			defer context.AfterFunc(r.ctx, func() { up.Close() })()
		}
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		if named && strings.Contains(strings.ToLower(strings.Join(req.Header.Values("Upgrade"), ",")), "h2c") {
			// As with PRI: what follows such an upgrade cannot be checked.
			// Without the offer the server answers in HTTP/1.1.
			for _, h := range []string{"Upgrade", "HTTP2-Settings", "Connection"} {
				req.Header.Del(h)
			}
		}
		if direct {
			err = req.Write(up)
		} else {
			// WriteProxy builds the absolute-form request line from req.Host,
			// so it must be the decided target too: otherwise an IP-literal
			// Host (accepted as "the address") would send the proxy to any
			// address, and a synthetic one to a meaningless pool address.
			req.URL.Scheme, req.URL.Host, req.Host = "http", ev.Target, ev.Target
			if a := r.cfg.Upstream.auth; a != "" {
				req.Header.Set("Proxy-Authorization", a)
			}
			err = req.WriteProxy(up)
		}
		if err != nil {
			r.upstreamFailed(ev, 0, err)
			return
		}
		resp, err := readFinalResponse(upHC, upBr, req, c)
		if err != nil {
			r.upstreamFailed(ev, 0, err)
			writeStatus(c, http.StatusBadGateway)
			return
		}
		if !direct {
			ev.ProxyStatus = resp.StatusCode
		}
		ev.ConnectMS = time.Since(start).Milliseconds()
		r.allowed(ev)
		if resp.StatusCode == http.StatusSwitchingProtocols {
			if err := resp.Write(c); err != nil {
				return
			}
			splice(c, br, up.(*net.TCPConn), upBr, nil)
			return
		}
		werr := resp.Write(c)
		resp.Body.Close()
		if werr != nil || resp.Close || req.Close {
			return
		}
	}
}

// readFinalResponse reads the response to req, passing interim 1xx
// responses other than 101 straight to the client.
func readFinalResponse(h *headConn, br *bufio.Reader, req *http.Request, client io.Writer) (*http.Response, error) {
	for {
		h.limit(maxResponseHead)
		resp, err := http.ReadResponse(br, req)
		h.unlimited()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, nil
		}
		if err := resp.Write(client); err != nil {
			return nil, err
		}
	}
}

func (r *Relay) baseEvent(c *net.TCPConn, dst netip.AddrPort) flowlog.Event {
	ev := flowlog.Event{Type: flowlog.TypeRelay, SandboxID: r.cfg.SandboxID, Proto: "tcp"}
	if src, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		ev.SrcPort = uint16(src.Port)
	}
	if dst.IsValid() {
		ev.DstIP, ev.DstPort = dst.Addr().String(), dst.Port()
		ev.DstDomain = r.cfg.Domain(dst.Addr())
	}
	return ev
}

func (r *Relay) allowed(ev flowlog.Event) {
	ev.Verdict = "allow"
	r.cfg.Sink.Write(ev)
	r.count(ResultOK, "")
}

func (r *Relay) deny(ev flowlog.Event, reason string) {
	ev.Verdict, ev.Reason = "deny", reason
	r.cfg.Sink.Write(ev)
	r.count(ResultDenied, reason)
}

func (r *Relay) upstreamFailed(ev flowlog.Event, status int, err error) {
	reason, result := ReasonProxyError, ResultError
	switch {
	case r.cfg.Upstream == nil:
		reason = ReasonDialError
	case status != 0:
		reason, result = ReasonProxyRefused, ResultRefused
	}
	ev.Verdict, ev.Reason = "deny", reason
	r.cfg.Sink.Write(ev)
	r.count(result, reason)
	r.cfg.Log.Debug("relay: upstream connection failed", "sandbox", r.cfg.SandboxID, "target", ev.Target, "err", err)
}

func (r *Relay) count(result, reason string) {
	if r.cfg.Count != nil {
		r.cfg.Count(r.cfg.SandboxID, result, reason)
	}
}

// splice copies both ways until both sides are done, passing half-closes on.
// check, if there is one, runs before the first byte of the client is passed
// on, and ends the connection when it returns false.
func splice(c *net.TCPConn, cr io.Reader, up *net.TCPConn, upr io.Reader, check func() bool) {
	done := make(chan struct{})
	go func() {
		if check != nil && !check() {
			reset(c)
			_ = up.Close()
			close(done)
			return
		}
		_, _ = io.Copy(up, cr)
		_ = up.CloseWrite()
		close(done)
	}()
	_, _ = io.Copy(c, upr)
	_ = c.CloseWrite()
	<-done
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hostport, "[]")
}

func writeStatus(w io.Writer, code int) {
	body := "sandwall: " + http.StatusText(code) + "\n"
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

// reset closes with RST, so the client sees a refused connection at once.
func reset(c *net.TCPConn) {
	_ = c.SetLinger(0)
	_ = c.Close()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

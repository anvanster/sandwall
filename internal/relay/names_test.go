package relay

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/anvanster/sandwall/internal/flowlog"
)

// nothingReached fails if the origin got a byte.
func nothingReached(t *testing.T, o *fakeOrigin) {
	t.Helper()
	select {
	case got := <-o.first:
		t.Fatalf("the origin got %q", got)
	case <-time.After(200 * time.Millisecond):
	}
}

// Whatever a client does with its first bytes, a connection to a check port
// reaches the destination only with an allowlisted name.
func TestNameCannotBeWithheld(t *testing.T) {
	const evil = " / HTTP/1.1\r\nHost: evil.test\r\n\r\n"
	for name, tc := range map[string]struct {
		send   []string
		reason string
	}{
		"other method":        {[]string{"PROPFIND" + evil}, ReasonHostMismatch},
		"unknown method":      {[]string{"x-loot" + evil}, ReasonHostMismatch},
		"lower case":          {[]string{"get" + evil}, ReasonHostMismatch},
		"one byte first":      {[]string{"G", "ET" + evil}, ReasonHostMismatch},
		"blank line first":    {[]string{"\r\nGET" + evil}, ReasonHostMismatch},
		"blank line by parts": {[]string{"\r", "\n", "\n", "GET" + evil}, ReasonHostMismatch},
		"absolute form":       {[]string{"GET http://evil.test/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n"}, ReasonHostMismatch},
		"two hosts":           {[]string{"GET / HTTP/1.1\r\nHost: pypi.org\r\nHost: evil.test\r\n\r\n"}, ReasonBadRequest},
		"tab for a space":     {[]string{"GET\t/ HTTP/1.1\r\nHost: evil.test\r\n\r\n"}, ReasonBadRequest},
		"long request line":   {[]string{"GET /" + strings.Repeat("a", 5000) + " HTTP/1.1\r\nHost: evil.test\r\n\r\n"}, ReasonHostMismatch},
		"HTTP/2 without TLS":  {[]string{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"}, ReasonNoName},
		"HTTP/0.9":            {[]string{"GET /\r\n"}, ReasonNoName},
		"another protocol":    {[]string{"\x00\x01\x02\x03"}, ReasonNoName},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newFakeOrigin(t)
			h := startRelay(t, nil, o.addr, Settings{AllowDomains: []string{"pypi.org"}, MaxConns: 4}, "pypi.org")
			c := h.dial(t)
			for i, part := range tc.send {
				if i > 0 {
					time.Sleep(50 * time.Millisecond)
				}
				io.WriteString(c, part)
			}
			expectClosed(t, c)
			if ev := h.events(t, 1)[0]; ev.Verdict != "deny" || ev.Reason != tc.reason {
				t.Errorf("event %+v, want reason %s", ev, tc.reason)
			}
			nothingReached(t, o)
		})
	}
}

// Silence only delays the check.
func TestNameIsCheckedAfterSilence(t *testing.T) {
	for name, tc := range map[string]struct {
		sni, reason string
	}{
		"not allowlisted": {"evil.test", ReasonSNIMismatch},
		"no name":         {"", ReasonNoName},
		"allowlisted":     {"pypi.org", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := newFakeOrigin(t)
			h := startRelay(t, nil, o.addr, Settings{AllowDomains: []string{"pypi.org"}, MaxConns: 4}, "pypi.org")
			c := h.dial(t)
			time.Sleep(peekTimeout + 300*time.Millisecond)
			nothingReached(t, o)
			sendClientHello(c, tc.sni)
			if tc.reason == "" {
				select {
				case got := <-o.first:
					if len(got) == 0 || got[0] != 0x16 {
						t.Fatalf("the origin got % x", got[:min(8, len(got))])
					}
				case <-time.After(3 * time.Second):
					t.Fatal("nothing reached the origin")
				}
				return
			}
			expectClosed(t, c)
			if ev := h.events(t, 1)[0]; ev.Reason != tc.reason {
				t.Errorf("event %+v", ev)
			}
			nothingReached(t, o)
		})
	}
}

// Behind a proxy the relay gets every port, and lets the server start on
// most. The client's first bytes are checked all the same.
func TestLateNameBehindProxy(t *testing.T) {
	dst := netip.MustParseAddrPort("151.101.0.223:8443")
	for name, tc := range map[string]struct {
		send func(net.Conn)
		want []string
	}{
		"TLS":  {func(c net.Conn) { sendClientHello(c, "evil.test") }, []string{"", ReasonSNIMismatch}},
		"HTTP": {func(c net.Conn) { io.WriteString(c, "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n") }, []string{"", ReasonNoName}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, 200, dst, Settings{AllowDomains: []string{"pypi.org"}, MaxConns: 4}, "pypi.org")
			c := h.dial(t)
			time.Sleep(peekTimeout + 300*time.Millisecond)
			tc.send(c)
			expectClosed(t, c)
			for i, ev := range h.events(t, 2) {
				if ev.Reason != tc.want[i] {
					t.Errorf("event %d %+v, want reason %q", i, ev, tc.want[i])
				}
			}
			if got := <-h.proxy.tunneled; len(got) != 0 {
				t.Errorf("tunneled %q", got)
			}
		})
	}
}

// Git over SSH on port 443 is common, and an SSH banner is not a request.
func TestSSHOnACheckPort(t *testing.T) {
	h := newHarness(t, 200, pypi, Settings{AllowDomains: []string{"ssh.github.com"}, MaxConns: 4}, "ssh.github.com")
	io.WriteString(h.dial(t), "SSH-2.0-OpenSSH_9.6\r\n")
	select {
	case got := <-h.proxy.tunneled:
		if string(got) != "SSH-2.0-OpenSSH_9.6\r\n" {
			t.Fatalf("tunneled %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing tunneled")
	}
}

// An address the policy allows by itself needs no name.
func TestNoNameNeededInsideAllowCIDRs(t *testing.T) {
	h := newHarness(t, 200, pypi, Settings{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("151.101.0.0/16")}, MaxConns: 4}, "")
	io.WriteString(h.dial(t), "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	select {
	case got := <-h.proxy.tunneled:
		if !strings.HasPrefix(string(got), "PRI ") {
			t.Fatalf("tunneled %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing tunneled")
	}
}

func TestRequestHeadIsLimited(t *testing.T) {
	o := newFakeOrigin(t)
	h := startRelay(t, nil, o.addr, Settings{AllowDomains: []string{"pypi.org"}, MaxConns: 4}, "pypi.org")
	c := h.dial(t)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: pypi.org\r\nX: ")
	chunk, sent := strings.Repeat("a", 32<<10), 0
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	for ; sent < 64<<20; sent += len(chunk) {
		if _, err := io.WriteString(c, chunk); err != nil {
			break
		}
	}
	if sent >= 64<<20 {
		t.Fatal("the relay took 64 MiB of one header")
	}
	if ev := h.events(t, 1)[0]; ev.Reason != ReasonBadRequest {
		t.Errorf("event %+v", ev)
	}
	nothingReached(t, o)

	// The limit is for the head, not for what follows, nor for all heads of a
	// connection together.
	c = h.dial(t)
	br := bufio.NewReader(c)
	for range 3 {
		io.WriteString(c, "POST /up HTTP/1.1\r\nHost: pypi.org\r\nX: "+strings.Repeat("b", 40<<10)+"\r\nContent-Length: 0\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
}

func TestLargeBodyPassesTheHeadLimit(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan int64, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" || r.Header.Get("HTTP2-Settings") != "" {
			t.Error("the offer to switch to HTTP/2 got through")
		}
		n, _ := io.Copy(io.Discard, r.Body)
		got <- n
		io.CopyN(w, zeros{}, 3<<20)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	h := startRelay(t, nil, netip.MustParseAddrPort(ln.Addr().String()), Settings{AllowDomains: []string{"pypi.org"}, MaxConns: 4}, "pypi.org")
	c := h.dial(t)
	go func() {
		io.WriteString(c, "POST / HTTP/1.1\r\nHost: pypi.org\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\nContent-Length: 2097152\r\n\r\n")
		io.CopyN(c, zeros{}, 2<<20)
	}()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	back, _ := io.Copy(io.Discard, resp.Body)
	if n := <-got; n != 2<<20 || back != 3<<20 {
		t.Fatalf("%d bytes there and %d back", n, back)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestIsHostname(t *testing.T) {
	for name, want := range map[string]bool{
		"pypi.org": true, "a_b.example.com.": true, "xn--bcher-kva.example": true, "": false,
		"x HTTP/1.1\r\n\r\n.example.com": false, "a/b.example.com": false, "bücher.example": false,
		strings.Repeat("a", 255): false,
	} {
		if isHostname(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
	r := New(Config{}, Settings{AllowDomains: []string{"*.example.com"}})
	if _, reason := r.decide(netip.MustParseAddr("151.101.0.223"), "x\r\n.example.com"); reason != nameMismatch {
		t.Errorf("a line break in a name: %q", reason)
	}
}

// The log of a refused request holds the name, not all that was sent as one.
func TestLongHostIsCutInTheLog(t *testing.T) {
	o := newFakeOrigin(t)
	h := startRelay(t, nil, o.addr, Settings{AllowDomains: []string{"pypi.org"}, MaxConns: 4}, "pypi.org")
	c := h.dial(t)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+strings.Repeat("<", 60<<10)+"\r\n\r\n")
	expectClosed(t, c)
	if ev := h.events(t, 1)[0]; ev.Verdict != "deny" || len(ev.HTTPHost) > 300 || ev.Type != flowlog.TypeRelay {
		t.Errorf("host of %d bytes, %s", len(ev.HTTPHost), ev.Reason)
	}
}

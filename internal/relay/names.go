package relay

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"time"
)

const (
	// idleTimeout is how long a connection to a port where every connection
	// has to name its site may say nothing. A browser opens connections
	// ahead of need, so silence is not an error; it just gets nowhere.
	idleTimeout = 2 * time.Minute
	// headTimeout is how long a request head may take from its first byte.
	headTimeout = 30 * time.Second
	// maxRequestHead bounds what the relay keeps of a request that is not
	// complete yet, maxResponseHead the same for the answer. Common servers
	// take 8 to 64 KiB.
	maxRequestHead  = 64 << 10
	maxResponseHead = 1 << 20
)

// opening is what the first bytes of a connection are.
type opening int

const (
	openingUnclear opening = iota // more bytes are needed to tell
	openingTLS
	openingHTTP
	openingHTTP2 // without TLS: the requests, and the sites they name, are not readable here
	openingSSH
	openingOther
)

// sniff tells what b, the first bytes of a connection, is the start of. It
// goes by what a server would take for a request, not by a list of methods:
// blank lines first, any method, any spelling of the version. full means
// that b will not get any longer.
func sniff(b []byte, full bool) opening {
	if len(b) > 0 && b[0] == 0x16 { // TLS handshake record
		return openingTLS
	}
	unclear := openingUnclear
	if full {
		unclear = openingOther
	}
	b = bytes.TrimLeft(b, "\r\n")
	if len(b) == 0 {
		return unclear
	}
	if ssh := []byte("SSH-"); bytes.HasPrefix(b, ssh) {
		return openingSSH
	} else if bytes.HasPrefix(ssh, b) {
		return unclear
	}
	method := bytes.IndexFunc(b, func(r rune) bool { return !isTokenChar(r) })
	switch {
	case method < 0:
		return unclear
	case method == 0 || (b[method] != ' ' && b[method] != '\t'):
		return openingOther
	}
	line, _, whole := bytes.Cut(b, []byte("\n"))
	switch {
	case string(b[:method]) == "PRI":
		return openingHTTP2
	case bytes.Contains(bytes.ToUpper(line), []byte("HTTP/")):
		return openingHTTP
	case whole || bytes.ContainsFunc(line, func(r rune) bool { return r < ' ' && r != '\t' && r != '\r' }):
		return openingOther
	case full:
		return openingHTTP // a request line that is too long to be read here
	}
	return openingUnclear
}

// isTokenChar reports whether r may be part of an HTTP method (RFC 9110).
func isTokenChar(r rune) bool {
	switch {
	case r >= '0' && r <= '9', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		return true
	}
	return r != 0 && bytes.ContainsRune([]byte("!#$%&'*+-.^_`|~"), r)
}

// readOpening waits until the first bytes of a connection are enough to tell
// what they are. It consumes nothing.
func readOpening(c net.Conn, br *bufio.Reader) (opening, error) {
	_ = c.SetReadDeadline(time.Now().Add(helloTimeout))
	defer c.SetReadDeadline(time.Time{})
	for {
		b, _ := br.Peek(br.Buffered())
		if o := sniff(b, len(b) == br.Size()); o != openingUnclear {
			return o, nil
		}
		if _, err := br.Peek(len(b) + 1); errors.Is(err, io.EOF) && len(b) > 0 {
			return sniff(b, true), nil // the client has finished sending
		} else if err != nil {
			return openingUnclear, err
		}
	}
}

// skipBlankLines drops the empty lines a client may send before a request.
func skipBlankLines(br *bufio.Reader) error {
	for {
		b, err := br.Peek(1)
		if err != nil {
			return err
		}
		if b[0] != '\r' && b[0] != '\n' {
			return nil
		}
		_, _ = br.Discard(1)
	}
}

var errHeadTooLarge = errors.New("request or response head too large")

// headConn limits how much is read from a connection while a request or
// response head is parsed: net/http sets no limit of its own when it reads
// from a bare connection.
type headConn struct {
	net.Conn
	left int64
}

func newHeadConn(c net.Conn) *headConn { return &headConn{Conn: c, left: math.MaxInt64} }

func (h *headConn) limit(n int64) { h.left = n }
func (h *headConn) unlimited()    { h.left = math.MaxInt64 }

func (h *headConn) Read(p []byte) (int, error) {
	if h.left <= 0 {
		return 0, errHeadTooLarge
	}
	if int64(len(p)) > h.left {
		p = p[:h.left]
	}
	n, err := h.Conn.Read(p)
	if h.left != math.MaxInt64 {
		h.left -= int64(n)
	}
	return n, err
}

// WriteTo hands the connection itself to io.Copy, so that the kernel moves
// the bytes of a spliced connection.
func (h *headConn) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, h.Conn) }

// readRequest reads the head of the next request. The body, if there is one,
// is read without limits.
func readRequest(h *headConn, br *bufio.Reader) (*http.Request, error) {
	h.limit(maxRequestHead)
	_ = h.SetReadDeadline(time.Now().Add(headTimeout))
	defer func() {
		h.unlimited()
		_ = h.SetReadDeadline(time.Time{})
	}()
	if err := skipBlankLines(br); err != nil {
		return nil, err
	}
	return http.ReadRequest(br)
}

// gone reports whether err means that the client went away or went silent,
// as opposed to having sent something that is not a request.
func gone(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, new(net.Error))
}

// isHostname reports whether name has only the characters of a DNS name. A
// pattern such as *.example.com would otherwise match anything that ends the
// right way, line breaks included.
func isHostname(name string) bool {
	if name == "" || len(name) > 254 {
		return false
	}
	for i := range len(name) {
		switch b := name[i]; {
		case b >= '0' && b <= '9', b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b == '-', b == '_', b == '.':
		default:
			return false
		}
	}
	return true
}

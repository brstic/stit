// Package gateway is the public HTTP entry point (specification §4.2).
//
// Requests are processed from cheap checks to expensive ones: connection and
// size limits, protocol syntax, host, route and method, identity, schema,
// budget, and only then the application - which runs somewhere the gateway
// decides, never where the request says. The gateway parses a request once
// and then writes a new one for the backend, so the backend sees exactly the
// method, path and body the decision was made for.
package gateway

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// HeadError is a refusal of a raw request head.
type HeadError struct{ Code string }

func (e *HeadError) Error() string { return "gateway: " + e.Code }

func bad(code string) error { return &HeadError{Code: code} }

// Reason codes of protocol level refusals.
const (
	CodeHeadTooLarge     = "header_too_large"
	CodeHeadTimeout      = "header_timeout"
	CodeLineEnding       = "bare_line_ending"
	CodeRequestLine      = "malformed_request_line"
	CodeVersion          = "unsupported_http_version"
	CodeMethod           = "unknown_method"
	CodeTarget           = "malformed_target"
	CodePath             = "ambiguous_path"
	CodeHeader           = "malformed_header"
	CodeFolding          = "header_folding"
	CodeHost             = "ambiguous_host"
	CodeLength           = "ambiguous_length"
	CodeTransferEncoding = "unsupported_transfer_encoding"
	CodeOverride         = "method_override"
	CodeExpect           = "unsupported_expect"
)

var knownMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}

func isToken(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func unhex(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	}
	return b - 'A' + 10
}

func isUnreserved(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '.' || b == '_' || b == '~'
}

// CheckPath accepts only paths that every component reads the same way. It
// refuses rather than normalises: a request that needs interpretation is a
// request two parsers can interpret differently.
func CheckPath(p string) error {
	if p == "" || p[0] != '/' {
		return bad(CodeTarget)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c <= 0x20 || c >= 0x7f:
			return bad(CodeTarget) // controls, space, DEL, raw non-ASCII
		case c == '\\' || c == '#' || c == ';' || c == '?':
			return bad(CodePath)
		case c == '%':
			if i+2 >= len(p) || !isHex(p[i+1]) || !isHex(p[i+2]) {
				return bad(CodePath)
			}
			d := unhex(p[i+1])<<4 | unhex(p[i+2])
			// Encoded separators, dots, controls and a second layer of
			// encoding change meaning depending on who decodes, and
			// unreserved characters never need encoding at all.
			if d == '/' || d == '\\' || d == '.' || d == '%' || d < 0x20 || d == 0x7f || isUnreserved(d) || d == ';' || d == '?' || d == '#' {
				return bad(CodePath)
			}
			i += 2
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "." || seg == ".." {
			return bad(CodePath)
		}
	}
	if strings.Contains(p, "//") {
		return bad(CodePath)
	}
	return nil
}

func checkQuery(q string) error {
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case c <= 0x20 || c >= 0x7f || c == '#' || c == '\\':
			return bad(CodeTarget)
		case c == '%':
			if i+2 >= len(q) || !isHex(q[i+1]) || !isHex(q[i+2]) {
				return bad(CodeTarget)
			}
			if d := unhex(q[i+1])<<4 | unhex(q[i+2]); d < 0x20 || d == 0x7f {
				return bad(CodeTarget)
			}
			i += 2
		}
	}
	return nil
}

// headers a backend may honour to reinterpret the request.
var overrideHeaders = map[string]bool{
	"x-http-method-override": true, "x-http-method": true, "x-method-override": true,
	"x-original-url": true, "x-rewrite-url": true, "x-original-uri": true, "x-forwarded-path": true,
}

// CheckHead validates the raw bytes of an HTTP/1.1 request head, up to and
// including the empty line.
func CheckHead(head []byte) error {
	if !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		return bad(CodeLineEnding)
	}
	lines := strings.Split(string(head[:len(head)-4]), "\r\n")
	for _, l := range lines {
		if strings.ContainsAny(l, "\r\n\x00") {
			return bad(CodeLineEnding)
		}
	}
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 {
		return bad(CodeRequestLine)
	}
	method, target, version := parts[0], parts[1], parts[2]
	if version != "HTTP/1.1" {
		return bad(CodeVersion)
	}
	if !knownMethods[method] {
		return bad(CodeMethod)
	}
	path, query, hasQuery := strings.Cut(target, "?")
	if err := CheckPath(path); err != nil {
		return err
	}
	if hasQuery {
		if err := checkQuery(query); err != nil {
			return err
		}
	}
	var hosts, lengths, encodings int
	for _, l := range lines[1:] {
		if l == "" {
			return bad(CodeHeader)
		}
		if l[0] == ' ' || l[0] == '\t' {
			return bad(CodeFolding)
		}
		colon := strings.IndexByte(l, ':')
		if colon <= 0 {
			return bad(CodeHeader)
		}
		name, value := l[:colon], strings.Trim(l[colon+1:], " \t")
		for i := 0; i < len(name); i++ {
			if !isToken(name[i]) {
				return bad(CodeHeader) // includes whitespace before the colon
			}
		}
		for i := 0; i < len(value); i++ {
			if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
				return bad(CodeHeader)
			}
		}
		lower := strings.ToLower(name)
		switch lower {
		case "host":
			hosts++
			if value == "" || strings.ContainsAny(value, " \t,/@") {
				return bad(CodeHost)
			}
		case "content-length":
			lengths++
			if value == "" || len(value) > 12 {
				return bad(CodeLength)
			}
			for i := 0; i < len(value); i++ {
				if value[i] < '0' || value[i] > '9' {
					return bad(CodeLength)
				}
			}
		case "transfer-encoding":
			encodings++
			if strings.ToLower(value) != "chunked" {
				return bad(CodeTransferEncoding)
			}
		case "expect":
			if strings.ToLower(value) != "100-continue" {
				return bad(CodeExpect)
			}
		}
		if overrideHeaders[lower] {
			return bad(CodeOverride)
		}
	}
	if hosts != 1 {
		return bad(CodeHost)
	}
	if lengths > 1 || encodings > 1 || (lengths > 0 && encodings > 0) {
		return bad(CodeLength)
	}
	if (method == "GET" || method == "HEAD") && encodings > 0 {
		return bad(CodeLength)
	}
	return nil
}

// Listener wraps a listener (after TLS termination, if any) and refuses every
// HTTP/1.1 connection whose request head does not pass CheckHead before the
// HTTP parser sees a byte of it. It also bounds the number of connections and
// the time and size of the head.
type Listener struct {
	net.Listener
	MaxHeaderBytes int
	HeaderTimeout  time.Duration
	MaxConns       int
	// OnReject is called with the refusal code and the peer address.
	OnReject func(code, remote string)

	once sync.Once
	sem  chan struct{}
}

func (l *Listener) setup() {
	l.once.Do(func() {
		if l.MaxHeaderBytes <= 0 {
			l.MaxHeaderBytes = 16 << 10
		}
		if l.HeaderTimeout <= 0 {
			l.HeaderTimeout = 5 * time.Second
		}
		if l.MaxConns <= 0 {
			l.MaxConns = 10000
		}
		l.sem = make(chan struct{}, l.MaxConns)
	})
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	l.setup()
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &strictConn{Conn: c, l: l}, nil
		default:
			// Over the limit: refuse before doing any work for this peer.
			c.Close()
		}
	}
}

type strictConn struct {
	net.Conn
	l       *Listener
	buf     []byte
	checked bool
	failed  error
	closed  sync.Once
}

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

var errRefused = errors.New("gateway: request head refused")

func (c *strictConn) refuse(code string) error {
	if c.l.OnReject != nil {
		c.l.OnReject(code, c.Conn.RemoteAddr().String())
	}
	status := "400 Bad Request"
	switch code {
	case CodeHeadTooLarge:
		status = "431 Request Header Fields Too Large"
	case CodeHeadTimeout:
		status = "408 Request Timeout"
	case CodeMethod:
		status = "405 Method Not Allowed"
	case CodeVersion:
		status = "505 HTTP Version Not Supported"
	}
	body := `{"error":{"code":"` + code + `"}}` + "\n"
	c.Conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	c.Conn.Write([]byte("HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + itoa(len(body)) + "\r\n\r\n" + body))
	c.failed = errRefused
	return c.failed
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func (c *strictConn) Read(p []byte) (int, error) {
	if c.failed != nil {
		return 0, c.failed
	}
	if !c.checked {
		if err := c.readHead(); err != nil {
			return 0, err
		}
	}
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *strictConn) readHead() error {
	c.Conn.SetReadDeadline(time.Now().Add(c.l.HeaderTimeout))
	tmp := make([]byte, 4096)
	for {
		// HTTP/2 has its own framing and its own checks.
		if len(c.buf) >= len(h2Preface) && string(c.buf[:len(h2Preface)]) == h2Preface {
			break
		}
		if i := bytes.Index(c.buf, []byte("\r\n\r\n")); i >= 0 && !bytes.HasPrefix([]byte(h2Preface), c.buf[:min(len(c.buf), 14)]) {
			if err := CheckHead(c.buf[:i+4]); err != nil {
				var he *HeadError
				errors.As(err, &he)
				return c.refuse(he.Code)
			}
			break
		}
		if len(c.buf) > c.l.MaxHeaderBytes {
			return c.refuse(CodeHeadTooLarge)
		}
		n, err := c.Conn.Read(tmp)
		c.buf = append(c.buf, tmp[:n]...)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return c.refuse(CodeHeadTimeout)
			}
			if n == 0 {
				c.failed = err
				return err
			}
		}
	}
	c.Conn.SetReadDeadline(time.Time{})
	c.checked = true
	return nil
}

func (c *strictConn) Close() error {
	c.closed.Do(func() { <-c.l.sem })
	return c.Conn.Close()
}

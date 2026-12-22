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
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

// HeadError is a refusal of a raw request head.
type HeadError struct{ Code string }

func (e *HeadError) Error() string { return "gateway: " + e.Code }

func bad(code string) error { return &HeadError{Code: code} }

// Reason codes of protocol level refusals.
const (
	CodeHeadTooLarge     = "header_too_large"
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
	CodeBody             = "malformed_body"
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

// Framing describes how the body of a checked head is delimited.
type framing struct {
	length  int64
	chunked bool
	upgrade bool
}

func framingOf(head []byte) framing {
	var f framing
	for _, l := range strings.Split(string(head), "\r\n")[1:] {
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		value = strings.Trim(value, " \t")
		switch strings.ToLower(name) {
		case "content-length":
			for i := 0; i < len(value); i++ {
				f.length = f.length*10 + int64(value[i]-'0')
			}
		case "transfer-encoding":
			f.chunked = true
		case "upgrade":
			f.upgrade = true
		}
	}
	return f
}

// Listener wraps a listener (after TLS termination, if any) and makes the
// gateway the only judge of where a request starts and ends. Every request
// head on a connection is validated with CheckHead before the HTTP parser
// sees a byte of it, and bodies are framed here: exact Content-Length or
// chunks without extensions and without trailers. Bytes that follow a body
// are a new request head and are checked again, so nothing can ride behind a
// request that was allowed.
//
// A refused head is replaced by a marker request that only this listener can
// produce; the gateway answers it with the refusal and closes the connection.
// This keeps responses on a connection in order.
//
// A TLS connection on which the client chose HTTP/2 is passed on to the HTTP/2
// server once its preface is seen; its requests are judged one by one by
// checkStream.
type Listener struct {
	net.Listener
	MaxHeaderBytes int
	MaxConns       int

	once sync.Once
	sem  chan struct{}
}

func (l *Listener) setup() {
	l.once.Do(func() {
		if l.MaxHeaderBytes <= 0 {
			l.MaxHeaderBytes = 16 << 10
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
			var nonce [12]byte
			rand.Read(nonce[:])
			return &strictConn{Conn: c, l: l, nonce: hex.EncodeToString(nonce[:])}, nil
		default:
			// Over the limit: refuse before doing any work for this peer.
			c.Close()
		}
	}
}

const (
	stStart = iota
	stPreface
	stHead
	stBody
	stChunkSize
	stChunkData
	stChunkEnd
	stLast
	stOpaque
	stDead
)

type strictConn struct {
	net.Conn
	l      *Listener
	nonce  string
	raw    []byte // received, not yet examined
	out    []byte // examined, ready for the HTTP parser
	state  int
	remain int64
	err    error
	closed sync.Once

	// streamed: requests are streams of HTTP/2 or HTTP/3, not bytes in a row.
	streamed bool
	streams  atomic.Int64
}

const rejectPrefix = "/.stit-rejected/"

var errFraming = errors.New("gateway: request body framing refused")

// reject swaps whatever the peer sent for a marker request and ends the
// connection's input.
func (c *strictConn) reject(code string) {
	c.out = append(c.out, "GET "+rejectPrefix+c.nonce+"/"+code+" HTTP/1.1\r\nHost: rejected.invalid\r\nConnection: close\r\n\r\n"...)
	c.raw, c.state, c.err = nil, stDead, io.EOF
}

func (c *strictConn) Read(p []byte) (int, error) {
	for {
		if len(c.out) > 0 {
			n := copy(p, c.out)
			c.out = c.out[n:]
			return n, nil
		}
		if c.state == stDead {
			return 0, c.err
		}
		if c.state == stStart {
			c.state = stHead
			if t, ok := c.Conn.(*tls.Conn); ok {
				if err := t.Handshake(); err != nil {
					c.state, c.err = stDead, err
					return 0, err
				}
				if t.ConnectionState().NegotiatedProtocol == "h2" {
					c.state = stPreface
				}
			}
		}
		if c.state == stOpaque {
			if len(c.raw) > 0 {
				n := copy(p, c.raw)
				c.raw = c.raw[n:]
				return n, nil
			}
			return c.Conn.Read(p)
		}
		if c.step() {
			continue
		}
		buf := make([]byte, 8192)
		n, err := c.Conn.Read(buf)
		c.raw = append(c.raw, buf[:n]...)
		if err != nil && n == 0 {
			return 0, err
		}
	}
}

// step examines c.raw and reports whether it made progress.
func (c *strictConn) step() bool {
	switch c.state {
	case stPreface:
		// Anything else would reach the HTTP/1.1 parser unchecked.
		n := min(len(c.raw), len(http2Preface))
		if string(c.raw[:n]) != http2Preface[:n] {
			return c.fail()
		}
		if n < len(http2Preface) {
			return false
		}
		c.streamed, c.state = true, stOpaque
		return true
	case stHead:
		i := bytes.Index(c.raw, []byte("\r\n\r\n"))
		if i < 0 {
			if len(c.raw) > c.l.MaxHeaderBytes {
				c.reject(CodeHeadTooLarge)
				return true
			}
			// A bare line feed can never be part of a valid head.
			if j := bytes.IndexByte(c.raw, '\n'); j >= 0 && (j == 0 || c.raw[j-1] != '\r') {
				c.reject(CodeLineEnding)
				return true
			}
			return false
		}
		if i+4 > c.l.MaxHeaderBytes {
			c.reject(CodeHeadTooLarge)
			return true
		}
		head := c.raw[:i+4]
		if err := CheckHead(head); err != nil {
			var he *HeadError
			errors.As(err, &he)
			c.reject(he.Code)
			return true
		}
		f := framingOf(head)
		if f.upgrade && (f.chunked || f.length > 0) {
			c.reject(CodeLength)
			return true
		}
		c.out = append(c.out, head...)
		c.raw = c.raw[i+4:]
		switch {
		case f.upgrade:
			// After an upgrade the bytes belong to another protocol; the
			// gateway bounds it there. If the upgrade is refused the
			// connection is closed.
			c.state = stOpaque
		case f.chunked:
			c.state = stChunkSize
		case f.length > 0:
			c.state, c.remain = stBody, f.length
		}
		return true
	case stBody, stChunkData:
		if len(c.raw) == 0 {
			return false
		}
		n := int64(len(c.raw))
		if n > c.remain {
			n = c.remain
		}
		c.out = append(c.out, c.raw[:n]...)
		c.raw = c.raw[n:]
		if c.remain -= n; c.remain == 0 {
			if c.state == stBody {
				c.state = stHead
			} else {
				c.state = stChunkEnd
			}
		}
		return true
	case stChunkSize:
		i := bytes.Index(c.raw, []byte("\r\n"))
		if i < 0 {
			if len(c.raw) > 10 {
				return c.fail()
			}
			return false
		}
		// One to eight hexadecimal digits and nothing else: no extensions,
		// no whitespace, no sign.
		if i < 1 || i > 8 {
			return c.fail()
		}
		var size int64
		for _, b := range c.raw[:i] {
			if !isHex(b) {
				return c.fail()
			}
			size = size<<4 | int64(unhex(b))
		}
		c.out = append(c.out, c.raw[:i+2]...)
		c.raw = c.raw[i+2:]
		if size == 0 {
			c.state = stLast
		} else {
			c.state, c.remain = stChunkData, size
		}
		return true
	case stChunkEnd, stLast:
		// After chunk data, and after the last chunk, exactly one line end.
		// Trailers are not accepted.
		if len(c.raw) < 2 {
			return false
		}
		if c.raw[0] != '\r' || c.raw[1] != '\n' {
			return c.fail()
		}
		c.out = append(c.out, '\r', '\n')
		c.raw = c.raw[2:]
		if c.state == stLast {
			c.state = stHead
		} else {
			c.state = stChunkSize
		}
		return true
	}
	return false
}

// fail ends the connection's input in the middle of a body; the handler that
// is reading it sees an error and nothing after it is processed.
func (c *strictConn) fail() bool {
	c.raw, c.state, c.err = nil, stDead, errFraming
	return true
}

func (c *strictConn) Close() error {
	c.closed.Do(func() { <-c.l.sem })
	return c.Conn.Close()
}

type connKey struct{}

// ConnContext lets the handler recognise marker requests of its own
// listener; set it as http.Server.ConnContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if sc, ok := c.(*strictConn); ok {
		return context.WithValue(ctx, connKey{}, sc)
	}
	return ctx
}

// rejection returns the refusal code when r is a marker request produced by
// the listener of the connection it arrived on.
func rejection(r *http.Request) (string, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, rejectPrefix)
	if !ok {
		return "", false
	}
	sc, _ := r.Context().Value(connKey{}).(*strictConn)
	nonce, code, _ := strings.Cut(rest, "/")
	if sc == nil || nonce != sc.nonce {
		return "", false
	}
	return code, true
}

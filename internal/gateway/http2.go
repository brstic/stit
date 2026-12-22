package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"
)

// http2Preface is what an HTTP/2 client sends first (RFC 9113 §3.4).
const http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// MaxStreams is the number of requests one HTTP/2 connection may have open.
const MaxStreams = 64

// Configure prepares a server for a Listener. HTTP/2 is served where the
// listener hands over TLS connections on which the client chose it; in clear
// text only HTTP/1.1 is.
//
// The server is told to expect HTTP/2 without TLS because the listener has
// already taken TLS off. It cannot be reached that way from outside: on every
// other connection the preface fails CheckHead like any malformed request.
func Configure(srv *http.Server) {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv.Protocols = p
	srv.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: MaxStreams, SendPingTimeout: 30 * time.Second, WriteByteTimeout: 30 * time.Second}
	srv.ConnContext = ConnContext
}

// Admit takes a place for a connection that does not come from Accept, which is
// what QUIC connections are. Requests whose context descends from the one it
// returns are judged like those of HTTP/2 and count against the same limit.
func (l *Listener) Admit(ctx context.Context) (admitted context.Context, release func(), ok bool) {
	l.setup()
	select {
	case l.sem <- struct{}{}:
	default:
		return ctx, nil, false
	}
	var nonce [12]byte
	rand.Read(nonce[:])
	c := &strictConn{l: l, nonce: hex.EncodeToString(nonce[:]), streamed: true}
	return context.WithValue(ctx, connKey{}, c), sync.OnceFunc(func() { <-l.sem }), true
}

// Busy reports whether more than a quarter of the places are taken.
func (l *Listener) Busy() bool {
	l.setup()
	return len(l.sem) > cap(l.sem)/4
}

// streamedConn returns the connection when r arrived on it as a stream.
func streamedConn(r *http.Request) *strictConn {
	if sc, _ := r.Context().Value(connKey{}).(*strictConn); sc != nil && sc.streamed {
		return sc
	}
	return nil
}

// takeStream counts a request against the connection limit. The slot of the
// connection covers one request, as with HTTP/1.1; each further one that is
// open at the same time needs its own.
func (c *strictConn) takeStream() (release func(), ok bool) {
	if c.streams.Add(1) == 1 {
		return func() { c.streams.Add(-1) }, true
	}
	select {
	case c.l.sem <- struct{}{}:
		return func() { <-c.l.sem; c.streams.Add(-1) }, true
	default:
		c.streams.Add(-1)
		return nil, false
	}
}

// checkStream holds an HTTP/2 or HTTP/3 request to the rules of CheckHead. Frames say
// where a request ends, so nothing can ride behind it, but its path, host and
// headers can be read in two ways just like those of HTTP/1.1. The request is
// written as the HTTP/1.1 head it stands for and judged by the same code.
func checkStream(r *http.Request, maxHead int) error {
	if len(r.Header["Transfer-Encoding"]) > 0 || len(r.TransferEncoding) > 0 {
		return bad(CodeTransferEncoding)
	}
	if len(r.Trailer) > 0 {
		return bad(CodeBody)
	}
	// ":authority" and "host" are two places for one thing.
	for _, h := range r.Header["Host"] {
		if h != r.Host {
			return bad(CodeHost)
		}
	}
	var b strings.Builder
	ok := true
	put := func(parts ...string) {
		for _, s := range parts {
			// A line end inside a value would become a line of its own.
			ok = ok && !strings.ContainsAny(s, "\r\n\x00")
			b.WriteString(s)
		}
		b.WriteString("\r\n")
	}
	put(r.Method, " ", r.RequestURI, " HTTP/1.1")
	put("Host: ", r.Host)
	for name, values := range r.Header {
		if name == "Host" {
			continue
		}
		for _, v := range values {
			put(name, ": ", v)
		}
	}
	if r.ContentLength < 0 {
		// A body whose length is not announced.
		put("Transfer-Encoding: chunked")
	}
	put()
	if !ok {
		return bad(CodeHeader)
	}
	if b.Len() > maxHead {
		return bad(CodeHeadTooLarge)
	}
	return CheckHead([]byte(b.String()))
}

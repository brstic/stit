package relay

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/h2connect"
)

// maxStreams is how many flows a user may have on one connection. A client
// that needs more opens another one.
const maxStreams = 100

// streamAnswer is the http.ResponseWriter of a request over HTTP/2.
type streamAnswer struct {
	s      *h2connect.Stream
	header http.Header
	open   bool // a body follows
}

func (a *streamAnswer) Header() http.Header {
	if a.header == nil {
		a.header = http.Header{}
	}
	return a.header
}

// WriteHeader is only used for refusals.
func (a *streamAnswer) WriteHeader(status int) { a.s.Refuse(status, a.header) }

func (a *streamAnswer) Write(p []byte) (int, error) {
	if !a.open {
		a.open = true
		if err := a.s.Accept(a.header); err != nil {
			return 0, err
		}
	}
	return a.s.Write(p)
}

// duplex is a connection whose directions end separately.
type duplex interface {
	net.Conn
	CloseWrite() error
}

// accept tells the user that the flow is open and hands over the connection,
// with a reader for what has already arrived on it.
func accept(w http.ResponseWriter, flow string) (duplex, io.Reader, error) {
	if a, ok := w.(*streamAnswer); ok {
		return a.s, a.s, a.s.Accept(http.Header{"Stit-Flow": {flow}})
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errors.ErrUnsupported
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	tc, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		return nil, nil, errors.ErrUnsupported
	}
	tc.SetDeadline(time.Time{})
	if _, err := io.WriteString(tc, "HTTP/1.1 200 Connection Established\r\nStit-Flow: "+flow+"\r\n\r\n"); err != nil {
		tc.Close()
		return nil, nil, err
	}
	return tc, rw.Reader, nil
}

// cut ends a flow so that the user's side can tell it from a clean end.
func cut(c duplex) {
	switch c := c.(type) {
	case *h2connect.Stream:
		c.Abort()
	case *tls.Conn:
		// Without the close_notify of tls.Conn.Close, and as a reset: some
		// TLS clients, Go's among them, report a mere end of the connection
		// like a clean one.
		if tcp, ok := c.NetConn().(interface{ SetLinger(int) error }); ok {
			tcp.SetLinger(0)
		}
		c.NetConn().Close()
	}
}

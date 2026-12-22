// Package http3 is the HTTP/3 side of the public gateway.
//
// It adds a listener and nothing else: a request that arrives over QUIC goes
// to the handler of the same gateway, is held to the same rules
// (gateway.Listener.Admit) and counts against the same limit of connections.
// It is a separate Go module, and stit-gateway-http3 a program of its own, so
// that a gateway without HTTP/3 does not contain a second transport.
package http3

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	qhttp3 "github.com/quic-go/quic-go/http3"

	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/run"
)

const (
	headTimeout = 10 * time.Second
	idleTimeout = 60 * time.Second
	grace       = 10 * time.Second
)

var errFull = errors.New("the gateway has no place for another connection")

// Listen opens the UDP socket and returns what serves it.
func Listen(o run.HTTP3) (func(context.Context) error, error) {
	pc, err := net.ListenPacket("udp", o.Listen)
	if err != nil {
		return nil, err
	}
	maxHead := o.Limits.MaxHeaderBytes
	if maxHead <= 0 {
		maxHead = 16 << 10
	}
	srv := &qhttp3.Server{
		Handler: framed(o.Handler),
		// The gateway measures the head itself and says what is wrong; the
		// library counts differently and only has to end what is far beyond.
		MaxHeaderBytes: 2 * maxHead, ReadHeaderTimeout: headTimeout, IdleTimeout: idleTimeout,
	}
	tr := &quic.Transport{
		Conn: pc,
		// Anybody can write any sender on a datagram. Until a quarter of the
		// places are taken that saves honest clients a round trip; from then
		// on a place is only given to who can be reached at the address.
		VerifySourceAddress: func(net.Addr) bool { return o.Limits.Busy() },
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			admitted, release, ok := o.Limits.Admit(ctx)
			if !ok {
				return nil, errFull
			}
			context.AfterFunc(ctx, release)
			return admitted, nil
		},
	}
	ln, err := tr.Listen(
		qhttp3.ConfigureTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return o.Certificate(), nil }}),
		&quic.Config{
			// Early data can be sent again by whoever recorded it, and an
			// order would be placed twice.
			Allow0RTT:            false,
			HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: idleTimeout,
			MaxIncomingStreams: gateway.MaxStreams, MaxIncomingUniStreams: 8,
			// What one connection may have on the way, read by nobody.
			InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 1 << 20,
			InitialConnectionReceiveWindow: 128 << 10, MaxConnectionReceiveWindow: 4 << 20,
		})
	if err != nil {
		pc.Close()
		return nil, err
	}
	o.Log.Info("listening", "listener", "http3", "address", pc.LocalAddr().String())
	return func(ctx context.Context) error {
		defer pc.Close()
		defer tr.Close()
		stopped := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			defer close(stopped)
			end, cancel := context.WithTimeout(context.Background(), grace)
			defer cancel()
			srv.Shutdown(end)
			ln.Close()
		})
		err := srv.ServeListener(ln)
		if !stop() {
			<-stopped
			return nil
		}
		return err
	}, nil
}

// framed finds out whether a request has a body when its head does not say.
func framed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength < 0 {
			// The first byte of a body, or the end, need not come with the head.
			c := http.NewResponseController(w)
			c.SetReadDeadline(time.Now().Add(headTimeout))
			body := bufio.NewReaderSize(r.Body, 512)
			_, err := body.Peek(1)
			c.SetReadDeadline(time.Time{})
			if err == io.EOF {
				r.ContentLength, r.Body = 0, http.NoBody
			} else {
				r.Body = struct {
					io.Reader
					io.Closer
				}{body, r.Body}
			}
		}
		next.ServeHTTP(w, r)
	})
}

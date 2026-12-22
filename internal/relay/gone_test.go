package relay

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/brstic/stit/internal/identity"
)

// lose opens n streams to a connector stand-in, cuts the connection and
// returns how long it took until every stream had ended.
func lose(t *testing.T, n int, wrap func(*tls.Conn) net.Conn) time.Duration {
	t.Helper()
	ca, err := identity.NewCA("test.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Issue(identity.Relay("test.example", "a"), time.Hour, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	server := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		server <- c
		ts := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf.TLS}, NextProtos: []string{"h2"}})
		if ts.Handshake() != nil {
			return
		}
		(&http2.Server{MaxConcurrentStreams: uint32(n + 1)}).ServeConn(ts, &http2.ServeConnOpts{
			BaseConfig: &http.Server{},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				io.Copy(io.Discard, r.Body)
			}),
		})
	}()
	tc, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	conn := wrap(tc)
	cc, err := (&http2.Transport{StrictMaxConcurrentStreams: true}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.Ping(t.Context()); err != nil { // the server's settings are known
		t.Fatal(err)
	}
	var opened, ended sync.WaitGroup
	for range n {
		opened.Add(1)
		ended.Add(1)
		go func() {
			defer ended.Done()
			pr, pw := io.Pipe()
			defer pw.Close()
			req, _ := http.NewRequest(http.MethodConnect, "https://service.invalid:443", pr)
			resp, err := cc.RoundTrip(req)
			opened.Done()
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if _, err := io.Copy(io.Discard, resp.Body); err == nil {
				t.Error("a lost connection ended a stream as if it were complete")
			}
		}()
	}
	opened.Wait()
	start := time.Now()
	(<-server).Close()
	ended.Wait()
	for cc.State().StreamsActive > 0 {
		time.Sleep(time.Millisecond)
	}
	return time.Since(start)
}

// The loss of a connector costs as much as the flows it carried, not their
// square: without tunnelConn eight thousand streams took fifteen times as long.
func TestLosingAConnectorWithManyFlows(t *testing.T) {
	const n = 8000
	// Two times on the clock of a machine that may be busy with other tests:
	// one clear difference in three is enough, without tunnelConn there is none.
	for range 3 {
		plain := lose(t, n, func(c *tls.Conn) net.Conn { return c })
		took := lose(t, n, func(c *tls.Conn) net.Conn { return &tunnelConn{Conn: c} })
		t.Logf("%d streams ended after %v, on a plain connection after %v", n, took, plain)
		if took <= plain/2 {
			return
		}
	}
	t.Error("losing a connector takes as long as on a plain connection")
}

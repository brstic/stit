package lab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brstic/stit/internal/h2connect"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/relay"
)

// A connection on which nothing arrives any more, as after a change of
// networks, does not hold new flows.
func TestANewFlowDoesNotWaitForADeadConnection(t *testing.T) {
	l, _ := startWith(t, Options{}, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var cutOff atomic.Bool // what is accepted before is silent from then on
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", l.Relays[0].ClientAddr)
			if err != nil {
				c.Close()
				continue
			}
			old := !cutOff.Load()
			carry := func(to, from net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := from.Read(buf)
					if err != nil {
						to.Close()
						return
					}
					if !(old && cutOff.Load()) {
						to.Write(buf[:n])
					}
				}
			}
			go carry(up, c)
			go carry(c, up)
		}
	}()
	d := l.Dialer(0)
	d.Relay = ln.Addr().String()
	s, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	a, err := d.Dial(context.Background(), "orders-broker", s.Grant, s.Audience, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := echo(a, "before"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond) // quiet, but alive: still shared
	b, err := d.Dial(context.Background(), "orders-broker", s.Grant, s.Audience, s.Key)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if a.LocalAddr().String() != b.LocalAddr().String() {
		t.Error("a quiet connection was given up")
	}
	cutOff.Store(true)
	time.Sleep(1200 * time.Millisecond)
	begin := time.Now()
	c, err := d.Dial(context.Background(), "orders-broker", s.Grant, s.Audience, s.Key)
	if err != nil {
		t.Fatalf("after %v: %v", time.Since(begin), err)
	}
	defer c.Close()
	if err := echo(c, "after"); err != nil {
		t.Fatal(err)
	}
	t.Logf("a new connection after %v", time.Since(begin).Round(time.Millisecond))
}

// The user's side of the relay over HTTP/2, and over HTTP/1.1 for a client
// that knows nothing else: flows mean the same.
func TestTheUsersSideSpeaksBothProtocols(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	heard := make(chan string, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// It finishes first and goes on listening.
			go func() {
				defer c.Close()
				io.WriteString(c, "bye")
				c.(*net.TCPConn).CloseWrite()
				b, _ := io.ReadAll(c)
				heard <- string(b)
			}()
		}
	}()
	for name, old := range map[string]bool{"h2": false, "http/1.1": true} {
		t.Run(name, func(t *testing.T) {
			l, _ := startWith(t, Options{Edit: func(src string) string { return SetDestination(src, "orders-db", ln.Addr().String()) }}, 1)
			d := l.Dialer(0)
			d.HTTP1 = old

			s, err := l.Open("mila", "orders-db", "maintenance")
			if err != nil {
				t.Fatal(err)
			}
			c, err := d.Dial(context.Background(), "orders-db", s.Grant, s.Audience, s.Key)
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(20 * time.Second))
			if b, err := io.ReadAll(c); string(b) != "bye" || err != nil {
				t.Fatalf("%q %v", b, err)
			}
			late := strings.Repeat("still sending ", 100_000)
			if _, err := io.WriteString(c, late); err != nil {
				t.Fatal(err)
			}
			c.CloseWrite()
			if got := <-heard; got != late {
				t.Errorf("the service heard %d of %d bytes", len(got), len(late))
			}
			c.Close()

			// Probes speak what the listener offers.
			probe := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: !old, DisableKeepAlives: true,
				TLSClientConfig: identity.ClientTLS(nil, l.CA.Pool(), TrustDomain, identity.RoleRelay, "")}}
			resp, err := probe.Get("https://" + l.Relays[0].ClientAddr + "/healthz")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 || (resp.ProtoMajor == 2) == old {
				t.Errorf("healthz: %s %s", resp.Proto, resp.Status)
			}

			// Two flows of one key.
			o, err := l.Open("oto", "orders-broker", "incident")
			if err != nil {
				t.Fatal(err)
			}
			a, err := d.Dial(context.Background(), "orders-broker", o.Grant, o.Audience, o.Key)
			if err != nil {
				t.Fatal(err)
			}
			b, err := d.Dial(context.Background(), "orders-broker", o.Grant, o.Audience, o.Key)
			if err != nil {
				t.Fatal(err)
			}
			if one := a.LocalAddr().String() == b.LocalAddr().String(); one == old {
				t.Errorf("one connection for both flows: %v", one)
			}
			if err := errors.Join(echo(a, "first"), echo(b, "second"), a.Close(), echo(b, "alone")); err != nil {
				t.Fatal(err)
			}

			// A grant that is not of the connection's key.
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			if _, err := d.Dial(context.Background(), "orders-broker", o.Grant, o.Audience, other); err == nil {
				t.Error("a flow with another key")
			}

			// A cut does not look like an end.
			if r := l.H.Do("oto", "POST", "/v1/sessions/"+o.ID+"/revoke", map[string]string{"reason": "test"}, l.H.WithProof("oto")); r.Status != 202 {
				t.Fatalf("revoke: %d %s", r.Status, r.Raw)
			}
			b.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err = b.Read(make([]byte, 1))
			var ne net.Error
			if err == nil || err == io.EOF || (errors.As(err, &ne) && ne.Timeout()) {
				t.Errorf("the revoked flow ended with %v", err)
			}
		})
	}
}

// What the user sends last arrives also when the service finished long before
// and takes it slowly. (The relay used to end the flow when it had handed the
// bytes to its transport, not when they were sent.) The connector is a
// stand-in, to have its window full at the right moment.
func TestTheUsersLastBytesReachASlowService(t *testing.T) {
	l, _ := startWith(t, Options{}, 0)
	leaf, err := l.CA.Issue(identity.Connector(TrustDomain, Tenant, Environment, Site, "connector-1"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", l.Relays[0].TunnelAddr, identity.ClientTLS(&leaf.TLS, l.CA.Pool(), TrustDomain, identity.RoleRelay, "", relay.ALPN))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	type result struct {
		n   int64
		err error
	}
	heard := make(chan result, 1)
	connector := &h2connect.Server{MaxStreams: 10, HeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute, Handler: func(s *h2connect.Stream) {
		s.Accept(nil)
		if s.Request().Method != http.MethodConnect {
			json.NewEncoder(s).Encode(map[string]any{"tenant": Tenant, "environment": Environment, "site": Site, "instance": "connector-1"})
			return
		}
		s.CloseWrite()
		time.Sleep(300 * time.Millisecond)
		n, err := io.Copy(io.Discard, s)
		heard <- result{n, err}
	}}
	go connector.Serve(c)
	if !Wait(5*time.Second, func() bool { return len(l.Relays[0].Relay.Connectors()) == 1 }) {
		t.Fatal("the connector is not attached")
	}
	s, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	flow, err := l.Dial(0, "orders-db", s)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	flow.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadAll(flow); err != nil {
		t.Fatal(err)
	}
	const size = 512<<10 + 5000 // the window of a stream, and a little more
	if _, err := flow.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	flow.CloseWrite()
	if r := <-heard; r.n != size || r.err != nil {
		t.Errorf("the service heard %d of %d bytes: %v", r.n, size, r.err)
	}
}

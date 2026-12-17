package lab

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/brstic/stit/internal/tunnel"
)

// start boots a lab with n connectors, or skips when the connector binary
// has not been built.
func start(t *testing.T, connectors int) *Lab {
	t.Helper()
	if _, err := Bin("stit-connector"); err != nil {
		t.Skip(err)
	}
	l, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	for i := 0; i < connectors; i++ {
		p, err := l.StartConnector("connector-"+string(rune('1'+i)), ConnectorOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if t.Failed() {
				if log, err := os.ReadFile(p.Log); err == nil {
					if len(log) > 6000 {
						log = log[len(log)-6000:]
					}
					t.Logf("%s log:\n%s", p.Name, log)
				}
			}
		})
	}
	if connectors > 0 {
		if err := l.WaitAvailable("orders-db", connectors, 15*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func TestPrivatePathEndToEnd(t *testing.T) {
	l := start(t, 1)
	s, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err, string(s.Result.Raw))
	}
	c, err := l.Dial(0, "orders-db", s)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := bytes.Repeat([]byte("stit "), 20000) // 100 kB, several HTTP/2 windows
	go func() {
		c.Write(msg)
		c.CloseWrite()
	}()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo through the tunnel: %d bytes, %v", len(got), err)
	}
	if n := l.Dests["orders-db"].Accepted.Load(); n != 1 {
		t.Fatalf("destination saw %d connections", n)
	}
	// The second relay reaches the same connector.
	c2, err := l.Dial(1, "orders-db", s)
	if err != nil {
		t.Fatal(err)
	}
	c2.Write([]byte("ping"))
	buf := make([]byte, 4)
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("second relay: %q %v", buf, err)
	}
	c2.Close()
	// The grant names one service; it opens no other.
	_, err = l.Dial(0, "admin-ssh", s)
	var ref *tunnel.Refused
	if !errors.As(err, &ref) || ref.Status != 403 {
		t.Fatalf("grant for another service: %v", err)
	}
	if n := l.Dests["admin-ssh"].Accepted.Load(); n != 0 {
		t.Fatalf("admin-ssh saw %d connections", n)
	}
}

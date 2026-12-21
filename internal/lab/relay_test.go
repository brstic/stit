package lab

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brstic/stit/internal/tunnel"
)

// A connector whose every stream is taken by flows is busy, not gone. The
// relay checks it with a PING instead of a hello that would only queue, and
// keeps it - and the flows through it. (Before, the queued hello timed out
// and the relay dropped the connector with all its flows.)
func TestRelayKeepsABusyConnector(t *testing.T) {
	l, _ := startWith(t, Options{RelaySetupTimeout: 1 * time.Second}, 0)
	if _, err := l.StartConnector("connector-1", ConnectorOptions{Config: func(c map[string]any) {
		c["tuning"].(map[string]any)["maxStreamsPerRelay"] = 4
	}}); err != nil {
		t.Fatal(err)
	}
	if err := l.WaitAvailable("orders-broker", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	s, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	// Every stream of the connection to relay 0 is a flow now.
	var flows []*tunnel.Conn
	for i := 0; i < 4; i++ {
		begin := time.Now()
		c, err := l.Dial(0, "orders-broker", s)
		if err != nil {
			// About a second means the relay's answer timeout ran out;
			// at once means the relay has no connector.
			t.Fatalf("flow %d after %v: %v (connectors per relay: %v)", i, time.Since(begin), err, l.Available("orders-broker"))
		}
		defer c.Close()
		flows = append(flows, c)
	}
	// Many hello intervals, several times the relay's answer timeout.
	time.Sleep(4 * time.Second)
	for i, c := range flows {
		if err := echo(c, "still here"); err != nil {
			t.Fatalf("flow %d did not survive a busy connector: %v", i, err)
		}
	}
	if n := l.Available("orders-broker")[0]; n != 1 {
		t.Fatalf("relay 0 dropped the busy connector: %v", l.Available("orders-broker"))
	}
	// A stream freed is usable again at once.
	flows[0].Close()
	time.Sleep(200 * time.Millisecond)
	c, err := l.Dial(0, "orders-broker", s)
	if err != nil {
		t.Fatalf("a new flow after one ended: %v", err)
	}
	c.Close()
}

// Flows that end abruptly - a client that goes away mid-flow - are ordinary.
// However many of them a relay connection has seen, the others on it go on.
//
// Background: under the reference load (TestReferenceLoad) the connector's
// h2 server closed both relay connections with "excessive load generating
// behavior" (its lifetime limit of 1024 locally reset streams), cutting
// thousands of flows; the limit is now off for the authenticated relay
// connection. This test exercises abrupt endings at volume; it did not
// reproduce that failure on the old connector, so the reference load
// remains the test that found it.
func TestManyAbruptEndingsDoNotCutTheRelayConnection(t *testing.T) {
	l, _ := startWith(t, Options{}, 0)
	if _, err := l.StartConnector("connector-1", ConnectorOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := l.WaitAvailable("orders-broker", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	open := func() *Session {
		s, err := l.Open("oto", "orders-broker", "incident")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	survivor, err := l.Dial(0, "orders-broker", open())
	if err != nil {
		t.Fatal(err)
	}
	defer survivor.Close()
	const n = 3000
	var wg sync.WaitGroup
	var failed atomic.Int64
	for w := 0; w < 32; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var s *Session
			for i := 0; i < n/32; i++ {
				if i%6 == 0 {
					s = open() // the example allows 8 flows per session
				}
				c, err := l.Dial(0, "orders-broker", s)
				if err != nil {
					failed.Add(1)
					continue
				}
				// An exchange, data still in flight, then the client is gone.
				echo(c, "hello")
				c.Write([]byte("half a message that nobody will read"))
				c.Close()
			}
		}()
	}
	wg.Wait()
	if f := failed.Load(); f > 0 {
		t.Fatalf("%d flows could not be opened", f)
	}
	time.Sleep(500 * time.Millisecond)
	if err := echo(survivor, "still here"); err != nil {
		t.Fatalf("a long-lived flow was cut after %d abrupt endings: %v", n, err)
	}
	if got := l.Relays[0].Relay.Stats()["tunnel_attached"]; got != 1 {
		t.Fatalf("the connector reconnected to relay 0 (%d attachments)", got)
	}
}

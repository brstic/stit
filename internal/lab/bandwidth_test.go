package lab

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// firehose sends to everyone who connects for as long as they read.
func firehose(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for buf := make([]byte, 32<<10); ; {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// One person pulls through as many flows as a session may have, another
// through one. On a full relay both get the same, and a revocation still
// arrives in time.
func TestAFullRelayIsSharedByPeopleNotByFlows(t *testing.T) {
	const capacity = 16 << 20
	source := firehose(t)
	l, _ := startWith(t, Options{RelayCapacity: capacity, Edit: func(src string) string {
		src = strings.Replace(src, "  window: {days: [mon, tue, wed, thu, fri], from: \"07:00\", to: \"20:00\", timezone: Europe/Belgrade}\n", "", 1)
		return SetDestination(SetDestination(src, "orders-db", source), "admin-ssh", source)
	}}, 1)
	if err := l.WaitAvailable("admin-ssh", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	var ended atomic.Int64
	pull := func(user, service string, flows int) *atomic.Int64 {
		s, err := l.Open(user, service, "maintenance")
		if err != nil {
			t.Fatal(err)
		}
		var got atomic.Int64
		for range flows {
			c, err := l.Dial(0, service, s)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			go func() {
				buf := make([]byte, 32<<10)
				for {
					n, err := io.ReadAtLeast(c, buf, 1)
					got.Add(int64(n))
					if err != nil {
						if user == "mila" {
							ended.Add(1)
						}
						return
					}
				}
			}()
		}
		return &got
	}
	const many = 4
	mila, oto := pull("mila", "orders-db", many), pull("oto", "admin-ssh", 1)
	time.Sleep(500 * time.Millisecond) // the buffers on the way fill
	m0, o0, begin := mila.Load(), oto.Load(), time.Now()
	time.Sleep(2 * time.Second)
	m, o, took := mila.Load()-m0, oto.Load()-o0, time.Since(begin)
	part := float64(o) / float64(m+o)
	used := float64(m+o) / (capacity * took.Seconds())
	t.Logf("one flow got %.2f of the relay beside %d of another person; %.2f of its capacity was used", part, many, used)
	if part < 0.42 || part > 0.58 {
		t.Errorf("the person with one flow got %.2f", part)
	}
	if used < 0.8 || used > 1.1 {
		t.Errorf("%.2f of the capacity was used", used)
	}

	begin = time.Now()
	if r := l.H.Do("oto", "POST", "/v1/subjects/mila/revoke", map[string]string{"reason": "test"}, l.H.WithProof("oto")); r.Status >= 300 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	for ended.Load() < many {
		if time.Since(begin) > 10*time.Second {
			t.Fatalf("%d of %d flows ended", ended.Load(), many)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("revoked on the full relay in %v", time.Since(begin))
}

// Someone who stops reading does not keep a revoked flow: the relay lets go
// of it and of what it still held for them.
func TestARevokedFlowEndsForWhoeverDoesNotRead(t *testing.T) {
	l, _ := startWith(t, Options{Edit: func(src string) string { return SetDestination(src, "orders-db", firehose(t)) }}, 1)
	s, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.Dial(0, "orders-db", s)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(500 * time.Millisecond) // every buffer on the way is full
	active := func() int64 { return l.Relays[0].Relay.Stats()["active"] }
	if active() != 1 {
		t.Fatalf("%d flows", active())
	}
	if r := l.H.Do("oto", "POST", "/v1/subjects/mila/revoke", map[string]string{"reason": "test"}, l.H.WithProof("oto")); r.Status >= 300 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	for begin := time.Now(); active() != 0; time.Sleep(5 * time.Millisecond) {
		if time.Since(begin) > 5*time.Second {
			t.Fatal("the relay still holds the revoked flow")
		}
	}
}

// A service that says all it has to say and closes is heard to the end, also
// by a slow user, and whether or not the user closed their direction before.
func TestACleanEndLosesNothing(t *testing.T) {
	const size = 6 << 20 // more than is held on the way
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.Write(bytes.Repeat([]byte("0123456789abcdef"), size/16))
				c.(*net.TCPConn).CloseWrite()
				io.Copy(io.Discard, c)
				c.Close()
			}()
		}
	}()
	l, _ := startWith(t, Options{Edit: func(src string) string { return SetDestination(src, "orders-db", ln.Addr().String()) }}, 1)
	for _, closed := range []bool{false, true} {
		s, err := l.Open("mila", "orders-db", "maintenance")
		if err != nil {
			t.Fatal(err)
		}
		c, err := l.Dial(0, "orders-db", s)
		if err != nil {
			t.Fatal(err)
		}
		if closed {
			c.CloseWrite()
		}
		time.Sleep(300 * time.Millisecond)
		c.SetDeadline(time.Now().Add(20 * time.Second))
		total, buf := 0, make([]byte, 64<<10)
		for {
			n, err := io.ReadFull(c, buf)
			total += n
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			if err != nil {
				t.Fatalf("after %d bytes: %v", total, err)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if total != size {
			t.Errorf("own direction closed %v: %d of %d bytes", closed, total, size)
		}
		c.Close()
	}
}

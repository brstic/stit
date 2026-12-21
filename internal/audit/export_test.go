package audit

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/store"
)

func trail(t *testing.T, st store.Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		err := st.Tx(context.Background(), "workshop", func(tx store.Tx) error {
			return tx.AppendAudit(&store.AuditEvent{Source: "test", Actor: "mila", Action: "session.create", Resource: "service/orders-db", Outcome: "ok", Detail: json.RawMessage(`{"n":` + strconv.Itoa(i) + `}`)})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

type sinkFunc func([]store.AuditEvent) error

func (f sinkFunc) Send(_ context.Context, e []store.AuditEvent) error { return f(e) }

func TestExportSendsEverythingInOrder(t *testing.T) {
	st := store.NewMemory()
	trail(t, st, 25)
	var got []int64
	fail := false
	e := &Exporter{Store: st, Clock: time.Now, Batch: 10, Sink: sinkFunc(func(evs []store.AuditEvent) error {
		if fail {
			return errors.New("down")
		}
		for i := range evs {
			if evs[i].Hash != evs[i].ChainHash() {
				t.Errorf("event %d does not verify at the receiver", evs[i].Seq)
			}
			got = append(got, evs[i].Seq)
		}
		return nil
	})}
	run := func(want int, ok bool) {
		t.Helper()
		if n, err := e.Run(context.Background(), "workshop"); n != want || (err == nil) != ok {
			t.Fatalf("sent %d, %v", n, err)
		}
	}
	run(25, true)
	run(0, true)
	trail(t, st, 3)
	fail = true
	run(0, false)
	fail = false
	run(3, true)
	for i, seq := range got {
		if seq != int64(i+1) {
			t.Fatalf("out of order or missing: %v", got)
		}
	}
	if len(got) != 28 {
		t.Fatalf("%d events", len(got))
	}
	// Another organisation has a cursor of its own.
	if n, err := e.Run(context.Background(), "other"); n != 0 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
}

func TestExportOverHTTPS(t *testing.T) {
	var body, auth string
	status := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, auth = string(b), r.Header.Get("Authorization")
		if status == 302 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	at := time.Date(2026, 12, 22, 9, 0, 0, 250e6, time.UTC)
	evs := []store.AuditEvent{{Seq: 1, Time: at, Action: "a", Outcome: "ok"}, {Seq: 2, Time: at, Action: "b", Outcome: "deny"}}
	h := &HTTPSink{URL: srv.URL, Authorization: "Splunk token", Client: srv.Client()}
	if err := h.Send(context.Background(), evs); err != nil || strings.Count(body, "\n") != 2 || auth != "Splunk token" {
		t.Fatalf("%v %q %q", err, body, auth)
	}
	h.HEC = true
	if err := h.Send(context.Background(), evs); err != nil || !strings.Contains(body, `"time":1797930000.250`) || !strings.Contains(body, `"sourcetype":"stit:audit"`) {
		t.Fatalf("%v %q", err, body)
	}
	for _, status = range []int{302, 400, 503} {
		if err := h.Send(context.Background(), evs); err == nil {
			t.Fatalf("%d counted as delivered", status)
		}
	}
}

func TestExportOverSyslog(t *testing.T) {
	web := httptest.NewUnstartedServer(nil) // for its certificate
	web.StartTLS()
	defer web.Close()
	pool := x509.NewCertPool()
	pool.AddCert(web.Certificate())
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var msgs []string
	breakOff := false
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			quit := breakOff
			mu.Unlock()
			r := bufio.NewReader(c)
			for {
				n, err := r.ReadString(' ')
				if err != nil {
					break
				}
				size, _ := strconv.Atoi(strings.TrimSpace(n))
				m := make([]byte, size)
				if _, err := io.ReadFull(r, m); err != nil {
					break
				}
				if quit {
					raw := c.(*tls.Conn).NetConn().(*net.TCPConn)
					raw.SetLinger(0)
					raw.Close()
					break
				}
				mu.Lock()
				msgs = append(msgs, string(m))
				mu.Unlock()
			}
			c.Close()
		}
	}()
	s := &SyslogSink{Address: ln.Addr().String(), TLS: &tls.Config{RootCAs: pool, ServerName: "example.com"}, Host: "control 1", MaxMessage: 1000}
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	evs := []store.AuditEvent{
		{Seq: 1, Time: at, Action: "session.create", Outcome: "ok", Detail: json.RawMessage(`{"line":"a\nb"}`)},
		{Seq: 2, Time: at, Action: "session.deny", Outcome: "deny", Detail: json.RawMessage(`"` + strings.Repeat("x", 5000) + `"`)},
	}
	if err := s.Send(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(msgs) != 2 || !strings.HasPrefix(msgs[0], "<110>1 2026-12-22T09:00:00.000000Z control_1 stit - session.create - {") || strings.Contains(msgs[0], "\n") ||
		!strings.HasPrefix(msgs[1], "<108>1 ") || !strings.Contains(msgs[1], `"omittedBytes":5002`) {
		t.Fatalf("%q", msgs)
	}
	breakOff = true
	mu.Unlock()
	if err := s.Send(context.Background(), evs); err == nil {
		t.Fatal("a receiver that broke off counted as delivered")
	}
	s.TLS = &tls.Config{ServerName: "example.com"}
	if err := s.Send(context.Background(), evs); err == nil {
		t.Fatal("an unknown receiver was accepted")
	}
}

// TestExportToRsyslog sends to a real rsyslog (scripts/siem-rsyslog.sh).
func TestExportToRsyslog(t *testing.T) {
	addr, file := os.Getenv("STIT_TEST_SYSLOG"), os.Getenv("STIT_TEST_SYSLOG_FILE")
	if addr == "" {
		t.Skip("STIT_TEST_SYSLOG is not set")
	}
	raw, err := os.ReadFile(os.Getenv("STIT_TEST_SYSLOG_CA"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(raw)
	st := store.NewMemory()
	trail(t, st, 1200)
	e := &Exporter{Store: st, Clock: time.Now, Sink: &SyslogSink{Address: addr, TLS: &tls.Config{RootCAs: pool}, Host: "stit-test"}}
	if n, err := e.Run(context.Background(), "workshop"); err != nil || n != 1200 {
		t.Fatalf("%d %v", n, err)
	}
	var lines []string
	for i := 0; i < 50; i++ {
		out, _ := os.ReadFile(file)
		if lines = strings.Split(strings.TrimSpace(string(out)), "\n"); len(lines) >= 1200 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if len(lines) != 1200 {
		t.Fatalf("rsyslog wrote %d of 1200", len(lines))
	}
	seen := map[int64]bool{}
	for _, l := range lines {
		var ev store.AuditEvent
		if err := json.Unmarshal([]byte(strings.TrimSpace(l)), &ev); err != nil {
			t.Fatal(fmt.Errorf("%q: %w", l, err))
		}
		if ev.Hash != ev.ChainHash() {
			t.Fatalf("event %d was changed on the way", ev.Seq)
		}
		seen[ev.Seq] = true
	}
	if len(seen) != 1200 {
		t.Fatalf("%d different events", len(seen))
	}
}

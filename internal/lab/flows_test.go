package lab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/store"
)

// row is one measured step of a normal flow.
type row struct {
	Scenario string  `json:"scenario"`
	Step     string  `json:"step"`
	N        int     `json:"n"`
	P50ms    float64 `json:"p50_ms"`
	P95ms    float64 `json:"p95_ms"`
	MaxMs    float64 `json:"max_ms"`
	Limits   string  `json:"limits"`

	took []time.Duration
}

type report struct {
	mu   sync.Mutex
	rows []row
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// add records how long a step took. The same step of another run of the
// scenarios adds to the same row.
func (r *report) add(scenario, step, limits string, d []time.Duration) {
	if len(d) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.IndexFunc(r.rows, func(x row) bool { return x.Scenario == scenario && x.Step == step })
	if i < 0 {
		i = len(r.rows)
		r.rows = append(r.rows, row{Scenario: scenario, Step: step, Limits: limits})
	}
	x := &r.rows[i]
	x.took = append(x.took, d...)
	x.N, x.P50ms, x.P95ms, x.MaxMs = len(x.took), ms(percentile(x.took, 0.5)), ms(percentile(x.took, 0.95)), ms(percentile(x.took, 1))
}

// timed runs fn n times and returns how long each run took.
func timed(t *testing.T, n int, fn func(i int) error) []time.Duration {
	t.Helper()
	out := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		t0 := time.Now()
		if err := fn(i); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		out = append(out, time.Since(t0))
	}
	return out
}

// sshServer is a real SSH server that accepts one public key and answers
// exec requests.
func sshServer(t *testing.T, allowed ssh.PublicKey) (addr string, host ssh.PublicKey) {
	t.Helper()
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(key.Marshal(), allowed.Marshal()) {
			return nil, errors.New("unknown key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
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
				conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						nc.Reject(ssh.UnknownChannelType, "sessions only")
						continue
					}
					ch, rq, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for r := range rq {
							if r.Type != "exec" {
								r.Reply(false, nil)
								continue
							}
							var cmd struct{ Command string }
							ssh.Unmarshal(r.Payload, &cmd)
							r.Reply(true, nil)
							fmt.Fprintf(ch, "ran: %s\n", cmd.Command)
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), signer.PublicKey()
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func wsFrame(op byte, payload []byte, masked bool) []byte {
	out := []byte{0x80 | op}
	m := byte(0)
	if masked {
		m = 0x80
	}
	switch {
	case len(payload) < 126:
		out = append(out, m|byte(len(payload)))
	default:
		out = append(out, m|126, byte(len(payload)>>8), byte(len(payload)))
	}
	if !masked {
		return append(out, payload...)
	}
	key := []byte{7, 3, 9, 1}
	out = append(out, key...)
	for i, b := range payload {
		out = append(out, b^key[i%4])
	}
	return out
}

func wsRead(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1] & 0x7f)
	if n == 126 {
		var l [2]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(l[:]))
	}
	var key []byte
	if h[1]&0x80 != 0 {
		key = make([]byte, 4)
		if _, err := io.ReadFull(r, key); err != nil {
			return 0, nil, err
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	for i := range p {
		if key != nil {
			p[i] ^= key[i%4]
		}
	}
	return h[0] & 0x0f, p, nil
}

// shop is the application behind the gateway.
func shop() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<!doctype html><title>Workshop</title><h1>Workshop</h1>")
	})
	mux.HandleFunc("GET /products/{sku}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"sku": r.PathValue("sku"), "price": 2400000, "description": strings.Repeat("x", 8000)})
	})
	mux.HandleFunc("POST /cart/items", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "subject": r.Header.Get("Stit-Subject"), "bytes": len(body)})
	})
	mux.HandleFunc("POST /webhooks/payment", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /ws/notifications", func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAccept(r.Header.Get("Sec-WebSocket-Key")))
		for {
			op, p, err := wsRead(rw.Reader)
			if err != nil || op == 8 {
				return
			}
			c.Write(wsFrame(op, p, false))
		}
	})
	return mux
}

// T16: the ordinary work of the organisation passes through the protection
// and its duration is measured: the web shop, a WebSocket, SSH, the
// database, billing and a scheduled job. The limits in force are listed next
// to the numbers. The numbers describe the machine and the build of the run;
// they are a record of it, not a promise.
//
// The policy allows only a few sessions an hour, too few for a 95th
// percentile. STIT_T16_RUNS=n repeats everything n times, each time with a new
// organisation and the same limits, and reports the samples of all runs.
func TestT16NormalFlows(t *testing.T) {
	if _, err := Bin("stit-connector"); err != nil {
		t.Skip(err)
	}
	runs := 1
	if v := os.Getenv("STIT_T16_RUNS"); v != "" {
		var err error
		if runs, err = strconv.Atoi(v); err != nil || runs < 1 {
			t.Fatalf("STIT_T16_RUNS=%q is not a number of runs", v)
		}
	}
	rep := &report{}
	for i := range runs {
		if !t.Run("run "+strconv.Itoa(i+1), func(t *testing.T) { normalFlows(t, rep) }) {
			return
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "\n%-14s %-86s %5s %9s %9s %9s  %s\n", "scenario", "step", "n", "p50 ms", "p95 ms", "max ms", "limits in force")
	for _, r := range rep.rows {
		fmt.Fprintf(&out, "%-14s %-86s %5d %9.2f %9.2f %9.2f  %s\n", r.Scenario, r.Step, r.N, r.P50ms, r.P95ms, r.MaxMs, r.Limits)
	}
	t.Log(out.String())
	if dir := os.Getenv("STIT_REPORT_DIR"); dir != "" {
		raw, _ := json.MarshalIndent(map[string]any{"test": "T16", "at": time.Now().UTC().Format(time.RFC3339), "runs": runs, "rows": rep.rows}, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "t16.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func normalFlows(t *testing.T, rep *report) {
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	clientSigner, _ := ssh.NewSignerFromKey(clientKey)
	sshAddr, hostKey := sshServer(t, clientSigner.PublicKey())

	// The database behind orders-db is a real PostgreSQL when one listens
	// on TCP here; otherwise that scenario is skipped, and says so.
	var pgCfg *pgx.ConnConfig
	pgAddr := ""
	if url := os.Getenv("STIT_TEST_DATABASE_URL"); url != "" {
		if cfg, err := pgx.ParseConfig(url); err == nil {
			host := cfg.Host
			if strings.HasPrefix(host, "/") || host == "localhost" {
				host = "127.0.0.1"
			}
			addr := net.JoinHostPort(host, strconv.Itoa(int(cfg.Port)))
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				c.Close()
				pgCfg, pgAddr = cfg, addr
			}
		}
	}
	l, _ := startWith(t, Options{Edit: func(src string) string {
		src = SetDestination(src, "admin-ssh", sshAddr)
		if pgAddr != "" {
			src = SetDestination(src, "orders-db", pgAddr)
		}
		// The example lets operators in on working days, 07-20 h. The test
		// has to pass at any hour, so the window is taken out here; that the
		// window is enforced is tested with the decision engine.
		return strings.Replace(src, "  window: {days: [mon, tue, wed, thu, fri], from: \"07:00\", to: \"20:00\", timezone: Europe/Belgrade}\n", "", 1)
	}}, 1)
	if !strings.Contains(string(l.Source), sshAddr) || strings.Contains(string(l.Source), "window:") {
		t.Fatal("the example changed; the edits did not apply")
	}
	if err := l.WaitAvailable("admin-ssh", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}

	t.Run("web", func(t *testing.T) {
		app := httptest.NewServer(shop())
		defer app.Close()
		secret := []byte("whsec-lab")
		edge, err := l.StartGateway("gw-1", map[string]gateway.Backend{"shop-web": {URL: app.URL}}, func(ref string) ([]byte, bool) {
			return secret, ref == "secret:payment-webhook"
		})
		if err != nil {
			t.Fatal(err)
		}
		tlsCfg := &tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost, MinVersion: tls.VersionTLS13}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, MaxIdleConnsPerHost: 4}, Timeout: 10 * time.Second}
		defer client.CloseIdleConnections()
		do := func(method, path, token, ctype string, body []byte, hdr map[string]string) (*http.Response, []byte, error) {
			req, _ := http.NewRequest(method, "https://"+edge.Addr+path, bytes.NewReader(body))
			req.Host = PublicHost
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			if ctype != "" {
				req.Header.Set("Content-Type", ctype)
			}
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err != nil {
				return nil, nil, err
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			return resp, b, err
		}
		expect := func(status int) func(*http.Response, []byte, error) error {
			return func(resp *http.Response, b []byte, err error) error {
				if err != nil {
					return err
				}
				if resp.StatusCode != status {
					return fmt.Errorf("status %d %s %s", resp.StatusCode, resp.Header.Get("Stit-Reason"), b)
				}
				return nil
			}
		}
		// Warm up: connection, policy.
		if err := expect(200)(do("GET", "/", "", "", nil, nil)); err != nil {
			t.Fatal(err)
		}
		direct := &http.Client{Timeout: 5 * time.Second}
		base := timed(t, 300, func(i int) error {
			resp, err := direct.Get(app.URL + "/products/MF-" + strconv.Itoa(i))
			if err != nil {
				return err
			}
			io.Copy(io.Discard, resp.Body)
			return resp.Body.Close()
		})
		page := timed(t, 300, func(i int) error {
			return expect(200)(do("GET", "/products/MF-"+strconv.Itoa(i), "", "", nil, nil))
		})
		rep.add("web", "GET /products/{sku} straight to the application (no STIT, no TLS)", "—", base)
		rep.add("web", "GET /products/{sku} through the gateway (TLS 1.3, ≈ 8 KiB response)", "headers ≤ 16 KiB, response ≤ 8 MiB, 600 requests/min per client", page)
		cart := timed(t, 200, func(i int) error {
			resp, b, err := do("POST", "/cart/items", "token-c-77", "application/json", []byte(`{"sku":"MF-PRO-1","qty":2}`), nil)
			if e := expect(200)(resp, b, err); e != nil {
				return e
			}
			if !bytes.Contains(b, []byte(`"subject":"c-77"`)) {
				return fmt.Errorf("the application did not get the verified identity: %s", b)
			}
			return nil
		})
		rep.add("web", "POST /cart/items (signed-in customer, JSON schema)", "body ≤ 2 KiB, application/json only, fields per schema", cart)
		hook := timed(t, 100, func(i int) error {
			body := []byte(`{"type":"payment.confirmed","purchase":"p-` + strconv.Itoa(i) + `"}`)
			return expect(204)(do("POST", "/webhooks/payment", "", "application/json", body, map[string]string{"X-Payment-Signature": gateway.WebhookSignature(secret, body, time.Now())}))
		})
		rep.add("web", "POST /webhooks/payment (HMAC over the raw body)", "body ≤ 64 KiB, signature at most 300 s old", hook)
		// The limits are in force while the normal flow passes.
		for name, c := range map[string]struct {
			status int
			call   func() (*http.Response, []byte, error)
		}{
			"body over the route's limit": {413, func() (*http.Response, []byte, error) {
				return do("POST", "/cart/items", "token-c-77", "application/json", []byte(`{"sku":"A","qty":1,"pad":"`+strings.Repeat("x", 3000)+`"}`), nil)
			}},
			"field outside the schema": {422, func() (*http.Response, []byte, error) {
				return do("POST", "/cart/items", "token-c-77", "application/json", []byte(`{"sku":"A","qty":1,"admin":true}`), nil)
			}},
			"no sign-in on a private route": {401, func() (*http.Response, []byte, error) {
				return do("POST", "/cart/items", "", "application/json", []byte(`{"sku":"A","qty":1}`), nil)
			}},
			"a path the policy does not know": {404, func() (*http.Response, []byte, error) { return do("GET", "/admin", "token-c-77", "", nil, nil) }},
			"webhook with a wrong signature": {401, func() (*http.Response, []byte, error) {
				return do("POST", "/webhooks/payment", "", "application/json", []byte(`{}`), map[string]string{"X-Payment-Signature": "t=1,v1=00"})
			}},
		} {
			resp, b, err := c.call()
			if err != nil || resp.StatusCode != c.status {
				t.Errorf("%s: %v %v %s, want %d", name, err, resp, b, c.status)
			}
		}

		// WebSocket: upgrade with the customer's sign-in, then messages.
		ws, err := tls.Dial("tcp", edge.Addr, tlsCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ws.Close()
		t0 := time.Now()
		io.WriteString(ws, "GET /ws/notifications HTTP/1.1\r\nHost: "+PublicHost+"\r\nAuthorization: Bearer token-c-77\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		br := bufio.NewReader(ws)
		ws.SetDeadline(time.Now().Add(20 * time.Second))
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept("dGhlIHNhbXBsZSBub25jZQ==") {
			t.Fatalf("upgrade: %v %v", resp, err)
		}
		rep.add("websocket", "connection upgrade (TLS + identity check)", "signed-in users only", []time.Duration{time.Since(t0)})
		msgs := timed(t, 300, func(i int) error {
			msg := []byte(fmt.Sprintf(`{"seq":%d,"text":"%s"}`, i, strings.Repeat("n", 200)))
			if _, err := ws.Write(wsFrame(1, msg, true)); err != nil {
				return err
			}
			op, p, err := wsRead(br)
			if err != nil || op != 1 || !bytes.Equal(p, msg) {
				return fmt.Errorf("echo %d: op %d, %d bytes, %v", i, op, len(p), err)
			}
			return nil
		})
		rep.add("websocket", "≈ 220 B message round trip", "message ≤ 4 KiB, ≤ 10,000 messages, connection ≤ 3600 s", msgs)
		// One message over the limit ends the connection with 1009.
		ws.Write(wsFrame(1, bytes.Repeat([]byte("x"), 5000), true))
		for {
			op, p, err := wsRead(br)
			if err != nil {
				t.Fatalf("no close frame after an oversized message: %v", err)
			}
			if op == 8 {
				if code := binary.BigEndian.Uint16(p); code != 1009 {
					t.Fatalf("close code %d after an oversized message", code)
				}
				break
			}
		}
	})

	sshClient := func(c net.Conn) (*ssh.Client, error) {
		cc, chans, reqs, err := ssh.NewClientConn(c, "admin-ssh", &ssh.ClientConfig{User: "ops", Auth: []ssh.AuthMethod{ssh.PublicKeys(clientSigner)}, HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: 10 * time.Second})
		if err != nil {
			return nil, err
		}
		return ssh.NewClient(cc, chans, reqs), nil
	}
	run := func(c *ssh.Client, cmd string) error {
		s, err := c.NewSession()
		if err != nil {
			return err
		}
		defer s.Close()
		out, err := s.Output(cmd)
		if err != nil || string(out) != "ran: "+cmd+"\n" {
			return fmt.Errorf("%q: %q %v", cmd, out, err)
		}
		return nil
	}

	t.Run("ssh", func(t *testing.T) {
		var held *Session
		setup := timed(t, 3, func(i int) error {
			s, err := l.Open("oto", "admin-ssh", "maintenance")
			if err != nil {
				return fmt.Errorf("%w %s", err, s.Result.Raw)
			}
			c, err := l.Dial(i%2, "admin-ssh", s)
			if err != nil {
				return err
			}
			cl, err := sshClient(c)
			if err != nil {
				return err
			}
			defer cl.Close()
			held = s
			return run(cl, "uptime")
		})
		rep.add("ssh", "session request to first executed command (decision, grant, tunnel, SSH handshake)", "session ≤ 3600 s, registered device required, 10 sessions/h per person", setup)
		c, err := l.Dial(0, "admin-ssh", held)
		if err != nil {
			t.Fatal(err)
		}
		cl, err := sshClient(c)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		cmds := timed(t, 100, func(i int) error { return run(cl, "df -h /var/"+strconv.Itoa(i)) })
		rep.add("ssh", "command over an open connection", "at most 2 flows per session, closed after 900 s idle", cmds)
		// The session carries two flows; the third is refused.
		c2, err := l.Dial(1, "admin-ssh", held)
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		_, err = l.Dial(0, "admin-ssh", held)
		if status, reason := refusal(err); status != 429 || reason != "flow_limit" {
			t.Fatalf("third flow of one session: %d %q %v", status, reason, err)
		}
	})

	t.Run("database", func(t *testing.T) {
		if pgCfg == nil {
			t.Skip("no PostgreSQL reachable over TCP (STIT_TEST_DATABASE_URL); the database flow was not measured")
		}
		s, err := l.Open("mila", "orders-db", "maintenance")
		if err != nil {
			t.Fatal(err, string(s.Result.Raw))
		}
		cfg := pgCfg.Copy()
		cfg.Host, cfg.TLSConfig, cfg.Fallbacks = "orders-db", nil, nil
		// The name is the service's; where it lives is the connector's
		// business, not the client's.
		cfg.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"192.0.2.1"}, nil }
		cfg.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, _, err := l.Pool().Dial(ctx, "orders-db", s.Grant, s.Audience, s.Key)
			return c, err
		}
		ctx := context.Background()
		var conn *pgx.Conn
		connect := timed(t, 1, func(int) error {
			var err error
			conn, err = pgx.ConnectConfig(ctx, cfg)
			return err
		})
		defer conn.Close(ctx)
		rep.add("database", "connect to PostgreSQL through the tunnel (tunnel + database login)", "session ≤ 1800 s, sign-in ≤ 900 s old, 6 sessions/h per person, critical service: lease ≤ 60 s", connect)
		if _, err := conn.Exec(ctx, "create temp table t16 (id int primary key, note text)"); err != nil {
			t.Fatal(err)
		}
		ins := timed(t, 200, func(i int) error {
			_, err := conn.Exec(ctx, "insert into t16 values ($1, $2)", i, strings.Repeat("r", 100))
			return err
		})
		rep.add("database", "INSERT of one row", "—", ins)
		sel := timed(t, 200, func(i int) error {
			var n int
			var note string
			if err := conn.QueryRow(ctx, "select id, note from t16 where id = $1", i).Scan(&n, &note); err != nil {
				return err
			}
			if n != i || len(note) != 100 {
				return fmt.Errorf("row %d: %d %q", i, n, note)
			}
			return nil
		})
		rep.add("database", "SELECT by key", "—", sel)
		bulk := timed(t, 5, func(int) error {
			rows, err := conn.Query(ctx, "select g, repeat('d', 1000) from generate_series(1, 2000) g")
			if err != nil {
				return err
			}
			n := 0
			for rows.Next() {
				n++
			}
			rows.Close()
			if n != 2000 || rows.Err() != nil {
				return fmt.Errorf("%d rows, %v", n, rows.Err())
			}
			return nil
		})
		rep.add("database", "read 2,000 rows (≈ 2 MB) through the tunnel", "—", bulk)
	})

	t.Run("scheduled job", func(t *testing.T) {
		// The nightly backup is a task its operator delegated to an agent:
		// one tool, a budget, a deadline, a key of its own.
		job := &task{Key: newKey()}
		r := l.H.Do("oto", "POST", "/v1/delegations", map[string]any{"agent": "backup-bot", "task": "nightly backup of the admin host", "tools": []string{"connect:admin-ssh"}, "budget": 6, "minutes": 600, "jwk": job.jwk()})
		if r.Status != 201 {
			t.Fatalf("delegation: %d %s", r.Status, r.Raw)
		}
		job.ID = r.Body["id"].(string)
		runner := identity.Workload(TrustDomain, Tenant, Environment, "backup-runner")
		once := func(i int) error {
			s := l.Peer(runner, "POST", "/v1/delegations/"+job.ID+"/sessions", map[string]any{"service": "admin-ssh", "purpose": "backup", "jwk": job.jwk()}, job.proof())
			if s.Status != 201 {
				return fmt.Errorf("session: %d %s", s.Status, s.Raw)
			}
			c, _, err := l.Pool().Dial(context.Background(), "admin-ssh", s.Body["grant"].(string), s.Body["audience"].(string), job.Key)
			if err != nil {
				return err
			}
			cl, err := sshClient(c)
			if err != nil {
				return err
			}
			defer cl.Close()
			return run(cl, "backup --run "+strconv.Itoa(i))
		}
		runs := timed(t, 5, once)
		rep.add("scheduled job", "one run: task session, tunnel, SSH, command", "tool connect:admin-ssh only, budget 6 sessions, deadline 600 min, purpose backup", runs)
		// The job cannot do anything else, and not more than its budget.
		if s := l.Peer(runner, "POST", "/v1/delegations/"+job.ID+"/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance", "jwk": job.jwk()}, job.proof()); s.Status != 403 || s.Code() != "tool_not_delegated" {
			t.Fatalf("the backup job reached for the database: %d %s", s.Status, s.Raw)
		}
		if err := once(5); err != nil {
			t.Fatalf("sixth run, within the budget: %v", err)
		}
		if err := once(6); err == nil || !strings.Contains(err.Error(), "delegation_budget_exhausted") {
			t.Fatalf("seventh run, over the budget: %v", err)
		}
		if evs := l.H.Do("ana", "GET", "/v1/audit?actor=agent:backup-bot&limit=50", nil); len(evs.Body["events"].([]any)) < 6 {
			t.Fatalf("the job's sessions are not on the record: %s", evs.Raw)
		}
	})

	t.Run("billing", func(t *testing.T) {
		b := business(t, BusinessOptions{})
		const n = 20
		if err := b.LicenseData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
			for i := 0; i < n; i++ {
				if err := broker.SeedPurchase(tx, broker.Purchase{PurchaseID: fmt.Sprintf("p-n%02d", i), Owner: "c-77", Product: "motoflasher-pro", Amount: 2400000, Currency: "RSD"}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		pay := timed(t, n, func(i int) error { return b.Pay("payment.confirmed", fmt.Sprintf("p-n%02d", i), 2400000) })
		rep.add("billing", "payment confirmation from the provider (HMAC, ledger entry, signed receipt)", "amount must match the purchase, notification at most 5 min old", pay)
		licences := map[string]bool{}
		issued := timed(t, n, func(i int) error {
			b.H.Advance(13 * time.Second)
			if i%4 == 0 {
				b.Sync()
			}
			r := b.Do(issue("c-77", fmt.Sprintf("p-n%02d", i)))
			if r.Status != 200 {
				return fmt.Errorf("%d %s", r.Status, r.Raw)
			}
			lic, _ := r.Row()["license"].(string)
			if _, err := broker.VerifyLicense(lic, b.EntitleKeys); err != nil {
				return err
			}
			licences[lic] = true
			return nil
		})
		if len(licences) != n {
			t.Fatalf("%d distinct licences for %d purchases", len(licences), n)
		}
		rep.add("billing", "licence issuance (grant, broker, isolated signer, record)", "at most one licence per paid purchase, critical broker: lease ≤ 60 s", issued)
		refunds := timed(t, 10, func(i int) error {
			b.H.Advance(7 * time.Second)
			order := fmt.Sprintf("o-b%02d", i)
			if err := b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
				return broker.SeedOrder(tx, broker.Order{OrderID: order, Owner: "c-77", Status: "paid", Total: 90000, Currency: "RSD", Day: "2026-12-17", Paid: true, RecipientConfirmed: true})
			}); err != nil {
				return err
			}
			r := b.Do(refund("sava", order, 30000, "refund-"+order))
			if r.Status != 200 {
				return fmt.Errorf("%s: %d %s", order, r.Status, r.Raw)
			}
			return nil
		})
		rep.add("billing", "refund below the approval threshold", "≤ 5,000,000 per refund, second-person approval above 500,000, 10/min per person, 50,000,000 per day", refunds)
		if signed, recorded := b.licenses(t); signed != n || recorded != n {
			t.Fatalf("%d signed, %d recorded for %d purchases", signed, recorded, n)
		}
	})
}

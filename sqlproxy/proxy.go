package sqlproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/policy"
)

const (
	protocolSSL    = 80877103
	protocolGSS    = 80877104
	protocolCancel = 80877102

	maxStartup = 10 << 10
	maxText    = 1 << 20 // a statement's text
	maxControl = 1 << 20 // a buffered message of the server
)

// Database is one database behind the proxy.
type Database struct {
	Service  string
	Upstream string
	// UpstreamTLS, when set, is required of the database.
	UpstreamTLS *tls.Config
	// ClientTLS, when set, is offered to clients that ask for TLS.
	ClientTLS *tls.Config
}

// Proxy enforces the SQL rule of the policy on connections to databases.
//
// The proxy decides on the text of every statement; the database session
// repeats the parts it can (read only, statement timeout); the database
// role stays what it was. Authentication is between client and database and
// passes through unchanged. Statement texts are never recorded: a refusal
// is an event with its reason, the groups and a fingerprint without values.
type Proxy struct {
	Source enforce.Source
	Events func(audit.Event)
	Log    *slog.Logger

	mu    sync.Mutex
	stats map[string]int64
}

// Stats returns counters by outcome.
func (p *Proxy) Stats() map[string]int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int64, len(p.stats))
	for k, v := range p.stats {
		out[k] = v
	}
	return out
}

func (p *Proxy) count(k string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stats == nil {
		p.stats = map[string]int64{}
	}
	p.stats[k]++
}

// rule returns what the active policy allows on service right now.
func (p *Proxy) rule(service string) (*policy.SQLRule, string, *Refusal) {
	act := p.Source.Current()
	if act == nil {
		return nil, "", refuse(ReasonNoRule, "no verified policy is active")
	}
	if e := act.Engine; e != nil && !e.NotAfter.IsZero() && !time.Now().Before(e.NotAfter) {
		return nil, "", refuse(ReasonNoRule, "the policy has expired")
	}
	s := act.Set.Services[service]
	if s == nil || s.Spec.SQL == nil {
		return nil, "", refuse(ReasonNoRule, "the policy has no sql rule for %s", service)
	}
	if s.Spec.Critical && !p.Source.LeaseValid() {
		return nil, "", refuse(ReasonNoRule, "%s is critical and the lease has ended", service)
	}
	return s.Spec.SQL, act.Set.Tenant, nil
}

// Serve accepts connections for db until ctx ends.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener, db Database) error {
	go func() { <-ctx.Done(); ln.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.handle(ctx, c, db)
		}()
	}
}

// session is one client connection.
type session struct {
	p        *Proxy
	db       Database
	rule     *policy.SQLRule
	allowed  Allowed
	tenant   string
	user     string
	database string
	id       string
	nonce    string

	client net.Conn
	cr     *bufio.Reader
	wmu    sync.Mutex // guards writes to client
	server net.Conn
	sr     *bufio.Reader

	cancelKey []byte

	rmu      sync.Mutex
	refusals []*Refusal // indexed by the number in the marker

	rows, bytes atomic.Int64
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *session) event(typ, reason string, detail map[string]any) {
	if s.p.Events == nil {
		return
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["user"], detail["database"] = s.user, s.database
	s.p.Events(audit.Event{ID: randomHex(16), Time: time.Now().Unix(), Type: typ, Tenant: s.tenant, Service: s.db.Service, Reason: reason, Flow: s.id, Detail: detail})
}

func (p *Proxy) handle(ctx context.Context, c net.Conn, db Database) {
	defer c.Close()
	s := &session{p: p, db: db, client: c, id: randomHex(8), nonce: randomHex(16)}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	params, cancel, err := s.startup()
	if err != nil {
		var r *Refusal
		if errors.As(err, &r) {
			p.count(r.Code)
			s.event("sql.refused", r.Code, map[string]any{"stage": "startup"})
			s.fatal(r)
		}
		return
	}
	if cancel != nil {
		// The secret in it is the database's own; the database decides.
		p.count("cancel")
		s.sendCancel(ctx, cancel)
		return
	}
	rule, tenant, r := p.rule(db.Service)
	s.tenant = tenant
	if r != nil {
		p.count(r.Code)
		s.event("sql.refused", r.Code, map[string]any{"stage": "startup"})
		s.fatal(r)
		return
	}
	s.rule, s.allowed = rule, NewAllowed(rule.Groups)
	if s.server, err = s.dial(ctx); err != nil {
		p.count("upstream_unreachable")
		if p.Log != nil {
			p.Log.Warn("database not reached", "service", db.Service, "error", err)
		}
		s.fatal(refuse("sql_upstream_unreachable", "the database cannot be reached"))
		return
	}
	defer s.server.Close()
	s.sr = bufio.NewReaderSize(s.server, 32<<10)
	if _, err := s.server.Write(params); err != nil {
		return
	}
	if err := s.authenticate(); err != nil {
		var r *Refusal
		if errors.As(err, &r) {
			p.count(r.Code)
			s.event("sql.refused", r.Code, map[string]any{"stage": "session"})
			s.fatal(r)
		}
		return
	}
	c.SetDeadline(time.Time{})
	s.server.SetDeadline(time.Time{})
	p.count("opened")
	s.event("sql.open", "ok", map[string]any{"groups": rule.Groups})

	done := make(chan struct{})
	var once sync.Once
	end := func(why error) {
		once.Do(func() {
			var r *Refusal
			if errors.As(why, &r) {
				p.count(r.Code)
				s.event("sql.ended", r.Code, nil)
				s.fatal(r)
			}
			c.Close()
			s.server.Close()
			close(done)
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); end(s.fromClient()) }()
	go func() { defer wg.Done(); end(s.fromServer(ctx)) }()
	go func() {
		// A connection lives under the rule it was opened with: when the
		// rule changes, the policy expires or the lease of a critical
		// service ends, so does the connection.
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				end(nil)
				return
			case <-t.C:
				if r := s.stillValid(); r != nil {
					end(r)
					return
				}
			}
		}
	}()
	wg.Wait()
	s.event("sql.close", "closed", map[string]any{"rows": s.rows.Load(), "bytes": s.bytes.Load()})
}

func (s *session) stillValid() *Refusal {
	now, _, r := s.p.rule(s.db.Service)
	if r != nil {
		return r
	}
	if now != s.rule && !reflect.DeepEqual(now, s.rule) {
		return refuse(ReasonPolicy, "the sql rule of %s changed; connect again", s.db.Service)
	}
	return nil
}

func (s *session) dial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", s.db.Upstream)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if s.db.UpstreamTLS == nil {
		return c, nil
	}
	req := binary.BigEndian.AppendUint32(nil, 8)
	req = binary.BigEndian.AppendUint32(req, protocolSSL)
	var b [1]byte
	if _, err = c.Write(req); err == nil {
		_, err = io.ReadFull(c, b[:])
	}
	if err == nil && b[0] != 'S' {
		err = errors.New("the database does not offer TLS")
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	tc := tls.Client(c, s.db.UpstreamTLS)
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

func (s *session) sendCancel(ctx context.Context, packet []byte) {
	c, err := s.dial(ctx)
	if err != nil {
		return
	}
	defer c.Close()
	c.Write(packet)
	io.Copy(io.Discard, io.LimitReader(c, 1)) // the server closes when done
}

// startup reads the client's first packets. It returns the startup packet
// to send on, or a cancel request.
func (s *session) startup() (start, cancel []byte, err error) {
	s.cr = bufio.NewReaderSize(s.client, 32<<10)
	for tries := 0; tries < 4; tries++ {
		var head [8]byte
		if _, err := io.ReadFull(s.cr, head[:]); err != nil {
			return nil, nil, err
		}
		n, code := binary.BigEndian.Uint32(head[:4]), binary.BigEndian.Uint32(head[4:])
		if n < 8 || n > maxStartup {
			return nil, nil, errors.New("not the PostgreSQL protocol")
		}
		packet := make([]byte, n)
		copy(packet, head[:])
		if _, err := io.ReadFull(s.cr, packet[8:]); err != nil {
			return nil, nil, err
		}
		switch {
		case code == protocolGSS:
			if _, err := s.client.Write([]byte{'N'}); err != nil {
				return nil, nil, err
			}
		case code == protocolSSL:
			if s.cr.Buffered() > 0 {
				// Bytes sent before TLS must not be taken for bytes
				// protected by it.
				return nil, nil, errors.New("data before the TLS answer")
			}
			if _, encrypted := s.client.(*tls.Conn); s.db.ClientTLS == nil || encrypted {
				if _, err := s.client.Write([]byte{'N'}); err != nil {
					return nil, nil, err
				}
				continue
			}
			if _, err := s.client.Write([]byte{'S'}); err != nil {
				return nil, nil, err
			}
			tc := tls.Server(s.client, s.db.ClientTLS)
			if err := tc.Handshake(); err != nil {
				return nil, nil, err
			}
			s.client = tc
			s.cr = bufio.NewReaderSize(tc, 32<<10)
		case code == protocolCancel:
			return nil, packet, nil
		case code>>16 == 3:
			if err := s.startParams(packet[8:]); err != nil {
				return nil, nil, err
			}
			return packet, nil, nil
		default:
			return nil, nil, refuse(ReasonProtocol, "protocol version %d.%d", code>>16, code&0xffff)
		}
	}
	return nil, nil, errors.New("no startup packet")
}

func (s *session) startParams(b []byte) error {
	if len(b) == 0 || b[len(b)-1] != 0 {
		return refuse(ReasonProtocol, "malformed startup packet")
	}
	fields := strings.Split(string(b[:len(b)-1]), "\x00")
	// key, value, ..., and the empty string before the final terminator
	if len(fields)%2 != 1 || fields[len(fields)-1] != "" {
		return refuse(ReasonProtocol, "malformed startup packet")
	}
	for i := 0; i+1 < len(fields); i += 2 {
		k, v := fields[i], fields[i+1]
		switch k {
		case "user":
			s.user = v
		case "database":
			s.database = v
		default:
			if !SettingAllowed(k, v) {
				return refuse(ReasonSetting, "%s at connection start", k)
			}
		}
	}
	if s.database == "" {
		s.database = s.user
	}
	return nil
}

type message struct {
	typ  byte
	body []byte
}

func readMessage(r *bufio.Reader, limit int) (message, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return message{}, err
	}
	n := int(binary.BigEndian.Uint32(h[1:])) - 4
	if n < 0 || n > limit {
		return message{}, refuse(ReasonProtocol, "message %q of %d bytes", h[0], n)
	}
	m := message{typ: h[0], body: make([]byte, n)}
	_, err := io.ReadFull(r, m.body)
	return m, err
}

func (m message) encode() []byte {
	out := make([]byte, 0, 5+len(m.body))
	out = append(out, m.typ)
	out = binary.BigEndian.AppendUint32(out, uint32(len(m.body)+4))
	return append(out, m.body...)
}

func (s *session) toClient(m message) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_, err := s.client.Write(m.encode())
	return err
}

func errorMessage(severity, state string, r *Refusal) message {
	var b bytes.Buffer
	for _, f := range [][2]string{{"S", severity}, {"V", severity}, {"C", state}, {"M", "STIT: " + r.Detail}, {"D", r.Code}} {
		b.WriteString(f[0] + strings.ReplaceAll(f[1], "\x00", "") + "\x00")
	}
	b.WriteByte(0)
	return message{'E', b.Bytes()}
}

func (s *session) fatal(r *Refusal) {
	s.client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	s.toClient(errorMessage("FATAL", "42501", r))
}

// authenticate relays the authentication, and before the client hears that
// the session is ready sets the limits the database itself enforces.
func (s *session) authenticate() error {
	for {
		m, err := readMessage(s.sr, maxControl)
		if err != nil {
			return err
		}
		switch m.typ {
		case 'R':
			if err := s.toClient(m); err != nil {
				return err
			}
			if len(m.body) < 4 {
				return refuse(ReasonProtocol, "malformed authentication")
			}
			switch binary.BigEndian.Uint32(m.body) {
			case 0, 12: // ok, SASL final: nothing to answer
			default:
				a, err := readMessage(s.cr, 64<<10)
				if err != nil {
					return err
				}
				if a.typ != 'p' {
					return refuse(ReasonProtocol, "message %q during authentication", a.typ)
				}
				if _, err := s.server.Write(a.encode()); err != nil {
					return err
				}
			}
		case 'Z':
			if err := s.limits(); err != nil {
				return err
			}
			return s.toClient(m)
		case 'K':
			s.cancelKey = m.body
			if err := s.toClient(m); err != nil {
				return err
			}
		case 'E':
			s.toClient(m)
			return errors.New("the database refused the connection")
		default:
			if r := s.parameter(m); r != nil {
				return r
			}
			if err := s.toClient(m); err != nil {
				return err
			}
		}
	}
}

func (s *session) limits() error {
	sql := "SET statement_timeout = " + strconv.Itoa(s.rule.StatementTimeoutSeconds*1000)
	if s.allowed.ReadOnly() {
		sql += "; SET default_transaction_read_only = on"
	}
	if _, err := s.server.Write(message{'Q', append([]byte(sql), 0)}.encode()); err != nil {
		return err
	}
	for {
		m, err := readMessage(s.sr, maxControl)
		if err != nil {
			return err
		}
		switch m.typ {
		case 'E':
			return refuse(ReasonSetting, "the database did not accept the session limits")
		case 'Z':
			return nil
		case 'S':
			// The change to read only that was just asked for is reported
			// here; anything else is checked as always.
			if r := s.parameter(m); r != nil {
				return r
			}
			if err := s.toClient(m); err != nil {
				return err
			}
		}
	}
}

// Encodings in which a byte of a character can look like a quote or a
// backslash.
var ambiguous = map[string]bool{"SJIS": true, "SHIFT_JIS_2004": true, "BIG5": true, "GBK": true, "UHC": true, "GB18030": true, "JOHAB": true}

// parameter watches what the server reports about the session: whatever way
// it changed, the proxy must still read statements as the server does.
func (s *session) parameter(m message) *Refusal {
	if m.typ != 'S' {
		return nil
	}
	f := strings.Split(string(m.body), "\x00")
	if len(f) < 2 {
		return refuse(ReasonProtocol, "malformed parameter status")
	}
	switch {
	case f[0] == "client_encoding" && ambiguous[strings.ToUpper(f[1])],
		f[0] == "standard_conforming_strings" && f[1] != "on":
		return refuse(ReasonSetting, "%s = %s", f[0], f[1])
	}
	return nil
}

// substitute is a statement that fails, at parse time and with a text only
// this session can recognise. Sent in place of a refused one it keeps the
// order of answers and the state of the transaction exactly as the server
// sees them.
func (s *session) substitute(r *Refusal) string {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	s.refusals = append(s.refusals, r)
	return "SELECT CAST('stit:" + s.nonce + ":" + strconv.Itoa(len(s.refusals)-1) + ":' AS integer)"
}

// refusalIn finds the refusal behind a server error.
func (s *session) refusalIn(body []byte) *Refusal {
	_, rest, ok := bytes.Cut(body, []byte("stit:"+s.nonce+":"))
	if !ok {
		return nil
	}
	num, _, _ := bytes.Cut(rest, []byte(":"))
	i, err := strconv.Atoi(string(num))
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if err != nil || i < 0 || i >= len(s.refusals) {
		return nil
	}
	return s.refusals[i]
}

func (s *session) check(text string) *Refusal {
	if r := s.stillValid(); r != nil {
		return r
	}
	groups, r := Check(text, s.allowed)
	if r == nil {
		s.p.count("statements")
		return nil
	}
	s.p.count(r.Code)
	s.event("sql.refused", r.Code, map[string]any{"needs": groups, "fingerprint": Fingerprint(text)})
	return r
}

func cstring(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

func (s *session) fromClient() error {
	for {
		h, err := s.cr.Peek(5)
		if err != nil {
			return err
		}
		n := int64(binary.BigEndian.Uint32(h[1:])) + 1
		if n < 5 {
			return refuse(ReasonProtocol, "malformed message")
		}
		switch h[0] {
		case 'Q', 'P':
			m, err := readMessage(s.cr, maxText)
			if err != nil {
				return err
			}
			if err := s.statement(&m); err != nil {
				return err
			}
			if _, err := s.server.Write(m.encode()); err != nil {
				return err
			}
		case 'B', 'D', 'E', 'C', 'H', 'S', 'X', 'd', 'c', 'f':
			// Values, portals and data of statements already checked.
			if _, err := io.CopyN(s.server, s.cr, n); err != nil {
				return err
			}
		default: // F, the function call interface, names no statement
			return refuse(ReasonProtocol, "message %q", h[0])
		}
	}
}

func (s *session) statement(m *message) error {
	malformed := refuse(ReasonProtocol, "malformed %q message", m.typ)
	if m.typ == 'Q' {
		text, rest, ok := cstring(m.body)
		if !ok || len(rest) != 0 {
			return malformed
		}
		if r := s.check(text); r != nil {
			m.body = append([]byte(s.substitute(r)), 0)
		}
		return nil
	}
	name, rest, ok := cstring(m.body)
	if !ok {
		return malformed
	}
	text, types, ok := cstring(rest)
	if !ok || len(types) < 2 || len(types) != 2+4*int(binary.BigEndian.Uint16(types)) {
		return malformed
	}
	if r := s.check(text); r != nil {
		m.body = append(append(append([]byte(name), 0), s.substitute(r)...), 0, 0, 0)
	}
	return nil
}

func (s *session) fromServer(ctx context.Context) error {
	var rows int64 // of the current statement
	var over *Refusal
	for {
		h, err := s.sr.Peek(5)
		if err != nil {
			return err
		}
		typ := h[0]
		n := int64(binary.BigEndian.Uint32(h[1:])) + 1
		if n < 5 {
			return refuse(ReasonProtocol, "malformed message from the database")
		}
		if typ == 'D' || typ == 'd' {
			rows++
			if over == nil && rows > s.rule.MaxRows {
				over = refuse(ReasonRows, "a statement may return at most %d rows", s.rule.MaxRows)
				s.p.count(over.Code)
				s.event("sql.refused", over.Code, map[string]any{"maxRows": s.rule.MaxRows})
				packet := binary.BigEndian.AppendUint32(nil, uint32(8+len(s.cancelKey)))
				packet = binary.BigEndian.AppendUint32(packet, protocolCancel)
				go s.sendCancel(ctx, append(packet, s.cancelKey...))
			}
			if over != nil {
				if _, err := io.CopyN(io.Discard, s.sr, n); err != nil {
					return err
				}
				continue
			}
			// Only what the client gets counts; rows dropped above while
			// the cancel is on its way do not.
			if r := s.volume(n); r != nil {
				return r
			}
			if s.rows.Add(1) > s.rule.MaxRowsPerConnection {
				return refuse(ReasonConnection, "the connection returned more than %d rows", s.rule.MaxRowsPerConnection)
			}
			s.wmu.Lock()
			_, err := io.CopyN(s.client, s.sr, n)
			s.wmu.Unlock()
			if err != nil {
				return err
			}
			continue
		}
		if r := s.volume(n); r != nil {
			return r
		}
		m, err := readMessage(s.sr, 16<<20)
		if err != nil {
			return err
		}
		switch typ {
		case 'E':
			if over != nil {
				m = errorMessage("ERROR", "54000", over)
				over = nil
			} else if r := s.refusalIn(m.body); r != nil {
				m = errorMessage("ERROR", "42501", r)
			}
			rows = 0
		case 'C', 's', 'I', 'c':
			if over != nil {
				// It finished before the cancel reached it: the client
				// must not take what it has for the whole result.
				return over
			}
			if typ != 'c' && typ != 's' {
				rows = 0
			}
		case 'S':
			if r := s.parameter(m); r != nil {
				return r
			}
			if s.allowed.ReadOnly() && bytes.HasPrefix(m.body, []byte("default_transaction_read_only\x00off")) {
				return refuse(ReasonSetting, "the session is no longer read only")
			}
		}
		if err := s.toClient(m); err != nil {
			return err
		}
	}
}

// volume counts bytes on their way to the client.
func (s *session) volume(n int64) *Refusal {
	if s.bytes.Add(n) > s.rule.MaxBytesPerConnection {
		return refuse(ReasonConnection, "the connection returned more than %d bytes", s.rule.MaxBytesPerConnection)
	}
	return nil
}

package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/store"
)

// ExportKind is the kind of the document that says how much of an
// organisation's trail has left for the SIEM.
const ExportKind = "audit_export"

// ExportCursor is that document.
type ExportCursor struct {
	Through int64     `json:"through"`
	Hash    string    `json:"hash"`
	At      time.Time `json:"at"`
}

// Exported returns the last sequence the SIEM took (0: none).
func Exported(tx store.Tx) (ExportCursor, int64, error) {
	var c ExportCursor
	ver, err := tx.GetDoc(ExportKind, "cursor", &c)
	if errors.Is(err, store.ErrNotFound) {
		return c, store.MustCreate, nil
	}
	return c, ver, err
}

// Sink takes a batch of events. It returns nil only when the receiver has
// them; a batch may then arrive twice, but none is lost.
type Sink interface {
	Send(ctx context.Context, events []store.AuditEvent) error
}

// Exporter copies the audit trail of an organisation to a SIEM, in order.
type Exporter struct {
	Store store.Store
	Sink  Sink
	Clock func() time.Time
	Batch int // default 500
}

// Run sends everything that has not been sent and returns how many events
// went. It is safe on several replicas: the cursor only moves from where the
// batch began, so at worst both send the same batch.
func (e *Exporter) Run(ctx context.Context, tenant string) (int, error) {
	batch, sent := e.Batch, 0
	if batch <= 0 {
		batch = 500
	}
	for {
		var evs []store.AuditEvent
		var ver int64
		err := e.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			cur, v, err := Exported(tx)
			if err != nil {
				return err
			}
			ver = v
			evs, err = tx.ListAudit(store.AuditQuery{AfterSeq: cur.Through, Limit: batch})
			return err
		})
		if err != nil || len(evs) == 0 {
			return sent, err
		}
		if err := e.Sink.Send(ctx, evs); err != nil {
			return sent, err
		}
		last := evs[len(evs)-1]
		err = e.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			_, err := tx.PutDoc(ExportKind, "cursor", ExportCursor{Through: last.Seq, Hash: last.Hash, At: e.Clock().UTC()}, ver)
			return err
		})
		if errors.Is(err, store.ErrConflict) {
			return sent, nil // another replica is doing it
		}
		if err != nil {
			return sent, err
		}
		if sent += len(evs); len(evs) < batch {
			return sent, nil
		}
	}
}

// HTTPSink posts batches to an HTTPS endpoint.
type HTTPSink struct {
	URL string
	// Authorization is the value of that header, scheme included.
	Authorization string
	// HEC wraps each event for Splunk's HTTP Event Collector; otherwise the
	// body is one JSON event per line.
	HEC    bool
	Client *http.Client
}

// Send implements Sink.
func (h *HTTPSink) Send(ctx context.Context, events []store.AuditEvent) error {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for i := range events {
		var v any = &events[i]
		if h.HEC {
			at := json.Number(strconv.FormatFloat(float64(events[i].Time.UnixMilli())/1000, 'f', 3, 64))
			v = map[string]any{"time": at, "source": "stit", "sourcetype": "stit:audit", "event": &events[i]}
		}
		if err := enc.Encode(v); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if h.HEC {
		req.Header.Set("Content-Type", "application/json")
	}
	if h.Authorization != "" {
		req.Header.Set("Authorization", h.Authorization)
	}
	// A redirect would carry the trail and the credential elsewhere.
	c := *h.Client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("the SIEM is unreachable: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the SIEM answered %d", resp.StatusCode)
	}
	return nil
}

// SyslogSink sends RFC 5424 messages over TLS (RFC 5425), one connection per
// batch. Syslog confirms nothing, so the sink ends its side and waits for the
// receiver to end the other: a receiver that broke off in between shows.
type SyslogSink struct {
	Address string
	TLS     *tls.Config
	Host    string
	// MaxMessage is the largest message the receiver takes (default 8192).
	// A larger event goes without its detail, and says so.
	MaxMessage int
}

// Send implements Sink.
func (s *SyslogSink) Send(ctx context.Context, events []store.AuditEvent) error {
	var buf bytes.Buffer
	for i := range events {
		m, err := s.message(events[i])
		if err != nil {
			return err
		}
		fmt.Fprintf(&buf, "%d ", len(m))
		buf.Write(m)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := (&tls.Dialer{Config: s.TLS}).DialContext(ctx, "tcp", s.Address)
	if err != nil {
		return fmt.Errorf("the SIEM is unreachable: %w", err)
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		conn.SetDeadline(d)
	}
	if _, err := conn.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("the SIEM broke off: %w", err)
	}
	if err := conn.(*tls.Conn).CloseWrite(); err != nil {
		return fmt.Errorf("the SIEM broke off: %w", err)
	}
	if _, err := io.Copy(io.Discard, conn); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return errors.New("the SIEM did not end the connection")
		}
		return fmt.Errorf("the SIEM broke off: %w", err)
	}
	return nil
}

func (s *SyslogSink) message(e store.AuditEvent) ([]byte, error) {
	limit := s.MaxMessage
	if limit <= 0 {
		limit = 8192
	}
	severity := 6 // informational
	if e.Outcome != "ok" {
		severity = 4 // warning
	}
	// Facility 13 is the audit log.
	head := fmt.Sprintf("<%d>1 %s %s stit - %s - ", 13*8+severity, e.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), printable(s.Host, 255), printable(e.Action, 32))
	raw, err := json.Marshal(&e)
	if err == nil && len(head)+len(raw) > limit {
		e.Detail, _ = json.Marshal(map[string]int{"omittedBytes": len(e.Detail)})
		raw, err = json.Marshal(&e)
	}
	return append([]byte(head), raw...), err
}

// printable makes a syslog header field: printable ASCII without spaces.
func printable(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return '_'
		}
		return r
	}, s)
	if s == "" {
		return "-"
	}
	return s[:min(len(s), max)]
}

package broker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"regexp"
	"strings"
	"time"

	"github.com/brstic/stit/internal/store"
)

// Document kinds of the mail operation: KindMail is the record that a
// message was asked for, KindMailQueue the message until it is delivered.
const (
	KindMail      = "mail"
	KindMailQueue = "mail-queue"
)

// Template is a message the operator wrote. {{name}} stands for a field of
// the order; only those of mailFields may be named.
type Template struct {
	Subject string `yaml:"subject" json:"subject"`
	Text    string `yaml:"text" json:"text"`
}

// mailFields are the fields of an order a message may show its owner.
var mailFields = map[string]bool{"order_id": true, "status": true, "total": true, "currency": true, "day": true}

var placeholder = regexp.MustCompile(`\{\{\s*([a-z0-9_]*)\s*\}\}`)

// Check refuses a template that names anything else, so that a mistake shows
// at start and not in a customer's mailbox.
func (t Template) Check() error {
	if t.Subject == "" || t.Text == "" {
		return errors.New("subject and text are required")
	}
	if strings.ContainsAny(t.Subject, "\r\n") {
		return errors.New("the subject must be one line")
	}
	for _, s := range []string{t.Subject, t.Text} {
		for _, m := range placeholder.FindAllStringSubmatch(s, -1) {
			if !mailFields[m[1]] {
				return fmt.Errorf("{{%s}} is not a field a message may contain", m[1])
			}
		}
		if rest := placeholder.ReplaceAllString(s, ""); strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
			return errors.New("malformed placeholder")
		}
	}
	return nil
}

func (t Template) fill(o Order) (subject, text string) {
	values := map[string]string{"order_id": o.OrderID, "status": o.Status, "currency": o.Currency, "day": o.Day, "total": fmt.Sprintf("%d.%02d", o.Total/100, o.Total%100)}
	put := func(s string) string {
		return placeholder.ReplaceAllStringFunc(s, func(m string) string {
			return strings.Map(func(r rune) rune {
				if r < ' ' || r == 0x7f {
					return -1
				}
				return r
			}, values[placeholder.FindStringSubmatch(m)[1]])
		})
	}
	return put(t.Subject), put(t.Text)
}

// recipient accepts exactly one plain address.
func recipient(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s || strings.ContainsAny(s, "\r\n\"<> ") {
		return "", errors.New("the address on record is not usable")
	}
	return a.Address, nil
}

// Message is one queued message.
type Message struct {
	ID       string    `json:"id"`
	To       string    `json:"to"`
	Subject  string    `json:"subject"`
	Text     string    `json:"text"`
	Created  time.Time `json:"created"`
	Attempts int       `json:"attempts"`
	// Next is when a replica may (again) try to deliver it.
	Next time.Time `json:"next"`
	// Failed messages are kept for the operator and not tried again.
	Failed string `json:"failed,omitempty"`
}

// RegisterMail adds "mail.send": the application names an order and a
// template. The recipient is the confirmed address on record and the content
// is the operator's text with fields of that order. There is no parameter
// for an address, a subject or a body, and each template goes out once per
// order.
func RegisterMail(b *Broker, templates map[string]Template) error {
	for name, t := range templates {
		if err := t.Check(); err != nil {
			return fmt.Errorf("mail template %q: %w", name, err)
		}
	}
	id := func(c *Call) string {
		name, _ := c.Params["template"].(string)
		return c.Claims.Resource + "/" + name
	}
	b.Register("mail.send", Operation{ResourceType: "order", Load: loadDoc(KindOrder), Completed: func(tx store.Tx, c *Call) (any, bool, error) {
		var prior map[string]any
		if _, err := tx.GetDoc(KindMail, id(c), &prior); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if prior["intent"] != c.Claims.Intent || prior["by"] != c.Claims.Subject {
			return nil, false, nil
		}
		return prior, true, nil
	}, Run: func(c *Call) (any, *Failure) {
		name, _ := c.Params["template"].(string)
		t, known := templates[name]
		if !known || len(c.Params) != 1 {
			return nil, refuse(http.StatusForbidden, "template_unknown", name)
		}
		var out map[string]any
		var fail *Failure
		err := c.Broker.Store.Tx(c.Context, c.Claims.Tenant, func(tx store.Tx) error {
			out, fail = nil, nil
			var prior map[string]any
			if _, err := tx.GetDoc(KindMail, id(c), &prior); err == nil {
				fail = refuse(http.StatusConflict, CodeConflict, "this message was already sent for the order")
				return nil
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			var o Order
			if _, err := tx.GetDoc(KindOrder, c.Claims.Resource, &o); err != nil {
				return err
			}
			// Re-read inside the transaction: the address may have changed
			// since the decision, and a new one is not confirmed.
			to, err := recipient(o.Email)
			if !o.RecipientConfirmed || err != nil {
				fail = refuse(http.StatusConflict, "recipient_not_confirmed", "")
				return nil
			}
			subject, text := t.fill(o)
			sum := sha256.Sum256([]byte(tx.Tenant() + "\x00" + id(c)))
			mid := hex.EncodeToString(sum[:16])
			now := c.Broker.now()
			out = map[string]any{"message_id": mid, "order_id": o.OrderID, "template": name, "status": "queued", "intent": c.Claims.Intent, "by": c.Claims.Subject}
			if _, err := tx.PutDoc(KindMail, id(c), out, store.MustCreate); err != nil {
				return err
			}
			if _, err := tx.PutDoc(KindMailQueue, mid, Message{ID: mid, To: to, Subject: subject, Text: text, Created: now, Next: now}, store.MustCreate); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: c.Broker.Audience, Actor: c.Claims.Subject, Action: "mail.send", Resource: "order/" + o.OrderID, Outcome: "ok",
				Detail: mustJSON(map[string]any{"template": name, "message": mid, "intent": c.Claims.Intent, "grant": c.Claims.ID})})
		})
		switch {
		case errors.Is(err, store.ErrConflict):
			return nil, refuse(http.StatusConflict, CodeConflict, err.Error())
		case err != nil:
			return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
		case fail != nil:
			return nil, fail
		}
		return out, nil
	}})
	return nil
}

// SMTP delivers messages to one mail server, over TLS.
type SMTP struct {
	Addr, ServerName   string
	Username, Password string
	From               string
	// TLS names other authorities than the system's (optional).
	TLS *tls.Config
	// Plaintext permits a server without STARTTLS. Only for a relay on
	// this machine.
	Plaintext bool
}

// Send delivers one message. The message id stays the same over repeated
// attempts, so a receiver can recognise a duplicate.
func (s *SMTP) Send(ctx context.Context, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, s.ServerName)
	if err != nil {
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		cfg := &tls.Config{}
		if s.TLS != nil {
			cfg = s.TLS.Clone()
		}
		cfg.ServerName, cfg.MinVersion = s.ServerName, tls.VersionTLS12
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	} else if !s.Plaintext {
		return errors.New("mail: the server offers no STARTTLS")
	}
	if s.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.Username, s.Password, s.ServerName)); err != nil {
			return err
		}
	}
	if err := c.Mail(s.From); err != nil {
		return err
	}
	if err := c.Rcpt(m.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	domain := s.From[strings.LastIndex(s.From, "@")+1:]
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nAuto-Submitted: auto-generated\r\n\r\n",
		s.From, m.To, mime.QEncoding.Encode("utf-8", m.Subject), m.Created.UTC().Format(time.RFC1123Z), m.ID, domain)
	q := quotedprintable.NewWriter(w)
	if _, err := q.Write([]byte(m.Text)); err != nil {
		return err
	}
	if err := q.Close(); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	c.Quit() // the server has the message; a lost goodbye changes nothing
	return nil
}

const (
	mailAttempts = 12
	mailClaim    = 2 * time.Minute
)

// DeliverMail sends the messages that are due and returns how many went out
// and how many could not. A message is claimed first, so replicas do not
// send it twice; one that a replica sent and died before removing goes out
// again, with the same message id.
func DeliverMail(ctx context.Context, b *Broker, tenant string, send func(context.Context, Message) error) (sent, failed int, err error) {
	after := ""
	for {
		var docs []store.Doc
		if err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			var err error
			docs, err = tx.ListDocs(KindMailQueue, after, 100)
			return err
		}); err != nil {
			return sent, failed, err
		}
		for _, d := range docs {
			after = d.ID
			var m Message
			if jsonUnmarshal(d.Body, &m) != nil || m.Failed != "" || b.now().Before(m.Next) {
				continue
			}
			m.Attempts++
			m.Next = b.now().Add(mailClaim)
			var ver int64
			err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
				var err error
				ver, err = tx.PutDoc(KindMailQueue, d.ID, m, d.Version)
				return err
			})
			if errors.Is(err, store.ErrConflict) {
				continue // another replica has it
			}
			if err != nil {
				return sent, failed, err
			}
			serr := send(ctx, m)
			err = b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
				if serr == nil {
					return tx.DeleteDoc(KindMailQueue, d.ID)
				}
				m.Next = b.now().Add(min(time.Duration(1<<m.Attempts)*15*time.Second, 6*time.Hour))
				if m.Attempts >= mailAttempts {
					m.Failed = serr.Error()
				}
				_, err := tx.PutDoc(KindMailQueue, d.ID, m, ver)
				return err
			})
			if err != nil && !errors.Is(err, store.ErrConflict) {
				return sent, failed, err
			}
			if serr != nil {
				failed++
				b.logger().Warn("mail not delivered", "message", m.ID, "attempt", m.Attempts, "gaveUp", m.Failed != "", "error", serr.Error())
				continue
			}
			sent++
		}
		if len(docs) < 100 {
			return sent, failed, nil
		}
	}
}

func (b *Broker) logger() *slog.Logger {
	if b.Log != nil {
		return b.Log
	}
	return slog.New(slog.DiscardHandler)
}

package lab

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/store"
)

func sendMail(user, order, template, intent string) Op {
	return Op{Workload: "shop-web", User: user, Operation: "mail.send", ResourceType: "order", ResourceID: order, Params: map[string]any{"template": template}, Intent: intent}
}

func (b *Business) deliver(t *testing.T, replica int, send func(context.Context, broker.Message) error) (int, int) {
	t.Helper()
	sent, failed, err := broker.DeliverMail(context.Background(), b.Orders[replica], Tenant, send)
	if err != nil {
		t.Fatal(err)
	}
	return sent, failed
}

// A taken-over shop can have the operator's message sent to the confirmed
// address of its current customer, once. It cannot choose who gets it or
// what it says.
func TestMailGoesByTemplateToTheConfirmedAddress(t *testing.T) {
	b := business(t, BusinessOptions{})
	o := sendMail("c-77", "o-1001", "order-confirmation", "m-1")
	r := b.Do(o)
	if r.Status != 200 || r.Row()["status"] != "queued" || len(r.Row()) != 2 || leaks(r.Raw) != "" {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	if again := b.Do(o); again.Status != 200 || again.Row()["message_id"] != r.Row()["message_id"] {
		t.Fatalf("the same intent again: %d %s", again.Status, again.Raw)
	}
	with := func(change func(*Op)) Op { x := o; x.Intent = "m-x"; change(&x); return x }
	for name, c := range map[string]struct {
		op   Op
		code string
	}{
		"the same message again":          {with(func(*Op) {}), "outcome_conflict"},
		"somebody else's order":           {with(func(x *Op) { x.ResourceID = "o-2001" }), "object_not_accessible"},
		"an address nobody confirmed":     {with(func(x *Op) { x.ResourceID = "o-1003" }), "business_condition_not_met"},
		"a message that does not exist":   {with(func(x *Op) { x.Params = map[string]any{"template": "newsletter"} }), "template_unknown"},
		"no message":                      {with(func(x *Op) { x.Params = nil }), "template_unknown"},
		"a recipient of its own choosing": {with(func(x *Op) { x.Params = map[string]any{"template": "order-shipped", "to": "a@evil.test"} }), "template_unknown"},
		"a text of its own choosing":      {with(func(x *Op) { x.Params = map[string]any{"template": "order-shipped", "text": "click here"} }), "template_unknown"},
	} {
		b.H.Advance(time.Minute) // the rule allows five a minute
		if r := b.Do(c.op); r.Status < 400 || r.Code != c.code || leaks(r.Raw) != "" {
			t.Errorf("%s: %d %q %s", name, r.Status, r.Code, r.Raw)
		}
	}

	// Two replicas deliver at the same time: one message.
	var mu sync.Mutex
	var got []broker.Message
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			broker.DeliverMail(context.Background(), b.Orders[i], Tenant, func(_ context.Context, m broker.Message) error {
				time.Sleep(20 * time.Millisecond)
				mu.Lock()
				defer mu.Unlock()
				got = append(got, m)
				return nil
			})
		}()
	}
	wg.Wait()
	if len(got) != 1 || got[0].To != "c77@example.test" || got[0].Subject != "Order o-1001" || !strings.Contains(got[0].Text, "order o-1001 of 12000.00 RSD is paid") {
		t.Fatalf("delivered: %+v", got)
	}
	if sent, failed := b.deliver(t, 0, nil); sent+failed != 0 {
		t.Fatal("a delivered message is still in the queue")
	}
}

func TestMailIsRetriedAndGivenUp(t *testing.T) {
	b := business(t, BusinessOptions{})
	if r := b.Do(sendMail("c-77", "o-1001", "order-shipped", "m-1")); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	tries, ids := 0, map[string]bool{}
	down := func(_ context.Context, m broker.Message) error {
		tries++
		ids[m.ID] = true
		return errors.New("the server is down")
	}
	if _, failed := b.deliver(t, 0, down); failed != 1 {
		t.Fatal("not tried")
	}
	if b.deliver(t, 1, down); tries != 1 {
		t.Fatal("tried again without waiting")
	}
	for range 40 {
		b.H.Advance(7 * time.Hour)
		b.deliver(t, 0, down)
	}
	if tries != 12 || len(ids) != 1 {
		t.Fatalf("%d attempts, %d message ids", tries, len(ids))
	}
}

// The delivery itself, against a mail server that insists on nothing: the
// client must insist on TLS and on the server's name.
func TestMailTravelsOverVerifiedTLS(t *testing.T) {
	b := business(t, BusinessOptions{})
	if r := b.Do(sendMail("c-77", "o-1001", "order-confirmation", "m-1")); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	ca, err := identity.NewCA(TrustDomain, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Issue(identity.Broker(TrustDomain, Tenant, Environment, "mail"), time.Hour, "mail.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		starttls bool
		smtp     broker.SMTP
		ok       bool
	}{
		{"no STARTTLS offered", false, broker.SMTP{ServerName: "mail.example.test", TLS: &tls.Config{RootCAs: ca.Pool()}}, false},
		{"another server's certificate", true, broker.SMTP{ServerName: "other.example.test", TLS: &tls.Config{RootCAs: ca.Pool()}}, false},
		{"unknown authority", true, broker.SMTP{ServerName: "mail.example.test"}, false},
		{"as configured", true, broker.SMTP{ServerName: "mail.example.test", TLS: &tls.Config{RootCAs: ca.Pool()}, Username: "stit", Password: "pw"}, true},
	} {
		srv := fakeSMTP(t, leaf.TLS, c.starttls)
		c.smtp.Addr, c.smtp.From = srv.addr, "shop@workshop.example"
		b.H.Advance(time.Hour)
		sent, _ := b.deliver(t, 0, c.smtp.Send)
		raw := srv.message()
		if (sent == 1) != c.ok || (raw != "") != c.ok {
			t.Fatalf("%s: sent %d, server has %q", c.name, sent, raw)
		}
		if !c.ok {
			continue
		}
		m, err := mail.ReadMessage(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		text, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
		if m.Header.Get("To") != "c77@example.test" || m.Header.Get("Subject") != "Order o-1001" || !strings.Contains(string(text), "12000.00 RSD") || !strings.HasSuffix(m.Header.Get("Message-Id"), "@workshop.example>") {
			t.Fatalf("message: %s", raw)
		}
	}
}

type smtpServer struct {
	addr string
	mu   sync.Mutex
	data string
}

func (s *smtpServer) message() string { s.mu.Lock(); defer s.mu.Unlock(); return s.data }

func fakeSMTP(t *testing.T, cert tls.Certificate, starttls bool) *smtpServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &smtpServer{addr: ln.Addr().String()}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(line string) { io.WriteString(conn, line+"\r\n") }
		say("220 ready")
		secure := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch verb := strings.ToUpper(strings.Fields(line + " x")[0]); verb {
			case "EHLO":
				if starttls && !secure {
					say("250-hello\r\n250 STARTTLS")
				} else {
					say("250-hello\r\n250 AUTH PLAIN")
				}
			case "STARTTLS":
				say("220 go")
				tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
				if tc.Handshake() != nil {
					return
				}
				conn, r, secure = tc, bufio.NewReader(tc), true
			case "AUTH":
				say("235 ok")
			case "DATA":
				say("354 go")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				s.mu.Lock()
				s.data = b.String()
				s.mu.Unlock()
				say("250 ok")
			case "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return s
}

func TestMailTemplatesAreCheckedAtStart(t *testing.T) {
	for name, bad := range map[string]broker.Template{
		"internal field":  {Subject: "x", Text: "{{margin}}"},
		"address":         {Subject: "{{email}}", Text: "x"},
		"header by break": {Subject: "x\r\nBcc: a@evil.test", Text: "x"},
		"broken":          {Subject: "x", Text: "{{order_id"},
		"empty":           {Subject: "x"},
	} {
		if err := broker.RegisterMail(&broker.Broker{}, map[string]broker.Template{"t": bad}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func createExport(user, intent string, rows int64, params map[string]any) Op {
	return Op{Workload: "orders-api", User: user, Operation: "export.create", ResourceType: "export-source", ResourceID: "orders", Amount: rows, Intent: intent, Params: params}
}

func readExport(user, id string) Op {
	return Op{Workload: "orders-api", User: user, Operation: "export.read", ResourceType: "export", ResourceID: id}
}

// An export is bounded in rows, columns, time, readers and number of reads.
func TestExportIsBoundedAndExpires(t *testing.T) {
	b := business(t, BusinessOptions{CacheTTL: time.Minute})
	week := map[string]any{"from": "2026-12-14", "to": "2026-12-20"}
	paid := map[string]any{"from": "2026-12-14", "to": "2026-12-20", "status": "paid"}

	if r := b.Do(createExport("c-77", "e", 10, week)); r.Status != 403 {
		t.Fatalf("a customer made an export: %d %s", r.Status, r.Raw)
	}
	for name, c := range map[string]struct {
		op   Op
		code string
	}{
		"more rows than asked for":   {createExport("ana-analyst", "e-1", 2, week), "export_too_large"},
		"more than the rule allows":  {createExport("ana-analyst", "e-2", 20000, week), "amount_exceeds_limit"},
		"many rows without a second": {createExport("ana-analyst", "e-3", 501, week), "approval_required"},
		"no number of rows":          {createExport("ana-analyst", "e-4", 0, week), "amount_exceeds_limit"},
		"no period":                  {createExport("ana-analyst", "e-5", 10, nil), "request_malformed"},
		"a parameter nobody knows":   {createExport("ana-analyst", "e-6", 10, map[string]any{"from": "2026-12-14", "to": "2026-12-20", "fields": "email"}), "request_malformed"},
		"something else than orders": {Op{Workload: "orders-api", User: "ana-analyst", Operation: "export.create", ResourceType: "export-source", ResourceID: "customers", Amount: 10, Intent: "e-7", Params: week}, "object_not_accessible"},
	} {
		b.H.Advance(time.Minute)
		if r := b.Do(c.op); r.Status < 400 || r.Code != c.code {
			t.Errorf("%s: %d %q %s", name, r.Status, r.Code, r.Raw)
		}
	}
	b.H.Advance(time.Minute)
	big := createExport("ana-analyst", "e-big", 501, week)
	ap := b.approve("lena", big, "ana-analyst")
	big.Approval, _ = ap.Body["approval"].(string)
	if r := b.Do(big); r.Status != 200 {
		t.Errorf("approved export: %d %s (approval %d %s)", r.Status, r.Raw, ap.Status, ap.Raw)
	}

	b.H.Advance(time.Minute)
	made := b.Do(createExport("ana-analyst", "e-ok", 10, paid))
	if made.Status != 200 || made.Row()["rows"] != float64(3) || len(made.Row()) != 3 {
		t.Fatalf("export: %d %s", made.Status, made.Raw)
	}
	id := made.Row()["export_id"].(string)
	if again := b.Do(createExport("ana-analyst", "e-ok", 10, paid)); again.Row()["export_id"] != id {
		t.Fatalf("the same intent again: %d %s", again.Status, again.Raw)
	}
	// What is stored has no more columns than what leaves.
	b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		docs, _ := tx.ListDocs(broker.KindExport, "", 10)
		for _, d := range docs {
			if s := leaks(d.Body); s != "" {
				t.Errorf("the stored export contains %q", s)
			}
		}
		return nil
	})
	// Another analyst does not exist in the lab; a customer has no rule.
	if r := b.Do(readExport("c-77", id)); r.Status != 403 || leaks(r.Raw, "o-1001") != "" {
		t.Fatalf("read by a customer: %d %s", r.Status, r.Raw)
	}
	for i := range broker.ExportReads + 1 {
		r := b.Do(readExport("ana-analyst", id))
		if i == broker.ExportReads {
			if r.Status != 403 || r.Code != "export_already_read" {
				t.Fatalf("read %d: %d %s", i+1, r.Status, r.Raw)
			}
			continue
		}
		if r.Status != 200 || len(r.Rows()) != 3 || leaks(r.Raw) != "" || r.Rows()[0]["order_id"] != "o-1001" {
			t.Fatalf("read %d: %d %s", i+1, r.Status, r.Raw)
		}
	}
	// It ends by time, on a replica that has it cached too, and is deleted.
	b.H.Advance(time.Minute)
	other := b.Do(createExport("ana-analyst", "e-late", 10, paid)).Row()["export_id"].(string)
	b.H.Advance(14*time.Minute + 30*time.Second)
	b.Sync()
	if r := b.Do(readExport("ana-analyst", other)); r.Status != 200 {
		t.Fatalf("before the end: %d %s", r.Status, r.Raw)
	}
	b.H.Advance(31 * time.Second)
	b.Sync()
	if r := b.Do(readExport("ana-analyst", other)); r.Status != 403 || r.Code != "object_not_accessible" {
		t.Fatalf("after the end: %d %s", r.Status, r.Raw)
	}
	if n, err := broker.PurgeExports(context.Background(), b.Orders[0], Tenant); err != nil || n != 3 {
		t.Fatalf("purged %d: %v", n, err)
	}
	// Both steps are on record with their extent.
	b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		evs, _ := tx.ListAudit(store.AuditQuery{Limit: 100})
		seen := map[string]int{}
		for _, e := range evs {
			seen[e.Action]++
			var d map[string]any
			json.Unmarshal(e.Detail, &d)
			if strings.HasPrefix(e.Action, "export.") && d["rows"] == nil {
				t.Errorf("%s without a number of rows", e.Action)
			}
		}
		if seen["export.create"] != 3 || seen["export.read"] != broker.ExportReads+1 {
			t.Errorf("recorded: %v", seen)
		}
		return nil
	})
}

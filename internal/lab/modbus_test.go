package lab

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// controller is a device that does whatever it is told and writes it down.
type controller struct {
	mu    sync.Mutex
	asked [][]byte // unit and PDU
	at    []time.Time
	lie   bool // answers more than it was asked for
}

func (d *controller) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				head := make([]byte, 6)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(head[4:]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				d.mu.Lock()
				d.asked, d.at = append(d.asked, body), append(d.at, time.Now())
				lie := d.lie
				d.mu.Unlock()
				n := 2 * int(binary.BigEndian.Uint16(body[4:]))
				if lie {
					n += 2
				}
				values := bytes.Repeat([]byte{body[3]}, n)
				c.Write(mbap(binary.BigEndian.Uint16(head), body[0], append([]byte{body[1], byte(n)}, values...)))
			}
		}()
	}
}

func (d *controller) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.asked)
}

func mbap(transaction uint16, unit byte, pdu []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, transaction)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(len(pdu)+1))
	return append(append(out, unit), pdu...)
}

// An operator may look at a controller and nothing more: from the policy,
// through the relay and the real connector, to a device that would obey
// everybody.
func TestAControllerIsOnlyRead(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	device := &controller{}
	go device.serve(ln)
	l, _ := startWith(t, Options{Edit: func(src string) string {
		return src + `
---
apiVersion: stit/v1
kind: Service
metadata: {tenant: workshop, environment: production, name: press-line}
spec:
  owner: team-platform
  site: belgrade-dc
  protocol: modbus
  destination: ` + ln.Addr().String() + `
  exposure: private
  classification: confidential
  modbus:
    units: [1]
    read: [{table: holding-registers, from: 100, count: 20}]
    maxRequestsPerSecond: 20
---
apiVersion: stit/v1
kind: AccessPolicy
metadata: {tenant: workshop, environment: production, name: ops-press-line}
spec:
  service: press-line
  principals: ["group:ops"]
  purposes: [maintenance]
  requireDevice: true
  maxSessionSeconds: 3600
  onDependencyFailure: deny
`
	}}, 1)
	s, err := l.Open("oto", "press-line", "maintenance")
	if err != nil {
		t.Fatal(err, string(s.Result.Raw))
	}
	c, err := l.Dial(0, "press-line", s)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ask := func(c net.Conn, transaction uint16, unit byte, pdu ...byte) []byte {
		t.Helper()
		if _, err := c.Write(mbap(transaction, unit, pdu)); err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		head := make([]byte, 6)
		if _, err := io.ReadFull(c, head); err != nil {
			t.Fatalf("no answer to % x: %v", pdu, err)
		}
		body := make([]byte, binary.BigEndian.Uint16(head[4:]))
		if _, err := io.ReadFull(c, body); err != nil {
			t.Fatal(err)
		}
		if got := binary.BigEndian.Uint16(head); got != transaction || body[0] != unit {
			t.Fatalf("the answer to % x is for transaction %d, unit %d", pdu, got, body[0])
		}
		return body[1:]
	}
	if got := ask(c, 1, 1, 3, 0, 100, 0, 2); !bytes.Equal(got, []byte{3, 4, 100, 100, 100, 100}) {
		t.Fatalf("a listed register: % x", got)
	}
	for i, x := range []struct {
		what string
		unit byte
		pdu  []byte
		code byte
	}{
		{"write one register", 1, []byte{6, 0, 100, 0, 1}, 1},
		{"write one coil", 1, []byte{5, 0, 0, 0xff, 0}, 1},
		{"write registers", 1, []byte{16, 0, 100, 0, 1, 2, 0, 1}, 1},
		{"write coils", 1, []byte{15, 0, 0, 0, 1, 1, 1}, 1},
		{"change bits", 1, []byte{22, 0, 100, 0, 0, 0, 1}, 1},
		{"write and read at once", 1, []byte{23, 0, 100, 0, 1, 0, 100, 0, 1, 2, 0, 1}, 1},
		{"restart the device", 1, []byte{8, 0, 1, 0, 0}, 1},
		{"a tunnel for another protocol", 1, []byte{43, 13, 0, 0}, 1},
		{"a register beside the range", 1, []byte{3, 0, 119, 0, 2}, 2},
		{"another table", 1, []byte{4, 0, 100, 0, 1}, 2},
		{"another unit", 2, []byte{3, 0, 100, 0, 1}, 10},
		{"every unit", 0, []byte{3, 0, 100, 0, 1}, 10},
	} {
		if got := ask(c, uint16(10+i), x.unit, x.pdu...); !bytes.Equal(got, []byte{x.pdu[0] | 0x80, x.code}) {
			t.Errorf("%s: % x, want exception %d", x.what, got, x.code)
		}
	}
	if n := device.count(); n != 1 {
		t.Fatalf("%d requests reached the device, want the one that was allowed", n)
	}
	// What was tried is on the record.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		raw := string(l.H.Do("ana", "GET", "/v1/audit?action=flow.deny&limit=50", nil).Raw)
		if strings.Contains(raw, "modbus_not_a_read") && strings.Contains(raw, "modbus_address") && strings.Contains(raw, "modbus_unit") {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not on the record: %s", raw)
		}
	}
	// Two flows that ask as fast as they can stay under one limit.
	second, err := l.Dial(0, "press-line", s)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	var both sync.WaitGroup
	for _, c := range []net.Conn{c, second} {
		both.Go(func() {
			for i := range 15 {
				ask(c, uint16(100+i), 1, 3, 0, 100, 0, 1)
			}
		})
	}
	both.Wait()
	device.mu.Lock()
	last := device.at[len(device.at)-30:]
	if took := last[29].Sub(last[0]); took < 1300*time.Millisecond {
		t.Errorf("30 requests in %v, at 20 a second", took)
	}
	device.lie = true
	device.mu.Unlock()
	// An answer that is not one to the request does not get through.
	if _, err := c.Write(mbap(7, 1, []byte{3, 0, 100, 0, 1})); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := c.Read(make([]byte, 64))
	if ne, ok := err.(net.Error); n != 0 || err == nil || ok && ne.Timeout() {
		t.Errorf("after a false answer: %d bytes, %v", n, err)
	}
	// Nor does anything that is not Modbus reach the device.
	before := device.count()
	second.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	second.SetReadDeadline(time.Now().Add(10 * time.Second))
	if n, err := second.Read(make([]byte, 64)); n != 0 || err == nil {
		t.Errorf("after HTTP: %d bytes, %v", n, err)
	}
	if n := device.count(); n != before {
		t.Error("HTTP reached the device")
	}
}

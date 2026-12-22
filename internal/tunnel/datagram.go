package tunnel

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// MaxDatagram is the longest datagram a flow can carry.
const MaxDatagram = 1<<16 - 1

// Datagrams carries datagrams over a flow to a udp service: each is preceded
// by its length in two bytes (contracts §6.2.1).
type Datagrams struct {
	c  *Conn
	r  *bufio.Reader
	mu sync.Mutex // one datagram is written at a time
}

// NewDatagrams takes over an open flow.
func NewDatagrams(c *Conn) *Datagrams {
	return &Datagrams{c: c, r: bufio.NewReaderSize(c, 4<<10)}
}

// Send sends one datagram. It waits while the flow takes no data.
func (d *Datagrams) Send(p []byte) error {
	if len(p) > MaxDatagram {
		return errors.New("tunnel: datagram too long")
	}
	frame := append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(p)), uint16(len(p))), p...)
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.c.Write(frame)
	return err
}

// Receive reads the next datagram into buf, which has room for MaxDatagram
// bytes, and returns its length. It is io.EOF when the flow has ended.
func (d *Datagrams) Receive(buf []byte) (int, error) {
	var head [2]byte
	if _, err := io.ReadFull(d.r, head[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(head[:]))
	if n > len(buf) {
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(d.r, buf[:n]); err != nil {
		return 0, io.ErrUnexpectedEOF
	}
	return n, nil
}

// Close ends the flow.
func (d *Datagrams) Close() error { return d.c.Close() }

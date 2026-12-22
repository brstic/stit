package h2connect

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Stream is one tunnel. It is a net.Conn whose directions end separately.
type Stream struct {
	h  *Conn
	id uint32

	request  *http.Request // on the server's side
	status   int           // on the client's side, with header
	header   http.Header
	answered bool

	// One writer at a time, so that the end comes after the data.
	wmu sync.Mutex

	// The rest is guarded by h.mu.
	in                 bytes.Buffer
	recv, send         int64 // the windows
	owed               int64 // read, but not yet given back to the peer
	recvEnd, sendEnd   bool
	err                error // cut off
	readable, writable sync.Cond
	readBy, writeBy    deadline
}

// deadline wakes those who wait when its time has come.
type deadline struct {
	at    time.Time
	timer *time.Timer
}

func (d *deadline) set(t time.Time, c *sync.Cond) {
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	if d.at = t; !t.IsZero() {
		d.timer = time.AfterFunc(time.Until(t), func() {
			c.L.Lock()
			c.Broadcast()
			c.L.Unlock()
		})
	}
	c.Broadcast()
}

func (d *deadline) passed() bool { return !d.at.IsZero() && !time.Now().Before(d.at) }

// end cuts the stream off. What had arrived can still be read. Called with
// h.mu held.
func (s *Stream) end(err error) {
	if s.err == nil {
		s.err = err
		s.readable.Broadcast()
		s.writable.Broadcast()
	}
}

// giveBack lets the peer send n bytes more. Called with h.mu held.
func (s *Stream) giveBack(n int64) {
	if s.owed += n; s.owed < streamWindow/4 || s.recvEnd || s.err != nil {
		return
	}
	back := uint32(s.owed)
	s.recv += s.owed
	s.owed = 0
	s.h.later(func() error { return s.h.fr.WriteWindowUpdate(s.id, back) })
}

// Request is what the client asked for.
func (s *Stream) Request() *http.Request { return s.request }

func (s *Stream) answer(status int, header http.Header, end bool) error {
	fields := []hpack.HeaderField{{Name: ":status", Value: strconv.Itoa(status)}}
	for name, values := range header {
		for _, v := range values {
			fields = append(fields, hpack.HeaderField{Name: strings.ToLower(name), Value: v})
		}
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.h.mu.Lock()
	err := s.err
	s.answered = true
	s.h.mu.Unlock()
	if err != nil {
		return err
	}
	s.h.lockWriter()
	err = s.h.writeHeaders(s.id, end, fields...)
	s.h.wmu.Unlock()
	if err != nil {
		s.h.fail(err)
	}
	return err
}

// Refuse answers without opening a tunnel.
func (s *Stream) Refuse(status int, header http.Header) error {
	err := s.answer(status, header, true)
	s.h.mu.Lock()
	s.sendEnd = true
	s.h.settle(s)
	s.h.mu.Unlock()
	return err
}

// Accept opens the tunnel.
func (s *Stream) Accept(header http.Header) error {
	if err := s.answer(http.StatusOK, header, false); err != nil {
		return err
	}
	s.h.mu.Lock()
	s.giveBack(streamWindow)
	s.h.mu.Unlock()
	return nil
}

// Connect asks for a tunnel. With a status other than 200 there is none and
// the stream is over.
func (h *Conn) Connect(ctx context.Context, authority string, header http.Header) (*Stream, int, http.Header, error) {
	fields := []hpack.HeaderField{{Name: ":method", Value: http.MethodConnect}, {Name: ":authority", Value: authority}}
	for name, values := range header {
		for _, v := range values {
			fields = append(fields, hpack.HeaderField{Name: strings.ToLower(name), Value: v})
		}
	}
	// Numbers have to appear in order, so they are given out by the writer.
	h.lockWriter()
	h.mu.Lock()
	if h.err != nil || h.noMore || uint32(len(h.streams)) >= h.peerMax || h.last >= maxWindow-2 {
		h.mu.Unlock()
		h.wmu.Unlock()
		return nil, 0, nil, ErrUnavailable
	}
	if h.last == 0 {
		h.last = 1
	} else {
		h.last += 2
	}
	s := h.stream(h.last)
	h.mu.Unlock()
	err := h.writeHeaders(s.id, false, fields...)
	h.wmu.Unlock()
	if err != nil {
		h.fail(err)
		return nil, 0, nil, err
	}
	stop := context.AfterFunc(ctx, s.Abort)
	h.mu.Lock()
	for s.header == nil && s.err == nil {
		s.readable.Wait()
	}
	header, status, err := s.header, s.status, s.err
	h.mu.Unlock()
	if !stop() && ctx.Err() != nil {
		return nil, 0, nil, ctx.Err()
	}
	if header == nil {
		if r, ok := err.(*ResetError); ok && r.Code == http2.ErrCodeRefusedStream {
			err = ErrUnavailable
		}
		return nil, 0, nil, err
	}
	if status != http.StatusOK {
		s.Close()
		return nil, status, header, nil
	}
	return s, status, header, nil
}

func (s *Stream) Read(p []byte) (int, error) {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	for {
		switch {
		case s.readBy.passed():
			return 0, os.ErrDeadlineExceeded
		case len(p) == 0:
			return 0, nil
		case s.in.Len() > 0:
			n, _ := s.in.Read(p)
			s.giveBack(int64(n))
			return n, nil
		case s.recvEnd:
			return 0, io.EOF
		case s.err != nil:
			return 0, s.err
		}
		s.readable.Wait()
	}
}

func (s *Stream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	h, sent := s.h, 0
	for sent < len(p) {
		h.mu.Lock()
		for s.err == nil && !s.sendEnd && !s.writeBy.passed() && (s.send <= 0 || h.send <= 0) {
			s.writable.Wait()
		}
		var err error
		switch {
		case s.err != nil:
			err = s.err
		case s.sendEnd:
			err = net.ErrClosed
		case s.writeBy.passed():
			err = os.ErrDeadlineExceeded
		}
		n := min(int64(len(p)-sent), frameSize, s.send, h.send)
		if err == nil {
			s.send -= n
			h.send -= n
		}
		h.mu.Unlock()
		if err != nil {
			return sent, err
		}
		h.lockWriter()
		err = h.fr.WriteData(s.id, false, p[sent:sent+int(n)])
		h.wmu.Unlock()
		if err != nil {
			h.fail(err)
			return sent, err
		}
		sent += int(n)
	}
	return sent, nil
}

// CloseWrite ends this side's direction; the other one goes on.
func (s *Stream) CloseWrite() error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	return s.closeWrite()
}

func (s *Stream) closeWrite() error {
	if s.err != nil {
		return s.err
	}
	if !s.sendEnd {
		s.sendEnd = true
		s.h.later(func() error { return s.h.fr.WriteData(s.id, true, nil) })
		s.h.settle(s)
	}
	return nil
}

// Close ends the tunnel. What was written still arrives, and the other side
// can no longer send. A write in progress is given up, and with it the tunnel.
func (s *Stream) Close() error {
	idle := s.wmu.TryLock()
	if idle {
		defer s.wmu.Unlock()
	}
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	if s.err != nil || (s.recvEnd && s.sendEnd) {
		s.clear()
		return nil
	}
	code := http2.ErrCodeCancel
	if idle && (s.h.srv == nil || s.answered) {
		recvEnd := s.recvEnd
		s.closeWrite()
		if recvEnd {
			s.clear()
			return nil
		}
		code = http2.ErrCodeNo
	}
	s.cut(code)
	return nil
}

// Abort cuts the tunnel off, and the other side can tell.
func (s *Stream) Abort() {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	if s.err == nil && !(s.recvEnd && s.sendEnd) {
		s.cut(http2.ErrCodeCancel)
	}
}

func (s *Stream) cut(code http2.ErrCode) {
	s.end(net.ErrClosed)
	s.clear()
	s.h.reset(s.id, code)
	s.h.drop(s)
}

func (s *Stream) clear() {
	s.in = bytes.Buffer{}
	s.readBy.set(time.Time{}, &s.readable)
	s.writeBy.set(time.Time{}, &s.writable)
}

func (s *Stream) LocalAddr() net.Addr  { return s.h.c.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.h.c.RemoteAddr() }

func (s *Stream) SetDeadline(t time.Time) error {
	s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	s.readBy.set(t, &s.readable)
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	s.writeBy.set(t, &s.writable)
	return nil
}

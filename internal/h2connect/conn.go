// Package h2connect speaks as much HTTP/2 (RFC 9113) as CONNECT tunnels need,
// on both ends of a connection, with every tunnel a net.Conn.
//
// The HTTP/2 server of the standard library cannot be used for this: its
// handler ends both directions of a stream at once. A service that finishes
// first would then cut off what the user is still sending, and tunnels of
// line-based protocols do exactly that. Frames and header compression are
// those of golang.org/x/net/http2; what is here is the state of streams and
// the flow control. There is no push, no priority and no trailers.
//
// The peer is not trusted. What it can make this side hold is bounded: a
// stream may carry data only once it was accepted, a stream whose handler
// still runs counts as open even after a reset, and answers it does not read
// end the connection.
package h2connect

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	// streamWindow is what one tunnel may have on the way or unread.
	streamWindow = 512 << 10
	// connWindow is given back as soon as data arrives: a tunnel nobody reads
	// must not hold up the others.
	connWindow    = 4 << 20
	defaultWindow = 65535
	maxWindow     = 1<<31 - 1
	frameSize     = 16 << 10
	maxHeader     = 32 << 10
	// maxQueued bounds the answers waiting for a peer that does not read.
	maxQueued    = 4096
	writeTimeout = 30 * time.Second
	// lingerTimeout bounds the wait for the other side to close.
	lingerTimeout = 5 * time.Second
)

// ErrUnavailable is returned by Connect when the connection takes no further
// stream. The request was not seen by the other side.
var ErrUnavailable = errors.New("h2connect: the connection takes no further stream")

// ResetError is how a tunnel ends that was cut off by the other side.
type ResetError struct{ Code http2.ErrCode }

func (e *ResetError) Error() string { return "h2connect: the stream was reset: " + e.Code.String() }

// Server is the side that is asked for tunnels.
type Server struct {
	// Handler answers one request, with Refuse or Accept. When it returns,
	// the tunnel is over.
	Handler func(*Stream)
	// MaxStreams is how many requests one connection may have open.
	MaxStreams int
	// HeaderTimeout bounds the wait for the first request, IdleTimeout that
	// for the next one while nothing is open.
	HeaderTimeout time.Duration
	IdleTimeout   time.Duration
}

// Conn is one HTTP/2 connection.
type Conn struct {
	c   net.Conn
	srv *Server // nil on the client's side
	fr  *http2.Framer

	// wmu is held while something is written, possibly for long. Whoever
	// reads the connection never waits for it.
	wmu  sync.Mutex
	henc *hpack.Encoder
	hbuf bytes.Buffer

	mu       sync.Mutex
	streams  map[uint32]*Stream
	last     uint32 // highest stream seen, or used by the client
	active   int    // handlers running
	send     int64  // what the peer still takes on the whole connection
	recv     int64  // what the peer may still send
	initial  int64  // the peer's window for a new stream
	peerMax  uint32 // streams the peer takes
	noMore   bool   // no new streams
	err      error
	queue    []func() error
	queued   chan struct{}
	finished chan struct{}
	heard    time.Time     // when the last frame came
	news     chan struct{} // closed with the next one, for Alive
	// closeIdle closes a client's connection with its last stream.
	closeIdle bool
	closed    func()
}

func newConn(c net.Conn, srv *Server) *Conn {
	h := &Conn{c: c, srv: srv, fr: http2.NewFramer(c, c), streams: map[uint32]*Stream{}, send: defaultWindow, recv: connWindow, initial: defaultWindow,
		peerMax: 100, queued: make(chan struct{}, 1), finished: make(chan struct{})}
	h.fr.SetMaxReadFrameSize(frameSize)
	h.fr.MaxHeaderListSize = maxHeader
	h.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	h.henc = hpack.NewEncoder(&h.hbuf)
	// Nothing is remembered between two header blocks, so the peer's wish for
	// a smaller table needs no attention.
	h.henc.SetMaxDynamicTableSize(0)
	return h
}

// Serve answers the requests on c until the connection ends.
func (s *Server) Serve(c net.Conn) {
	h := newConn(c, s)
	defer h.fail(io.ErrUnexpectedEOF)
	c.SetReadDeadline(time.Now().Add(s.HeaderTimeout))
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil || string(preface) != http2.ClientPreface {
		return
	}
	go h.flush()
	err := h.fr.WriteSettings(
		http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: uint32(s.MaxStreams)},
		// No data before the answer: Accept opens the window.
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: maxHeader})
	if err == nil {
		err = h.fr.WriteWindowUpdate(0, connWindow-defaultWindow)
	}
	if err == nil {
		h.read()
	}
}

// NewClient starts the client's side on c. The connection closes itself with
// its last stream; closed, which may be nil, is then called.
func NewClient(c net.Conn, closed func()) (*Conn, error) {
	h := newConn(c, nil)
	h.closed = closed
	h.closeIdle = true
	if _, err := io.WriteString(c, http2.ClientPreface); err != nil {
		return nil, err
	}
	err := h.fr.WriteSettings(
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: streamWindow},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: maxHeader})
	if err == nil {
		err = h.fr.WriteWindowUpdate(0, connWindow-defaultWindow)
	}
	if err != nil {
		return nil, err
	}
	go h.flush()
	go func() {
		h.read()
		h.fail(io.ErrUnexpectedEOF)
	}()
	return h, nil
}

// Alive tells whether the other side can still be heard. After a change of
// networks a connection may look open for minutes while nothing arrives. It
// asks only if there was silence for a second, and waits no longer than wait.
func (h *Conn) Alive(wait time.Duration) bool {
	h.mu.Lock()
	if h.err != nil || time.Since(h.heard) < time.Second {
		alive := h.err == nil
		h.mu.Unlock()
		return alive
	}
	if h.news == nil {
		h.news = make(chan struct{})
		h.later(func() error { return h.fr.WritePing(false, [8]byte{}) })
	}
	news := h.news
	h.mu.Unlock()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-news:
		return true
	case <-h.finished:
	case <-timer.C:
	}
	return false
}

// Close ends the connection and every stream on it.
func (h *Conn) Close() error {
	h.fail(net.ErrClosed)
	return nil
}

func (h *Conn) fail(err error) {
	h.mu.Lock()
	if h.err != nil {
		h.mu.Unlock()
		return
	}
	h.err = err
	for _, s := range h.streams {
		s.end(err)
	}
	h.streams = map[uint32]*Stream{}
	h.queue = nil
	close(h.finished)
	h.mu.Unlock()
	h.c.Close()
	if h.closed != nil {
		h.closed()
	}
}

// lockWriter also bounds the write: a peer that takes nothing for this long is
// gone, and whoever waits for it is let go.
func (h *Conn) lockWriter() {
	h.wmu.Lock()
	h.c.SetWriteDeadline(time.Now().Add(writeTimeout))
}

// later queues a frame. It is called with mu held and does not block.
func (h *Conn) later(write func() error) {
	if h.err != nil {
		return
	}
	if len(h.queue) >= maxQueued {
		go h.fail(errors.New("h2connect: the peer does not read"))
		return
	}
	h.queue = append(h.queue, write)
	select {
	case h.queued <- struct{}{}:
	default:
	}
}

func (h *Conn) flush() {
	for {
		select {
		case <-h.queued:
		case <-h.finished:
			return
		}
		h.mu.Lock()
		list := h.queue
		h.queue = nil
		h.mu.Unlock()
		h.lockWriter()
		var err error
		for _, write := range list {
			if err = write(); err != nil {
				break
			}
		}
		h.wmu.Unlock()
		if err != nil {
			h.fail(err)
			return
		}
	}
}

// reset ends a stream towards the peer. Called with mu held.
func (h *Conn) reset(id uint32, code http2.ErrCode) {
	h.later(func() error { return h.fr.WriteRSTStream(id, code) })
}

// spoil resets a stream on which the peer did something wrong.
func (h *Conn) spoil(id uint32, code http2.ErrCode) {
	h.reset(id, code)
	if s := h.streams[id]; s != nil {
		s.end(&ResetError{code})
		h.drop(s)
	}
}

func (h *Conn) read() {
	first := true
	for {
		f, err := h.fr.ReadFrame()
		var se http2.StreamError
		if errors.As(err, &se) {
			h.mu.Lock()
			h.last = max(h.last, se.StreamID)
			h.spoil(se.StreamID, se.Code)
			h.mu.Unlock()
			continue
		}
		if err == nil {
			if sf, ok := f.(*http2.SettingsFrame); first && (!ok || sf.IsAck()) {
				err = http2.ConnectionError(http2.ErrCodeProtocol)
			} else {
				first = false
				err = h.frame(f)
			}
		}
		if err != nil {
			h.goAway(err)
			return
		}
		h.mu.Lock()
		h.heard = time.Now()
		if h.news != nil {
			close(h.news)
			h.news = nil
		}
		h.mu.Unlock()
	}
}

// goAway tells the peer what it did wrong, if there is still time for that.
func (h *Conn) goAway(err error) {
	var ce http2.ConnectionError
	var code http2.ErrCode
	switch {
	case errors.As(err, &ce):
		code = http2.ErrCode(ce)
	case errors.Is(err, http2.ErrFrameTooLarge):
		code = http2.ErrCodeFrameSize
	default:
		return
	}
	h.c.SetWriteDeadline(time.Now().Add(time.Second))
	h.mu.Lock()
	last := h.last
	h.mu.Unlock()
	h.wmu.Lock()
	h.fr.WriteGoAway(last, code, nil)
	h.wmu.Unlock()
	h.fail(err)
}

func (h *Conn) frame(f http2.Frame) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return h.err // a write failed; nobody would end a stream opened now
	}
	id := f.Header().StreamID
	s := h.streams[id]
	// A stream nobody has opened; one that is gone may still be mentioned.
	idle := id > h.last || (id != 0 && id%2 == 0)
	switch f := f.(type) {
	case *http2.MetaHeadersFrame:
		return h.headers(f, s)
	case *http2.DataFrame:
		n := int64(f.Header().Length)
		if idle {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if h.recv -= n; h.recv < 0 {
			return http2.ConnectionError(http2.ErrCodeFlowControl)
		}
		if h.recv < connWindow/2 {
			back := uint32(connWindow - h.recv)
			h.recv = connWindow
			h.later(func() error { return h.fr.WriteWindowUpdate(0, back) })
		}
		if s == nil {
			return nil
		}
		code := http2.ErrCodeNo
		if s.recvEnd {
			code = http2.ErrCodeStreamClosed
		} else if s.recv -= n; s.recv < 0 {
			code = http2.ErrCodeFlowControl
		}
		if code != http2.ErrCodeNo {
			h.spoil(id, code)
			return nil
		}
		s.in.Write(f.Data())
		s.giveBack(n - int64(len(f.Data()))) // padding
		if f.StreamEnded() {
			s.recvEnd = true
			h.settle(s)
		}
		s.readable.Broadcast()
	case *http2.WindowUpdateFrame:
		if id == 0 {
			if h.send += int64(f.Increment); h.send > maxWindow {
				return http2.ConnectionError(http2.ErrCodeFlowControl)
			}
			for _, s := range h.streams {
				s.writable.Broadcast()
			}
			return nil
		}
		if idle {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if s != nil {
			if s.send += int64(f.Increment); s.send > maxWindow {
				h.spoil(id, http2.ErrCodeFlowControl)
				return nil
			}
			s.writable.Broadcast()
		}
	case *http2.RSTStreamFrame:
		if idle {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if s != nil {
			s.end(&ResetError{f.ErrCode})
			h.drop(s)
		}
	case *http2.SettingsFrame:
		return h.settings(f)
	case *http2.PingFrame:
		if !f.IsAck() {
			data := f.Data
			h.later(func() error { return h.fr.WritePing(true, data) })
		}
	case *http2.GoAwayFrame:
		h.noMore = true
		if h.srv == nil {
			for id, s := range h.streams {
				if id > f.LastStreamID {
					s.end(ErrUnavailable)
					h.drop(s)
				}
			}
		}
	case *http2.PushPromiseFrame:
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	return nil // priorities and frames of extensions
}

func (h *Conn) settings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	err := f.ForeachSetting(func(s http2.Setting) error {
		if err := s.Valid(); err != nil {
			return err
		}
		switch s.ID {
		case http2.SettingMaxConcurrentStreams:
			h.peerMax = s.Val
		case http2.SettingInitialWindowSize:
			more := int64(s.Val) - h.initial
			h.initial = int64(s.Val)
			for _, st := range h.streams {
				if st.send += more; st.send > maxWindow {
					return http2.ConnectionError(http2.ErrCodeFlowControl)
				}
				st.writable.Broadcast()
			}
		}
		return nil
	})
	if err == nil {
		h.later(h.fr.WriteSettingsAck)
	}
	return err
}

// headers is a request on the server's side, an answer on the client's, or
// trailers, of which only the end of the stream matters.
func (h *Conn) headers(f *http2.MetaHeadersFrame, s *Stream) error {
	id := f.Header().StreamID
	malformed := func() error {
		h.spoil(id, http2.ErrCodeProtocol)
		return nil
	}
	if s != nil {
		switch {
		case h.srv == nil && s.header == nil:
			status := f.PseudoValue("status")
			if len(status) != 3 || f.Truncated {
				return malformed()
			}
			if status[0] == '1' && !f.StreamEnded() {
				return nil // an interim answer
			}
			if _, err := fmt.Sscanf(status, "%3d", &s.status); err != nil {
				return malformed()
			}
			s.header = regular(f)
		case s.recvEnd || !f.StreamEnded():
			return malformed()
		}
		if f.StreamEnded() {
			s.recvEnd = true
			h.settle(s)
		}
		s.readable.Broadcast()
		return nil
	}
	if h.srv == nil {
		if id > h.last || id%2 == 0 {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		return nil // an answer that comes too late
	}
	if id%2 == 0 || id <= h.last {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	h.last = id
	if h.noMore || h.active >= h.srv.MaxStreams {
		h.reset(id, http2.ErrCodeRefusedStream)
		return nil
	}
	if f.Truncated {
		h.reset(id, http2.ErrCodeEnhanceYourCalm)
		return nil
	}
	req := request(f)
	if req == nil {
		return malformed()
	}
	if tc, ok := h.c.(*tls.Conn); ok {
		cs := tc.ConnectionState()
		req.TLS = &cs
	}
	req.RemoteAddr = h.c.RemoteAddr().String()
	s = h.stream(id)
	s.request = req
	s.recvEnd = f.StreamEnded()
	h.active++
	h.c.SetReadDeadline(time.Time{})
	go func() {
		defer h.over(s)
		h.srv.Handler(s)
	}()
	return nil
}

// over is the end of a handler.
func (h *Conn) over(s *Stream) {
	s.Close()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active--; h.active == 0 && h.err == nil {
		h.c.SetReadDeadline(time.Now().Add(h.srv.IdleTimeout))
	}
}

func regular(f *http2.MetaHeadersFrame) http.Header {
	out := http.Header{}
	for _, x := range f.RegularFields() {
		out.Add(http.CanonicalHeaderKey(x.Name), x.Value)
	}
	return out
}

// request is nil for one that is malformed (RFC 9113 §8.2.2, §8.3.1, §8.5).
func request(f *http2.MetaHeadersFrame) *http.Request {
	r := &http.Request{Method: f.PseudoValue("method"), Host: f.PseudoValue("authority"), Header: regular(f),
		Proto: "HTTP/2.0", ProtoMajor: 2, Body: http.NoBody}
	names := map[string]bool{}
	for _, p := range f.PseudoFields() {
		names[p.Name] = true
	}
	if names[":status"] || names[":protocol"] || r.Method == "" || r.Host == "" {
		return nil
	}
	if r.Method == http.MethodConnect {
		if names[":path"] || names[":scheme"] {
			return nil
		}
		r.URL = &url.URL{Host: r.Host}
	} else {
		u, err := url.ParseRequestURI(f.PseudoValue("path"))
		if err != nil || !strings.HasPrefix(f.PseudoValue("path"), "/") || !names[":scheme"] {
			return nil
		}
		r.URL = u
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Transfer-Encoding", "Upgrade"} {
		if _, there := r.Header[name]; there {
			return nil
		}
	}
	for _, host := range r.Header["Host"] {
		if host != r.Host {
			return nil
		}
	}
	return r
}

func (h *Conn) stream(id uint32) *Stream {
	s := &Stream{h: h, id: id, send: h.initial}
	if h.srv == nil {
		s.recv = streamWindow
	}
	s.readable.L, s.writable.L = &h.mu, &h.mu
	h.streams[id] = s
	return s
}

// settle forgets a stream that ended in both directions.
func (h *Conn) settle(s *Stream) {
	if s.recvEnd && s.sendEnd {
		h.drop(s)
	}
}

func (h *Conn) drop(s *Stream) {
	delete(h.streams, s.id)
	if h.closeIdle && len(h.streams) == 0 && h.err == nil {
		h.noMore = true
		// What is queued is still written: it may be the end of the stream.
		h.later(h.leave)
	}
}

// leave ends a client's connection. The other side closes it: closing here
// while something is still arriving would make the kernel discard, on the way,
// what was sent last.
func (h *Conn) leave() error {
	h.fr.WriteGoAway(0, http2.ErrCodeNo, nil)
	c, ok := h.c.(interface{ CloseWrite() error })
	if !ok {
		return io.EOF
	}
	time.AfterFunc(lingerTimeout, func() { h.fail(io.EOF) })
	return c.CloseWrite()
}

// writeHeaders is called with wmu held.
func (h *Conn) writeHeaders(id uint32, end bool, fields ...hpack.HeaderField) error {
	h.hbuf.Reset()
	for _, f := range fields {
		f.Sensitive = true // a grant is not for any table
		h.henc.WriteField(f)
	}
	block := h.hbuf.Bytes()
	n := min(len(block), frameSize)
	err := h.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[:n], EndStream: end, EndHeaders: n == len(block)})
	for block = block[n:]; err == nil && len(block) > 0; block = block[n:] {
		n = min(len(block), frameSize)
		err = h.fr.WriteContinuation(id, n == len(block), block[:n])
	}
	return err
}

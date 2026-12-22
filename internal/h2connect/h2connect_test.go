package h2connect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// pair returns the two ends of a TCP connection, which unlike net.Pipe has
// room for what nobody has read yet.
func pair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func serve(t *testing.T, handler func(*Stream)) net.Conn {
	client, server := pair(t)
	s := &Server{Handler: handler, MaxStreams: 4, HeaderTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second}
	go s.Serve(server)
	return client
}

func dial(t *testing.T, c net.Conn) *Conn {
	t.Helper()
	h, err := NewClient(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

// closesFirst says "bye" and ends its direction, and only then reads: what it
// read is sent to got.
func closesFirst(got chan<- string) func(*Stream) {
	return func(s *Stream) {
		s.Accept(http.Header{"Stit-Flow": {"f1"}})
		io.WriteString(s, "bye")
		s.CloseWrite()
		b, err := io.ReadAll(s)
		if err != nil {
			b = []byte(err.Error())
		}
		got <- string(b)
	}
}

func TestEachDirectionEndsByItself(t *testing.T) {
	got := make(chan string, 1)
	h := dial(t, serve(t, closesFirst(got)))
	s, status, header, err := h.Connect(ctx(t), "db:443", http.Header{"Stit-Grant": {strings.Repeat("g", 40<<9)}})
	if err != nil || status != 200 || header.Get("Stit-Flow") != "f1" {
		t.Fatal(status, header, err)
	}
	if b, err := io.ReadAll(s); string(b) != "bye" || err != nil {
		t.Fatalf("%q %v", b, err)
	}
	// The service has finished; the user has not.
	big := strings.Repeat("x", 3*streamWindow)
	if _, err := io.WriteString(s, big); err != nil {
		t.Fatal(err)
	}
	s.CloseWrite()
	if b := <-got; b != big {
		t.Fatalf("%d bytes arrived: %.60q", len(b), b)
	}
}

// The other side of both is the implementation of golang.org/x/net.
func TestAgainstTheLibrary(t *testing.T) {
	t.Run("its client", func(t *testing.T) {
		got := make(chan string, 1)
		cc, err := (&http2.Transport{}).NewClientConn(serve(t, closesFirst(got)))
		if err != nil {
			t.Fatal(err)
		}
		pr, pw := io.Pipe()
		req, _ := http.NewRequestWithContext(ctx(t), http.MethodConnect, "https://db:443", pr)
		resp, err := cc.RoundTrip(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		}
		go func() {
			io.Copy(pw, strings.NewReader(strings.Repeat("y", 2*streamWindow)))
			pw.Close()
		}()
		if b, err := io.ReadAll(resp.Body); string(b) != "bye" || err != nil {
			t.Fatalf("%q %v", b, err)
		}
		if b := <-got; len(b) != 2*streamWindow {
			t.Fatalf("%d bytes arrived: %.60q", len(b), b)
		}
	})
	t.Run("its server", func(t *testing.T) {
		client, server := pair(t)
		go (&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Host != "db:443" {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(200)
			http.NewResponseController(w).Flush()
			io.Copy(flusher{w}, r.Body)
		})})
		s, _, _, err := dial(t, client).Connect(ctx(t), "db:443", nil)
		if err != nil {
			t.Fatal(err)
		}
		sent := strings.Repeat("z", 2*streamWindow)
		go func() {
			io.WriteString(s, sent)
			s.CloseWrite()
		}()
		if b, err := io.ReadAll(s); string(b) != sent || err != nil {
			t.Fatalf("%d bytes, %v", len(b), err)
		}
	})
}

type flusher struct{ http.ResponseWriter }

func (f flusher) Write(p []byte) (int, error) {
	n, err := f.ResponseWriter.Write(p)
	http.NewResponseController(f.ResponseWriter).Flush()
	return n, err
}

func TestACutIsNotACleanEnd(t *testing.T) {
	h := dial(t, serve(t, func(s *Stream) {
		s.Accept(nil)
		io.WriteString(s, "part")
		switch s.Request().Host {
		case "cut:443":
			s.Abort()
		case "keep:443":
			io.Copy(io.Discard, s)
		}
	}))
	keep, _, _, err := h.Connect(ctx(t), "keep:443", nil) // the connection stays open
	if err != nil {
		t.Fatal(err)
	}
	defer keep.Close()
	for host, clean := range map[string]bool{"cut:443": false, "end:443": true} {
		s, _, _, err := h.Connect(ctx(t), host, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(s)
		var reset *ResetError
		if (err == nil) != clean || (!clean && !errors.As(err, &reset)) || (clean && string(b) != "part") {
			t.Errorf("%s: %q %v", host, b, err)
		}
	}
}

func TestATunnelNobodyReadsHoldsUpNobody(t *testing.T) {
	stuck := make(chan int, 1)
	h := dial(t, serve(t, func(s *Stream) {
		s.Accept(nil)
		if s.Request().Host == "stuck:443" {
			s.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			n, err := s.Write(make([]byte, 8*connWindow))
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error(err)
			}
			stuck <- n
			return
		}
		io.Copy(s, s)
		s.CloseWrite()
	}))
	if _, _, _, err := h.Connect(ctx(t), "stuck:443", nil); err != nil {
		t.Fatal(err)
	}
	s, _, _, err := h.Connect(ctx(t), "echo:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	sent := bytes.Repeat([]byte("echo"), connWindow/2)
	go func() {
		s.Write(sent)
		s.CloseWrite()
	}()
	if b, err := io.ReadAll(s); !bytes.Equal(b, sent) || err != nil {
		t.Fatalf("%d of %d bytes, %v", len(b), len(sent), err)
	}
	if n := <-stuck; n != streamWindow {
		t.Errorf("%d bytes were taken from a tunnel nobody reads, the window is %d", n, streamWindow)
	}
}

func TestDeadlinesAndRefusals(t *testing.T) {
	c := serve(t, func(s *Stream) {
		if s.Request().Host == "no:443" {
			s.Refuse(403, http.Header{"Stit-Reason": {"grant_expired"}})
			return
		}
		s.Accept(nil)
		io.Copy(io.Discard, s)
	})
	h := dial(t, c)
	s, _, _, err := h.Connect(ctx(t), "yes:443", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := s.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error(err)
	}
	if no, status, header, err := h.Connect(ctx(t), "no:443", nil); no != nil || status != 403 || header.Get("Stit-Reason") != "grant_expired" || err != nil {
		t.Error(no, status, header, err)
	}
	// Four at most, and one is taken.
	for range 3 {
		if _, _, _, err := h.Connect(ctx(t), "yes:443", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := h.Connect(ctx(t), "yes:443", nil); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a fifth: %v", err)
	}
	h.mu.Lock()
	all := []*Stream{}
	for _, s := range h.streams {
		all = append(all, s)
	}
	h.mu.Unlock()
	for _, s := range all {
		s.Close()
	}
	select {
	case <-h.finished:
	case <-time.After(2 * time.Second):
		t.Error("the connection outlived its last tunnel")
	}
}

// raw is a client that can do everything wrong.
type raw struct {
	t    *testing.T
	c    net.Conn
	fr   *http2.Framer
	next uint32
}

func newRaw(t *testing.T, handler func(*Stream)) *raw {
	c := serve(t, handler)
	io.WriteString(c, http2.ClientPreface)
	r := &raw{t: t, c: c, fr: http2.NewFramer(c, c), next: 1}
	r.fr.AllowIllegalWrites = true
	return r
}

func (r *raw) settings(s ...http2.Setting) *raw { r.fr.WriteSettings(s...); return r }

func (r *raw) headers(end bool, fields ...string) uint32 {
	var b bytes.Buffer
	e := hpack.NewEncoder(&b)
	for i := 0; i < len(fields); i += 2 {
		e.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	id := r.next
	r.next += 2
	r.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: b.Bytes(), EndStream: end, EndHeaders: true})
	return id
}

// verdict reads until the server resets the stream, answers it or gives up on
// the connection.
func (r *raw) verdict(id uint32) string {
	r.c.SetReadDeadline(time.Now().Add(4 * time.Second))
	for {
		f, err := r.fr.ReadFrame()
		if err != nil {
			return "closed"
		}
		switch f := f.(type) {
		case *http2.GoAwayFrame:
			return "GOAWAY " + f.ErrCode.String()
		case *http2.RSTStreamFrame:
			if f.StreamID == id {
				return "RST " + f.ErrCode.String()
			}
		case *http2.HeadersFrame:
			if f.StreamID == id {
				return "answer"
			}
		}
	}
}

func TestWhatIsWrongIsRefused(t *testing.T) {
	connect := []string{":method", "CONNECT", ":authority", "db:443"}
	hold := func(s *Stream) { s.Accept(nil); io.Copy(io.Discard, s) }
	for name, c := range map[string]struct {
		do   func(r *raw) uint32
		want string
	}{
		"a good request": {func(r *raw) uint32 { return r.settings().headers(false, connect...) }, "answer"},
		"no settings":    {func(r *raw) uint32 { return r.headers(false, connect...) }, "GOAWAY PROTOCOL_ERROR"},
		"a path in CONNECT": {func(r *raw) uint32 {
			return r.settings().headers(false, append([]string{":path", "/", ":scheme", "https"}, connect...)...)
		}, "RST PROTOCOL_ERROR"},
		"no authority": {func(r *raw) uint32 { return r.settings().headers(false, ":method", "CONNECT") }, "RST PROTOCOL_ERROR"},
		"another host": {func(r *raw) uint32 {
			return r.settings().headers(false, append(connect[:4:4], "host", "other:443")...)
		}, "RST PROTOCOL_ERROR"},
		"a header of HTTP/1.1": {func(r *raw) uint32 {
			return r.settings().headers(false, append(connect[:4:4], "transfer-encoding", "chunked")...)
		}, "RST PROTOCOL_ERROR"},
		"an upper case name": {func(r *raw) uint32 {
			return r.settings().headers(false, append(connect[:4:4], "Stit-Grant", "x")...)
		}, "RST PROTOCOL_ERROR"},
		"too long a header": {func(r *raw) uint32 {
			var b bytes.Buffer
			e := hpack.NewEncoder(&b)
			for i := 0; i < len(connect); i += 2 {
				e.WriteField(hpack.HeaderField{Name: connect[i], Value: connect[i+1]})
			}
			// One entry of the table, named again and again.
			for range 20 {
				e.WriteField(hpack.HeaderField{Name: "x", Value: strings.Repeat("a", 3000)})
			}
			r.settings()
			r.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: b.Bytes(), EndHeaders: true})
			return 1
		}, "RST ENHANCE_YOUR_CALM"},
		"an even number": {func(r *raw) uint32 { r.next = 2; return r.settings().headers(false, connect...) }, "GOAWAY PROTOCOL_ERROR"},
		"a number too low": {func(r *raw) uint32 {
			r.next = 5
			r.settings().headers(false, connect...)
			r.next = 3
			r.headers(false, connect...)
			return 99
		}, "GOAWAY PROTOCOL_ERROR"},
		"data for nothing": {func(r *raw) uint32 { r.settings().fr.WriteData(7, false, []byte("x")); return 99 }, "GOAWAY PROTOCOL_ERROR"},
		"data before the answer": {func(r *raw) uint32 {
			r.settings()
			id := r.headers(false, append(connect[:3:3], "slow:443")...)
			r.fr.WriteData(id, false, []byte("x"))
			return id
		}, "RST FLOW_CONTROL_ERROR"},
		"data after the end": {func(r *raw) uint32 {
			r.settings()
			id := r.headers(true, append(connect[:3:3], "slow:443")...)
			r.fr.WriteData(id, false, []byte("x"))
			return id
		}, "RST STREAM_CLOSED"},
		"a window that overflows": {func(r *raw) uint32 {
			r.settings().fr.WriteWindowUpdate(0, maxWindow)
			return 99
		}, "GOAWAY FLOW_CONTROL_ERROR"},
		"a push": {func(r *raw) uint32 {
			r.settings().headers(false, connect...)
			r.fr.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, EndHeaders: true})
			return 99
		}, "GOAWAY PROTOCOL_ERROR"},
		"no request at all": {func(r *raw) uint32 { r.settings(); return 99 }, "closed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRaw(t, func(s *Stream) {
				if s.Request().Host == "slow:443" {
					time.Sleep(200 * time.Millisecond)
				}
				hold(s)
			})
			if got := r.verdict(c.do(r)); got != c.want {
				t.Errorf("%s, want %s", got, c.want)
			}
		})
	}
}

// A client that opens and resets does not get more handlers than one that
// keeps its streams (CVE-2023-44487).
func TestResetsDoNotMakeRoom(t *testing.T) {
	var mu sync.Mutex
	running, most := 0, 0
	r := newRaw(t, func(s *Stream) {
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
	})
	r.settings()
	go io.Copy(io.Discard, r.c)
	for range 500 {
		id := r.headers(false, ":method", "CONNECT", ":authority", "db:443")
		r.fr.WriteRSTStream(id, http2.ErrCodeCancel)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if most == 0 || most > 4 {
		t.Errorf("%d handlers at once, 4 are allowed", most)
	}
}

// Answers nobody reads are not kept for ever.
func TestAPeerThatDoesNotReadIsLetGo(t *testing.T) {
	r := newRaw(t, func(s *Stream) { s.Accept(nil); io.Copy(io.Discard, s) })
	r.settings().headers(false, ":method", "CONNECT", ":authority", "db:443")
	r.c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	for {
		if err := r.fr.WritePing(false, [8]byte{}); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("still there")
			}
			return
		}
	}
}

// FuzzServer lets anything at all follow the preface. The server may refuse
// it, but has to end every handler and the connection with it.
func FuzzServer(f *testing.F) {
	frames := func(write func(*http2.Framer, []byte)) []byte {
		var b, block bytes.Buffer
		e := hpack.NewEncoder(&block)
		e.WriteField(hpack.HeaderField{Name: ":method", Value: "CONNECT"})
		e.WriteField(hpack.HeaderField{Name: ":authority", Value: "db:443"})
		fr := http2.NewFramer(&b, nil)
		fr.AllowIllegalWrites = true
		fr.WriteSettings()
		write(fr, block.Bytes())
		return b.Bytes()
	}
	open := func(fr *http2.Framer, id uint32, block []byte) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block, EndHeaders: true})
	}
	f.Add(frames(func(fr *http2.Framer, b []byte) {
		open(fr, 1, b)
		fr.WriteWindowUpdate(1, 100)
		fr.WriteData(1, true, []byte("hello"))
	}))
	f.Add(frames(func(fr *http2.Framer, b []byte) {
		open(fr, 1, b)
		open(fr, 3, b)
		fr.WriteRSTStream(1, http2.ErrCodeCancel)
		fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20})
		fr.WriteDataPadded(3, false, []byte("x"), make([]byte, 20))
		fr.WriteGoAway(0, http2.ErrCodeNo, nil)
	}))
	f.Add(frames(func(fr *http2.Framer, b []byte) {
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: b[:3]})
		fr.WriteContinuation(1, true, b[3:])
		fr.WritePing(false, [8]byte{1})
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: b, EndHeaders: true, EndStream: true})
	}))
	f.Fuzz(func(t *testing.T, in []byte) {
		client, server := net.Pipe()
		go io.Copy(io.Discard, client)
		var running atomic.Int64
		s := &Server{MaxStreams: 4, HeaderTimeout: time.Second, IdleTimeout: time.Second, Handler: func(s *Stream) {
			running.Add(1)
			defer running.Add(-1)
			s.Accept(nil)
			io.Copy(s, s)
			s.CloseWrite()
		}}
		served := make(chan struct{})
		go func() {
			s.Serve(server)
			close(served)
		}()
		io.WriteString(client, http2.ClientPreface)
		client.Write(in)
		client.Close()
		limit := time.After(5 * time.Second)
		select {
		case <-served:
		case <-limit:
			t.Fatal("the connection is still served")
		}
		for running.Load() != 0 {
			select {
			case <-limit:
				t.Fatal("a handler is still running")
			case <-time.After(time.Millisecond):
			}
		}
	})
}

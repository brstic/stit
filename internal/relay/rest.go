package relay

import (
	"io"
	"sync"
)

// The transport reports that a connector cut a flow only after everything
// that arrived before has been read: up to 4 MiB, at the pace of the user, who
// may not read at all. A revoked flow would live on for that long. But the
// transport closes the request body as soon as the stream has ended, however
// it did; the rest can then be read at once, and says how.

// watched is a request body that tells when the transport is done with it.
type watched struct {
	io.ReadCloser
	mu    sync.Mutex
	eof   bool // the user ended their direction; a Close says nothing then
	once  sync.Once
	ended chan struct{}

	// finished says that nothing more of the body will be sent. After a
	// clean end on both sides everything has been, END_STREAM included.
	finished chan struct{}
	last     sync.Once
}

func watch(body io.ReadCloser) *watched {
	return &watched{ReadCloser: body, ended: make(chan struct{}), finished: make(chan struct{})}
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.ReadCloser.Read(p)
	if err == io.EOF {
		w.mu.Lock()
		w.eof = true
		w.mu.Unlock()
	}
	return n, err
}

func (w *watched) Close() error {
	w.mu.Lock()
	eof := w.eof
	w.mu.Unlock()
	if !eof {
		w.once.Do(func() { close(w.ended) })
	}
	w.last.Do(func() { close(w.finished) })
	return w.ReadCloser.Close()
}

// rest is a response body of which the remainder can be taken in at once.
type rest struct {
	mu   sync.Mutex
	body io.Reader
	held []byte
	err  error // set once the body has been read to its end
}

func (r *rest) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		n, err := r.body.Read(p)
		if err != nil {
			r.err = err
		}
		return n, err
	}
	if len(r.held) == 0 {
		return 0, r.err
	}
	n := copy(p, r.held)
	r.held = r.held[n:]
	return n, nil
}

// take reads the remainder of a stream that has ended and returns nil if the
// end was a clean one. What was cut off is not kept.
func (r *rest) take() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		held, err := io.ReadAll(r.body)
		if err == nil {
			r.held, r.err = held, io.EOF
		} else {
			r.err = err
		}
	}
	if r.err == io.EOF {
		return nil
	}
	return r.err
}

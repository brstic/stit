package audit

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is what an enforcement point (connector, gateway, broker, relay)
// records. It never contains payload bytes, tokens or credentials.
type Event struct {
	Seq      int64          `json:"seq"`
	ID       string         `json:"id"`
	Time     int64          `json:"time"`
	Type     string         `json:"type"`
	Tenant   string         `json:"tenant,omitempty"`
	Service  string         `json:"service,omitempty"`
	Subject  string         `json:"subject,omitempty"`
	Session  string         `json:"session,omitempty"`
	Grant    string         `json:"grant,omitempty"`
	Reason   string         `json:"reason,omitempty"`
	Flow     string         `json:"flow,omitempty"`
	BytesIn  int64          `json:"bytesIn,omitempty"`
	BytesOut int64          `json:"bytesOut,omitempty"`
	Detail   map[string]any `json:"detail,omitempty"`
}

// ErrFull is returned when the local queue cannot take another event. A
// privileged action whose record cannot be stored must not happen.
var ErrFull = errors.New("audit: local queue is full")

// Queue is the bounded local buffer between an enforcement point and the
// audit pipeline. Sequence numbers are gap free and survive restarts, so the
// receiving side can tell a lost event from a quiet period.
//
// When the pipeline is unreachable the queue fills up. From then on Record
// fails: callers refuse privileged actions (fail closed) instead of
// performing them unrecorded. Routine events may be recorded with
// RecordOrCount, which never blocks the data path: when there is no room the
// event is dropped, the drop is counted, and the first event that fits again
// carries the number of events lost, so the loss itself is on the record.
type Queue struct {
	mu       sync.Mutex
	capacity int
	items    []Event
	seq      int64
	dropped  int64
	path     string
	aead     cipher.AEAD
	clock    func() time.Time
}

// NewQueue creates a queue holding at most capacity events. When dir is not
// empty the queue is persisted there, encrypted with key (32 bytes), and an
// existing queue is loaded.
func NewQueue(capacity int, dir string, key []byte) (*Queue, error) {
	q := &Queue{capacity: capacity}
	if dir == "" {
		return q, nil
	}
	if len(key) != 32 {
		return nil, errors.New("audit: the queue key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if q.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	q.path = filepath.Join(dir, "audit-queue.bin")
	if err := q.load(); err != nil {
		return nil, err
	}
	return q, nil
}

type persisted struct {
	Seq     int64   `json:"seq"`
	Dropped int64   `json:"dropped"`
	Items   []Event `json:"items"`
}

func (q *Queue) load() error {
	raw, err := os.ReadFile(q.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	ns := q.aead.NonceSize()
	if len(raw) < ns {
		return errors.New("audit: queue file is damaged")
	}
	plain, err := q.aead.Open(nil, raw[:ns], raw[ns:], []byte("stit-audit-queue-v1"))
	if err != nil {
		// A queue that cannot be decrypted is not silently discarded: the
		// instance must not continue as if nothing had been pending.
		return errors.New("audit: queue file cannot be decrypted")
	}
	var p persisted
	if err := json.Unmarshal(plain, &p); err != nil {
		return err
	}
	q.seq, q.dropped, q.items = p.Seq, p.Dropped, p.Items
	return nil
}

// save writes the queue atomically. Called with the lock held.
func (q *Queue) save() error {
	if q.path == "" {
		return nil
	}
	plain, err := json.Marshal(persisted{Seq: q.seq, Dropped: q.dropped, Items: q.items})
	if err != nil {
		return err
	}
	nonce := make([]byte, q.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := q.aead.Seal(nonce, nonce, plain, []byte("stit-audit-queue-v1"))
	tmp := q.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, q.path)
}

func (q *Queue) now() time.Time {
	if q.clock != nil {
		return q.clock()
	}
	return time.Now()
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 32)
	for i, v := range b {
		out[2*i], out[2*i+1] = hexdigits[v>>4], hexdigits[v&15]
	}
	return string(out)
}

func (q *Queue) push(e Event) (Event, error) {
	if len(q.items) >= q.capacity {
		return e, ErrFull
	}
	prevSeq, prevItems, prevDropped := q.seq, q.items, q.dropped
	q.seq++
	e.Seq = q.seq
	if e.ID == "" {
		e.ID = newID()
	}
	if e.Time == 0 {
		e.Time = q.now().Unix()
	}
	if q.dropped > 0 {
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail["eventsLostBefore"] = q.dropped
		q.dropped = 0
	}
	q.items = append(q.items, e)
	if err := q.save(); err != nil {
		// An event that is not durable does not count as recorded.
		q.seq, q.items, q.dropped = prevSeq, prevItems, prevDropped
		return e, err
	}
	return e, nil
}

// Record stores an event or fails. Use it before a privileged action and
// refuse the action when it fails.
func (q *Queue) Record(e Event) (Event, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.push(e)
}

// RecordOrCount stores a routine event when there is room and counts it as
// lost otherwise. It reports whether the event was stored.
func (q *Queue) RecordOrCount(e Event) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, err := q.push(e); err != nil {
		q.dropped++
		return false
	}
	return true
}

// Pending returns up to max queued events without removing them.
func (q *Queue) Pending(max int) []Event {
	q.mu.Lock()
	defer q.mu.Unlock()
	if max <= 0 || max > len(q.items) {
		max = len(q.items)
	}
	return append([]Event{}, q.items[:max]...)
}

// Ack removes every event with a sequence number up to and including seq.
func (q *Queue) Ack(seq int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for n < len(q.items) && q.items[n].Seq <= seq {
		n++
	}
	if n == 0 {
		return nil
	}
	q.items = append([]Event{}, q.items[n:]...)
	return q.save()
}

// Stats describes the queue.
type Stats struct {
	Queued   int   `json:"queued"`
	Capacity int   `json:"capacity"`
	Dropped  int64 `json:"dropped"`
	LastSeq  int64 `json:"lastSeq"`
}

// Stats returns the current state.
func (q *Queue) Stats() Stats {
	q.mu.Lock()
	defer q.mu.Unlock()
	return Stats{Queued: len(q.items), Capacity: q.capacity, Dropped: q.dropped, LastSeq: q.seq}
}

// Drain sends pending events in batches until the queue is empty or send
// fails. send returns the highest contiguous sequence number the receiver
// has stored.
func (q *Queue) Drain(ctx context.Context, batch int, send func(context.Context, []Event) (int64, error)) error {
	for {
		pending := q.Pending(batch)
		if len(pending) == 0 {
			return nil
		}
		acked, err := send(ctx, pending)
		if err != nil {
			return err
		}
		if acked < pending[0].Seq {
			return errors.New("audit: the receiver did not acknowledge any event")
		}
		if err := q.Ack(acked); err != nil {
			return err
		}
	}
}

// Tracker follows the event sequence of one source on the receiving side.
type Tracker struct {
	// Contiguous is the highest sequence number below which nothing is
	// missing.
	Contiguous int64 `json:"contiguous"`
}

// Gap describes missing events.
type Gap struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// Accept classifies incoming events (ascending) against the tracker. It
// returns the events that are new, how many were duplicates, and a gap when
// the first new event does not follow the last stored one. After a gap the
// tracker moves past it: the loss is recorded once, not on every sync.
func (t *Tracker) Accept(events []Event) (fresh []Event, duplicates int, gap *Gap) {
	for _, e := range events {
		switch {
		case e.Seq <= t.Contiguous:
			duplicates++
		case e.Seq == t.Contiguous+1:
			fresh = append(fresh, e)
			t.Contiguous = e.Seq
		default:
			if gap == nil {
				gap = &Gap{From: t.Contiguous + 1, To: e.Seq - 1}
			} else {
				gap.To = e.Seq - 1
			}
			fresh = append(fresh, e)
			t.Contiguous = e.Seq
		}
	}
	return fresh, duplicates, gap
}

// seqBytes is used by tests that corrupt the file on purpose.
func seqBytes(n int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(n))
	return b
}

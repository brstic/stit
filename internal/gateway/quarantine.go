package gateway

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/grant"
)

// Quarantine holds uploaded content where nothing runs it and nothing serves
// it. Files are stored under random names without extension, readable only
// by the gateway's account, and leave only through Release: an explicit,
// recorded approval by a named person.
type Quarantine struct {
	// Dir is the quarantine directory; Published is where released files
	// are copied.
	Dir       string
	Published string

	mu sync.Mutex
}

// Item describes one quarantined upload.
type Item struct {
	ID          string `json:"id"`
	Tenant      string `json:"tenant"`
	Workload    string `json:"workload"`
	Route       string `json:"route"`
	Subject     string `json:"subject"`
	ContentType string `json:"contentType"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	ReceivedAt  int64  `json:"receivedAt"`
	ReleasedBy  string `json:"releasedBy,omitempty"`
	ReleasedAt  int64  `json:"releasedAt,omitempty"`
	ReleasedAs  string `json:"releasedAs,omitempty"`
}

var (
	ErrNotQuarantined = errors.New("gateway: no such quarantined item")
	ErrReleaseName    = errors.New("gateway: release name must be a plain file name")
	idPattern         = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	namePattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// Put stores data and returns its record.
func (q *Quarantine) Put(it Item, data []byte) (Item, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := os.MkdirAll(q.Dir, 0o700); err != nil {
		return it, err
	}
	sum := sha256.Sum256(data)
	it.ID, it.Size, it.SHA256 = grant.NewID(), int64(len(data)), hex.EncodeToString(sum[:])
	// No execute bit, no extension, no name chosen by the sender.
	if err := os.WriteFile(filepath.Join(q.Dir, it.ID+".bin"), data, 0o600); err != nil {
		return it, err
	}
	meta, _ := json.Marshal(it)
	return it, os.WriteFile(filepath.Join(q.Dir, it.ID+".json"), meta, 0o600)
}

// Get returns the record of an item.
func (q *Quarantine) Get(id string) (Item, error) {
	var it Item
	if !idPattern.MatchString(id) {
		return it, ErrNotQuarantined
	}
	raw, err := os.ReadFile(filepath.Join(q.Dir, id+".json"))
	if err != nil {
		return it, ErrNotQuarantined
	}
	return it, json.Unmarshal(raw, &it)
}

// List returns every item, released or not.
func (q *Quarantine) List() ([]Item, error) {
	entries, err := os.ReadDir(q.Dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var out []Item
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok {
			if it, err := q.Get(id); err == nil {
				out = append(out, it)
			}
		}
	}
	return out, nil
}

// Release publishes an item under name after approval by approver. The
// content is verified against the recorded hash first.
func (q *Quarantine) Release(id, name, approver string, at time.Time) (Item, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	it, err := q.Get(id)
	if err != nil {
		return it, err
	}
	if approver == "" || approver == it.Subject {
		return it, errors.New("gateway: release needs an approver other than the uploader")
	}
	if !namePattern.MatchString(name) || strings.Contains(name, "..") {
		return it, ErrReleaseName
	}
	data, err := os.ReadFile(filepath.Join(q.Dir, id+".bin"))
	if err != nil {
		return it, ErrNotQuarantined
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != it.SHA256 {
		return it, errors.New("gateway: quarantined content changed since upload")
	}
	if err := os.MkdirAll(q.Published, 0o755); err != nil {
		return it, err
	}
	if err := os.WriteFile(filepath.Join(q.Published, name), data, 0o644); err != nil {
		return it, err
	}
	it.ReleasedBy, it.ReleasedAt, it.ReleasedAs = approver, at.Unix(), name
	meta, _ := json.Marshal(it)
	return it, os.WriteFile(filepath.Join(q.Dir, id+".json"), meta, 0o600)
}

// expansion returns how many bytes an archive would unpack to, reading no
// more than limit. ok is false when data is not an archive this gateway can
// measure.
func expansion(data []byte, limit int64) (size int64, archive, ok bool) {
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("PK\x05\x06")):
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return 0, true, false
		}
		for _, f := range zr.File {
			// The declared size is not trusted: the entry is read.
			rc, err := f.Open()
			if err != nil {
				return 0, true, false
			}
			n, err := io.Copy(io.Discard, io.LimitReader(rc, limit-size+1))
			rc.Close()
			size += n
			if size > limit {
				return size, true, true
			}
			if err != nil {
				return 0, true, false
			}
		}
		return size, true, true
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return 0, true, false
		}
		n, err := io.Copy(io.Discard, io.LimitReader(zr, limit+1))
		if err != nil && n <= limit {
			return 0, true, false
		}
		return n, true, true
	}
	return 0, false, true
}

func (g *Gateway) serveUpload(x *exchange) {
	up := x.route.Upload
	if g.Quarantine == nil {
		x.refuse(http.StatusServiceUnavailable, "quarantine_unavailable", "uploads cannot be accepted right now")
		return
	}
	if enc := x.r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		x.refuse(http.StatusUnsupportedMediaType, "content_encoding", "uploads are sent without content encoding")
		return
	}
	mt, good := mediaType(x.r.Header.Get("Content-Type"))
	if !good || !oneOf(up.ContentTypes, mt) {
		x.refuse(http.StatusUnsupportedMediaType, "content_type", "this type of file is not accepted here")
		return
	}
	data, ok := x.readBody(up.MaxBytes)
	if !ok {
		return
	}
	if len(data) == 0 {
		x.refuse(http.StatusBadRequest, "empty_upload", "the upload is empty")
		return
	}
	// What the bytes are must agree with what the sender says they are.
	sniffed, _, _ := strings.Cut(http.DetectContentType(data), ";")
	if sniffed == "application/x-gzip" {
		sniffed = "application/gzip"
	}
	if sniffed != mt {
		x.refuse(http.StatusUnsupportedMediaType, "content_type_mismatch", "the content does not match its declared type")
		return
	}
	ratio := int64(up.MaxArchiveRate)
	if ratio <= 0 {
		ratio = 20
	}
	size, archive, measurable := expansion(data, ratio*int64(len(data)))
	if archive && (!measurable || size > ratio*int64(len(data))) {
		x.refuse(http.StatusUnprocessableEntity, "archive_limits", fmt.Sprintf("archives may expand at most %d times", ratio))
		return
	}
	it, err := g.Quarantine.Put(Item{Tenant: x.tenant, Workload: x.rp.Spec.Workload, Route: x.route.ID, Subject: x.identity.Subject, ContentType: mt, ReceivedAt: g.now().Unix()}, data)
	if err != nil {
		x.refuse(http.StatusServiceUnavailable, "quarantine_unavailable", "uploads cannot be accepted right now")
		return
	}
	g.count("quarantined")
	x.event("gateway.upload", "quarantined", map[string]any{"item": it.ID, "sha256": it.SHA256, "size": it.Size})
	// The application is not run for an upload; it learns about the file
	// when somebody releases it.
	h := x.w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	x.w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(x.w).Encode(map[string]any{"id": it.ID, "status": "quarantined", "sha256": it.SHA256, "size": it.Size})
}

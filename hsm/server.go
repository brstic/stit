package hsm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"

	"github.com/brstic/stit/internal/jose"
)

const maxMessage = 16 << 20 // a policy bundle is the largest thing signed

// KeyConfig is one key served.
type KeyConfig struct {
	// Label of the key pair on the token.
	Label string `yaml:"label"`
	// Users are the numeric user ids that may sign with it.
	Users []int `yaml:"users"`
}

// Server answers on a Unix socket. Who asks is read from the kernel, never
// from the request.
type Server struct {
	Device *Device
	Keys   map[string]KeyConfig
	Log    *slog.Logger

	mu    sync.Mutex
	stats map[string]int64
}

type uidKey struct{}

// Stats returns counters by key and outcome.
func (s *Server) Stats() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int64, len(s.stats))
	for k, v := range s.stats {
		out[k] = v
	}
	return out
}

func (s *Server) count(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stats == nil {
		s.stats = map[string]int64{}
	}
	s.stats[k]++
}

// Listen opens the socket. Anybody on the host may connect; the user id
// decides what a connection may do.
func Listen(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("hsm: " + path + " exists and is not a socket")
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, errors.New("hsm: another process serves " + path)
		}
		os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// HTTPServer returns the server for the socket.
func (s *Server) HTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/keys/{name}", func(w http.ResponseWriter, r *http.Request) {
		if k, ok := s.key(w, r); ok {
			pub, err := s.Device.Public(k.Label)
			s.answer(w, r, "publicKey", pub, err)
		}
	})
	mux.HandleFunc("POST /v1/keys/{name}/sign", func(w http.ResponseWriter, r *http.Request) {
		k, ok := s.key(w, r)
		if !ok {
			return
		}
		var in struct {
			Message string `json:"message"`
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage*4/3+1024))
		if err == nil {
			err = json.Unmarshal(raw, &in)
		}
		msg, derr := jose.UnB64(in.Message)
		if err != nil || derr != nil || len(msg) == 0 {
			reply(w, http.StatusBadRequest, map[string]string{"error": "message must be base64url"})
			return
		}
		sig, err := s.Device.Sign(k.Label, msg)
		s.answer(w, r, "signature", sig, err)
	})
	return &http.Server{Handler: mux, ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		uid, err := peerUID(c)
		if err != nil {
			uid = -1
		}
		return context.WithValue(ctx, uidKey{}, uid)
	}}
}

// key finds the key asked for if the caller may use it. A key that is not
// the caller's looks like one that does not exist.
func (s *Server) key(w http.ResponseWriter, r *http.Request) (KeyConfig, bool) {
	name := r.PathValue("name")
	uid, _ := r.Context().Value(uidKey{}).(int)
	k, ok := s.Keys[name]
	if !ok || uid < 0 || !slices.Contains(k.Users, uid) {
		s.count("refused")
		if s.Log != nil {
			s.Log.Warn("key refused", "key", name, "uid", strconv.Itoa(uid))
		}
		reply(w, http.StatusForbidden, map[string]string{"error": "no such key for this user"})
		return KeyConfig{}, false
	}
	return k, true
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request, field string, v []byte, err error) {
	name := r.PathValue("name")
	if err != nil {
		s.count("failed:" + name)
		if s.Log != nil {
			s.Log.Error("device", "key", name, "error", err)
		}
		reply(w, http.StatusBadGateway, map[string]string{"error": "the device could not do it"})
		return
	}
	s.count(field + ":" + name)
	reply(w, http.StatusOK, map[string]string{field: jose.B64(v)})
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

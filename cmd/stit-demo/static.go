package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// spa serves the built console from disk. Paths that are not files are
// answered with index.html so that the router of the console can take them.
type spa struct {
	dir string
	fs  http.Handler
	log *slog.Logger
}

func newSPA(dir string, log *slog.Logger) *spa {
	return &spa{dir: dir, fs: http.FileServer(http.Dir(dir)), log: log}
}

const csp = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

func (s *spa) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	index := filepath.Join(s.dir, "index.html")
	if _, err := os.Stat(index); err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintf(w, "The console is not built: %s does not exist.\nRun `pnpm -C ui install && pnpm -C ui build`, or start the development server with `pnpm -C ui dev`.\n", index)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")

	clean := path.Clean("/" + r.URL.Path)
	if clean != "/" {
		if st, err := os.Stat(filepath.Join(s.dir, filepath.FromSlash(clean))); err == nil && !st.IsDir() {
			if strings.HasPrefix(clean, "/assets/") {
				// Vite names these by content hash.
				h.Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			s.fs.ServeHTTP(w, r)
			return
		}
		// A missing asset is a missing asset, not the application.
		if strings.HasPrefix(clean, "/assets/") || path.Ext(clean) != "" {
			http.NotFound(w, r)
			return
		}
	}
	h.Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, index)
}

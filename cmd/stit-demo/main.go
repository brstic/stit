// Command stit-demo runs the console against a complete control plane held in
// memory: the Workshop example released, enforcement points that verify their
// bundles like real ones, and a day of activity produced through the real API.
//
// It is a demonstration, never a deployment. It listens on a loopback address
// only, signs in whoever is picked from a list, and signs device proofs on
// behalf of the browser with keys that are derived from fixed seeds.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/brstic/stit/internal/control"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8088", "loopback address to listen on")
	ui := flag.String("ui", "ui/dist", "directory with the built console (pnpm -C ui build)")
	approvals := flag.String("approvals", "", "loopback address of the page on which operations are approved, an origin of its own; empty: operations are approved in the console")
	soak := flag.Duration("soak", 10*time.Minute, "how long each stage of the demo rollout stays healthy before the next")
	quiet := flag.Bool("quiet", false, "log errors only")
	flag.Parse()

	level := slog.LevelInfo
	if *quiet {
		level = slog.LevelError
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if err := run(*addr, *approvals, *ui, *soak, log); err != nil {
		log.Error("stit-demo stopped", "error", err)
		os.Exit(1)
	}
}

func run(addr, approvals, uiDir string, soak time.Duration, log *slog.Logger) error {
	// The demo signs device proofs for anybody who can reach it. That is only
	// acceptable on the machine of the person watching it.
	if err := requireLoopback(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	origin := "http://" + ln.Addr().String()

	started := time.Now()
	// The story starts a day ago on the harness clock and is walked forward
	// to the present, so what the console shows has a believable history.
	h := control.NewHarness(nil, started.Add(-storyLength))
	h.Server.Log = log
	// Passkeys need a name, not an address: they work at
	// http://localhost:PORT, which browsers take for a secure origin.
	h.Server.Config.WebAuthn = &control.WebAuthnConfig{RPID: "localhost", RPDisplayName: "STIT demo",
		RPOrigins: []string{fmt.Sprintf("http://localhost:%d", ln.Addr().(*net.TCPAddr).Port)}}

	signIn, err := newSignIn(h, origin+"/idp")
	if err != nil {
		return fmt.Errorf("identity provider: %w", err)
	}
	h.Server.Auth = signIn

	world, err := seed(h, soak, started, log)
	if err != nil {
		return fmt.Errorf("seeding the demo: %w", err)
	}
	// From here on only tokens of the development identity provider are
	// accepted; the fixed tokens of the harness were for the seed.
	signIn.closeStatic()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go world.keepAlive(ctx, log)

	mux := http.NewServeMux()
	mux.Handle("/v1/", h.API)
	mux.Handle("GET /healthz", h.API)
	mux.Handle("/idp/", http.StripPrefix("/idp", signIn.idp.Handler()))
	signIn.routes(mux)
	mux.Handle("/", newSPA(uiDir, log))

	if approvals != "" {
		if err := requireLoopback(approvals); err != nil {
			return err
		}
		pageLn, err := net.Listen("tcp", approvals)
		if err != nil {
			return err
		}
		h.Server.Config.ApprovalOrigin = fmt.Sprintf("http://localhost:%d", pageLn.Addr().(*net.TCPAddr).Port)
		page := &http.Server{Handler: loopbackOnly(h.Server.SurfaceHandler()), ReadHeaderTimeout: 10 * time.Second}
		defer page.Close()
		go page.Serve(pageLn)
	}
	srv := &http.Server{Handler: loopbackOnly(mux), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sd, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(sd)
	}()
	log.Info("stit-demo is ready", "console", origin, "ui", uiDir, "seeded_in", time.Since(started).Round(time.Millisecond).String())
	fmt.Fprintf(os.Stdout, "STIT demo: %s  (demo only: loopback, picked users, server-side device keys)\n", origin)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("-addr: %w", err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("-addr must be a loopback address (got %q): the demo signs in anybody and holds their device keys", host)
	}
	return nil
}

// loopbackOnly refuses anything that did not arrive over the loopback
// interface, whatever the listener was bound to.
func loopbackOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			http.Error(w, "the demo answers on loopback only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

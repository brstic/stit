package cli

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/brstic/stit/internal/tunnel"
)

// What one check found.
const (
	checkOK     = "ok"
	checkFailed = "failed"
	// checkUnknown is a check that says nothing about the system: the
	// observer itself was refused, because its sign-in ran out or the policy
	// does not let it in. It is never counted as availability.
	checkUnknown = "unknown"
)

// check is one line of the record.
type check struct {
	At      time.Time `json:"at"`
	Service string    `json:"service"`
	Outcome string    `json:"outcome"`
	Reason  string    `json:"reason,omitempty"`
	Millis  int64     `json:"ms"`
	// Every is the interval the observer ran at, in seconds: the time this
	// check stands for.
	Every int `json:"every"`
}

// judge turns the result of an attempt into an outcome.
func judge(err error) (outcome, reason string) {
	if err == nil {
		return checkOK, ""
	}
	var ae *apiError
	if errors.As(err, &ae) {
		if ae.Status >= 400 && ae.Status < 500 {
			return checkUnknown, ae.Code
		}
		return checkFailed, ae.Error()
	}
	return checkFailed, err.Error()
}

// availabilityWatch does what a user does, again and again: it asks the
// control plane and opens a flow to the service through a relay. The session
// is kept while it is valid, because the policy bounds how many somebody may
// start.
func availabilityWatch(e *Env, args []string) error {
	fs := e.flagSet("availability watch", "availability watch --out FILE [--every 1m] [--purpose TEXT] SERVICE...")
	var u userFlags
	u.register(e, fs)
	out := fs.String("out", "", "file the result of every check is added to")
	every := fs.Duration("every", time.Minute, "time between checks of a service")
	timeout := fs.Duration("timeout", 10*time.Second, "a check that takes longer has failed")
	purpose := fs.String("purpose", "", "purpose of the access, as the policy names it")
	count := fs.Int("count", 0, "stop after this many rounds (0: never)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *out == "" || len(pos) == 0 {
		return usagef("--out and at least one service are required")
	}
	if *every < time.Second || *every%time.Second != 0 || *timeout <= 0 || *timeout > *every {
		return usagef("--every is whole seconds, and --timeout no longer than that")
	}
	// What cannot work at all is said now and not recorded as an outage.
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	pool, err := s.relayPool()
	if err != nil {
		return err
	}
	key, err := s.deviceKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	observers := make([]*observer, len(pos))
	for i, service := range pos {
		observers[i] = &observer{e: e, u: &u, key: key, pool: pool, service: service, purpose: *purpose, timeout: *timeout}
		defer observers[i].end()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t := time.NewTicker(*every)
	defer t.Stop()
	for round := 1; ; round++ {
		results := make([]check, len(pos))
		var wg sync.WaitGroup
		for i, service := range pos {
			wg.Go(func() {
				at := e.Now()
				begun := time.Now()
				outcome, reason := judge(observers[i].check(ctx))
				results[i] = check{At: at.UTC(), Service: service, Outcome: outcome, Reason: reason, Millis: time.Since(begun).Milliseconds(), Every: int(*every / time.Second)}
			})
		}
		wg.Wait()
		if ctx.Err() != nil {
			return nil // interrupted by us, not by an outage
		}
		for _, c := range results {
			raw, _ := json.Marshal(c)
			if _, err := f.Write(append(raw, '\n')); err != nil {
				return err
			}
			if c.Outcome != checkOK {
				e.errf("%s %s %s: %s\n", c.At.Format(time.RFC3339), c.Service, c.Outcome, c.Reason)
			}
		}
		if round == *count {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// observer checks one service.
type observer struct {
	e                *Env
	u                *userFlags
	key              ed25519.PrivateKey
	pool             *x509.CertPool
	service, purpose string
	timeout          time.Duration

	session string
	expires time.Time
	fwd     *forwarder
}

// check is one check. The sign-in is read anew every time, so that whatever
// renews the token file needs no restart of the observer.
func (o *observer) check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	s, err := open(o.e, o.u)
	if err != nil {
		return &apiError{Status: http.StatusUnauthorized, Code: "no_sign_in"}
	}
	s.http.Timeout = o.timeout
	defer s.http.CloseIdleConnections()
	fresh := o.session == "" || !o.e.Now().Add(o.timeout).Before(o.expires)
	if fresh {
		if err := o.start(s); err != nil {
			return err
		}
	} else if _, _, err := s.call(http.MethodGet, "/v1/me", nil, false, nil); err != nil {
		// Who has a session could go on, but nobody could start one.
		return err
	}
	err = o.flow(ctx)
	var ref *tunnel.Refused
	if errors.As(err, &ref) && ref.Status == http.StatusForbidden && !fresh {
		// Somebody ended the session, or the system turns away what is
		// valid. A new session tells which.
		if err := o.start(s); err != nil {
			return err
		}
		err = o.flow(ctx)
	}
	return err
}

func (o *observer) start(s *session) error {
	o.session = ""
	var out map[string]any
	if _, _, err := s.call(http.MethodPost, "/v1/sessions", map[string]string{"service": o.service, "purpose": o.purpose}, true, &out); err != nil {
		return err
	}
	o.expires, _ = time.Parse(time.RFC3339Nano, str(out, "expiresAt"))
	o.fwd = newForwarder(o.e, s, o.service, o.key, o.pool, out, nil)
	if len(o.fwd.relays) == 0 {
		return errors.New("the control plane named no relay")
	}
	o.session = str(obj(out, "session"), "id")
	return nil
}

func (o *observer) flow(ctx context.Context) error {
	c, err := o.fwd.dial(ctx)
	if err != nil {
		return err
	}
	return c.Close()
}

// end gives the session back.
func (o *observer) end() {
	if o.session == "" {
		return
	}
	if s, err := open(o.e, o.u); err == nil {
		s.http.Timeout = o.timeout
		s.call(http.MethodPost, "/v1/sessions/"+url.PathEscape(o.session)+"/revoke", map[string]string{"reason": "the availability check stopped"}, false, nil)
	}
}

// availability is what the record says of one service in a period.
type availability struct {
	Service string `json:"service"`
	OK      int    `json:"ok"`
	Failed  int    `json:"failed"`
	Unknown int    `json:"unknown"`
	// Percent is the share of successful checks among those that say
	// something about the system.
	Percent float64 `json:"percent"`
	// Covered is the share of the period such checks stand for.
	Covered float64 `json:"coveredPercent"`
	// Longest is the longest run of failed checks, in seconds.
	Longest int  `json:"longestOutageSeconds"`
	Met     bool `json:"met"`
}

// enough is the share of the period that must have been measured for the
// target to count as met.
const enough = 95.0

func summarize(checks []check, from, to time.Time, target float64) []availability {
	by := map[string][]check{}
	for _, c := range checks {
		if !c.At.Before(from) && c.At.Before(to) {
			by[c.Service] = append(by[c.Service], c)
		}
	}
	var out []availability
	for _, name := range slices.Sorted(maps.Keys(by)) {
		list := by[name]
		slices.SortStableFunc(list, func(a, b check) int { return a.At.Compare(b.At) })
		a := availability{Service: name}
		stood, run := 0, 0
		for _, c := range list {
			switch c.Outcome {
			case checkOK:
				a.OK++
				run = 0
			case checkFailed:
				a.Failed++
				run += c.Every
				a.Longest = max(a.Longest, run)
			default:
				a.Unknown++
				continue
			}
			stood += c.Every
		}
		if n := a.OK + a.Failed; n > 0 {
			a.Percent = 100 * float64(a.OK) / float64(n)
		}
		a.Covered = min(100, 100*float64(stood)/to.Sub(from).Seconds())
		a.Met = a.Percent >= target && a.Covered >= enough
		out = append(out, a)
	}
	return out
}

func readChecks(r io.Reader) ([]check, error) {
	var out []check
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		var c check
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil || c.Service == "" || c.Every <= 0 {
			return nil, fmt.Errorf("line %d is not the result of a check", n)
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

// availabilityReport holds the record against the target.
func availabilityReport(e *Env, args []string) error {
	fs := e.flagSet("availability report", "availability report [--days 30] [--target 99.95] [--json] FILE")
	days := fs.Int("days", 30, "length of the period, ending now")
	target := fs.Float64("target", 99.95, "share of successful checks to reach, in percent")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	if *days < 1 || *target <= 0 || *target > 100 {
		return usagef("--days is at least 1, and --target a percentage")
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	checks, err := readChecks(f)
	if err != nil {
		return fmt.Errorf("%s: %w", pos[0], err)
	}
	now := e.Now()
	list := summarize(checks, now.AddDate(0, 0, -*days), now, *target)
	if len(list) == 0 {
		return fmt.Errorf("nothing was measured in the last %d days", *days)
	}
	if *asJSON {
		raw, _ := json.MarshalIndent(list, "", "  ")
		e.outf("%s\n", raw)
	}
	missed := 0
	for _, a := range list {
		if !a.Met {
			missed++
		}
		if *asJSON {
			continue
		}
		verdict := "met"
		switch {
		case a.OK+a.Failed == 0:
			verdict = "NOT MEASURED: every check was refused to the observer"
		case a.Percent < *target:
			verdict = "MISSED"
		case !a.Met:
			verdict = "NOT PROVEN: too little of the period was measured"
		}
		e.outf("%s: %.3f%% of %d checks, target %g%%: %s\n  failed %d, longest outage %s; %.1f%% of %d days measured, %d checks say nothing\n",
			a.Service, a.Percent, a.OK+a.Failed, *target, verdict, a.Failed, time.Duration(a.Longest)*time.Second, a.Covered, *days, a.Unknown)
	}
	if missed > 0 {
		return &exitError{code: 1, msg: fmt.Sprintf("%d of %d services did not demonstrably reach the target", missed, len(list))}
	}
	return nil
}

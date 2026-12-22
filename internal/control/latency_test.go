package control

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/timing"
)

// A candidate under which decisions take longer stops its own rollout. A
// busy hour that slows the stable instances as well, a slow machine that was
// slow before, and a rise nobody would notice do not.
func TestRolloutHaltsWhenTheCandidateIsSlower(t *testing.T) {
	ms := func(n float64) time.Duration { return time.Duration(n * float64(time.Millisecond)) }
	for _, c := range []struct {
		name                       string
		before, candidate, stable2 time.Duration
		samples                    int
		halt                       bool
	}{
		{"slower", ms(8), ms(12), ms(8), 3000, true},
		{"within a fifth", ms(8), ms(8.8), ms(8), 3000, false},
		{"everything is slower", ms(8), ms(12), ms(12), 3000, false},
		{"this machine always was", ms(12), ms(12), ms(8), 3000, false},
		{"too small to matter", ms(0.2), ms(2), ms(0.2), 3000, false},
		{"too few to tell", ms(8), ms(12), ms(8), 100, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := NewHarness(nil, start)
			var fleet []*FakeInstance
			report := func(f *FakeInstance, n int, took time.Duration) {
				f.Latency = new(timing.Histogram)
				for i := 0; i < n; i++ {
					d := took / 4
					if i%20 == 0 {
						d = took
					}
					f.Latency.Observe(d)
				}
				f.Sync()
				f.Sync() // a repeated report is not counted twice
			}
			for i := 0; i < 10; i++ {
				f := h.NewInstance(connector(i))
				f.Sync()
				fleet = append(fleet, f)
			}
			h.Server.Config.Soak = 0
			h.Release(examples.Workshop("target"), fleet...)
			v2 := strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 3600", "maxSessionSeconds: 3000", 1)
			number, hash, _ := h.Propose([]byte(v2))
			for _, f := range fleet {
				report(f, 3000, c.before)
			}
			h.Approve("vera", number, hash)
			h.Server.Config.Soak = 10 * time.Minute // the stage stays open
			rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
			want(t, rel, 202, "")
			var canary *FakeInstance
			for _, f := range fleet {
				f.Sync()
				var m struct {
					Policy PolicyRef `json:"policy"`
				}
				json.Unmarshal(f.Manifest.Content, &m)
				if m.Policy.Hash == hash {
					canary = f
					f.Latency = nil
				}
			}
			if canary == nil {
				t.Fatal("no canary")
			}
			canary.Sync() // the ack makes the candidate its active policy
			for _, f := range fleet {
				if f != canary {
					report(f, 3000, c.stable2)
				}
			}
			report(canary, c.samples, c.candidate)
			h.Server.Tick(context.Background(), "workshop", "production")
			view := h.Do("ana", "GET", "/v1/releases/"+rel.Body["id"].(string), nil).Body["release"].(map[string]any)
			if halted := view["state"] == StateHalted; halted != c.halt {
				t.Fatalf("halted=%v, want %v: %v", halted, c.halt, view)
			}
			if c.halt && !strings.Contains(view["reason"].(string), "p99 of 3000") {
				t.Fatalf("reason: %v", view["reason"])
			}
		})
	}
}

// A policy that takes something from the application shows in the
// application's answers, while the decisions stay quick and few are refused.
func TestRolloutHaltsWhenTheApplicationSuffers(t *testing.T) {
	const ms = time.Millisecond
	answers := func(n, slow, failed int, usual, tail time.Duration) Answers {
		var h timing.Histogram
		for i := range n {
			if i < slow {
				h.Observe(tail)
			} else {
				h.Observe(usual)
			}
		}
		return Answers{Counts: h.Counts(), Failed: int64(failed)}
	}
	good := answers(3000, 60, 6, 20*ms, 100*ms)
	for _, c := range []struct {
		name                      string
		before, candidate, stable Answers
		reason                    string // empty: the release goes on
	}{
		{"nothing changed", good, good, good, ""},
		{"more server errors", good, answers(3000, 60, 60, 20*ms, 100*ms), good, "failed 2.0% of 3000"},
		{"errors everywhere", good, answers(3000, 60, 60, 20*ms, 100*ms), answers(3000, 60, 60, 20*ms, 100*ms), ""},
		{"a few more errors", good, answers(3000, 60, 15, 20*ms, 100*ms), good, ""},
		{"slower", good, answers(3000, 90, 6, 20*ms, 150*ms), good, "take 1"},
		{"slower everywhere", good, answers(3000, 90, 6, 20*ms, 150*ms), answers(3000, 90, 6, 20*ms, 150*ms), ""},
		{"slower, but it may be chance", good, answers(3000, 40, 6, 20*ms, 150*ms), good, ""},
		{"too few to tell", good, answers(300, 90, 60, 20*ms, 150*ms), good, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := NewHarness(nil, start)
			var fleet []*FakeInstance
			for i := 0; i < 10; i++ {
				f := h.NewInstance(connector(i))
				f.Sync()
				fleet = append(fleet, f)
			}
			h.Server.Config.Soak = 0
			h.Release(examples.Workshop("target"), fleet...)
			number, hash, _ := h.Propose([]byte(strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 3600", "maxSessionSeconds: 3000", 1)))
			for _, f := range fleet {
				f.Answers = c.before
				f.Sync()
			}
			h.Approve("vera", number, hash)
			h.Server.Config.Soak = 10 * time.Minute
			rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
			want(t, rel, 202, "")
			canaries := 0
			for _, f := range fleet {
				f.Answers = Answers{}
				f.Sync()
				f.Sync() // the ack makes the candidate its active policy
				var m struct {
					Policy PolicyRef `json:"policy"`
				}
				json.Unmarshal(f.Manifest.Content, &m)
				if f.Answers = c.stable; m.Policy.Hash == hash {
					f.Answers = c.candidate
					canaries++
				}
				f.Sync()
				f.Sync() // a repeated report is not counted twice
			}
			if canaries != 1 {
				t.Fatalf("%d canaries", canaries)
			}
			h.Server.Tick(context.Background(), "workshop", "production")
			view := h.Do("ana", "GET", "/v1/releases/"+rel.Body["id"].(string), nil).Body["release"].(map[string]any)
			if halted := view["state"] == StateHalted; halted != (c.reason != "") {
				t.Fatalf("halted=%v: %v", halted, view)
			}
			if c.reason != "" && !strings.Contains(view["reason"].(string), c.reason) {
				t.Errorf("reason: %v", view["reason"])
			}
		})
	}
}

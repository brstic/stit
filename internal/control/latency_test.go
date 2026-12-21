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

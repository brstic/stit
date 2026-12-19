package run

import (
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/trace"
)

// newTracer returns the tracer of a service, or nil when tracing is off.
func newTracer(service string, c config.Tracing, public bool) *trace.Tracer {
	if c.OTLPEndpoint == "" {
		return nil
	}
	return &trace.Tracer{Service: service, Endpoint: c.OTLPEndpoint, Sample: c.Ratio(), IgnoreIncoming: public}
}

// withTraceStats adds the exporter's counters to a component's counters.
func withTraceStats(t *trace.Tracer, stats func() map[string]int64) func() map[string]int64 {
	if t == nil {
		return stats
	}
	return func() map[string]int64 {
		out := map[string]int64{}
		if stats != nil {
			for k, v := range stats() {
				out[k] = v
			}
		}
		for k, v := range t.Stats() {
			out[k] = v
		}
		return out
	}
}

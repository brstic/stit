package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJudgingACheck(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, checkOK},
		{errors.New("connection refused"), checkFailed},
		{&apiError{Status: 503, Code: "busy"}, checkFailed},
		{&apiError{Status: 401, Code: "token_rejected"}, checkUnknown},
		{&apiError{Status: 403, Code: "denied"}, checkUnknown},
	} {
		if got, _ := judge(c.err); got != c.want {
			t.Errorf("%v: %s, want %s", c.err, got, c.want)
		}
	}
}

// A day of checks, one a minute, with some of them changed.
func day(now time.Time, outcome func(i int) string) []check {
	var out []check
	for i := range 24 * 60 {
		if o := outcome(i); o != "" {
			out = append(out, check{At: now.Add(time.Duration(i-24*60) * time.Minute), Service: "orders-db", Outcome: o, Every: 60})
		}
	}
	return out
}

func TestAvailabilityIsNotClaimedWithoutMeasuring(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name    string
		outcome func(i int) string
		met     bool
		longest int
	}{
		{"all well", func(int) string { return checkOK }, true, 0},
		{"three minutes in a row", func(i int) string {
			if i >= 100 && i < 103 {
				return checkFailed
			}
			return checkOK
		}, false, 180},
		{"the observer was off for half of the day", func(i int) string {
			if i < 720 {
				return ""
			}
			return checkOK
		}, false, 0},
		{"the observer was refused for half of the day", func(i int) string {
			if i < 720 {
				return checkUnknown
			}
			return checkOK
		}, false, 0},
		{"the observer was always refused", func(int) string { return checkUnknown }, false, 0},
	} {
		got := summarize(day(now, c.outcome), now.Add(-24*time.Hour), now, 99.95)
		if len(got) != 1 || got[0].Met != c.met || got[0].Longest != c.longest {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func TestAvailabilityReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checks")
	write := func(list []check) {
		var b strings.Builder
		for _, c := range list {
			raw, _ := json.Marshal(c)
			b.Write(append(raw, '\n'))
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(day(time.Now(), func(int) string { return checkOK }))
	if code, out, errb := run(t, nil, "availability", "report", "--days", "1", path); code != 0 || !strings.Contains(out, "100.000%") {
		t.Errorf("exit %d: %s%s", code, out, errb)
	}
	if code, out, _ := run(t, nil, "availability", "report", path); code != 1 || !strings.Contains(out, "NOT PROVEN") {
		t.Errorf("one day passed for thirty: exit %d: %s", code, out)
	}
	write(day(time.Now(), func(i int) string {
		if i%100 == 0 {
			return checkFailed
		}
		return checkOK
	}))
	if code, out, _ := run(t, nil, "availability", "report", "--days", "1", path); code != 1 || !strings.Contains(out, "MISSED") {
		t.Errorf("exit %d: %s", code, out)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errb := run(t, nil, "availability", "report", path); code != 1 || !strings.Contains(errb, "line 1") {
		t.Errorf("exit %d: %s", code, errb)
	}
}

package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/brstic/stit/internal/anomaly"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/store"
)

const (
	kindAnomalyProfile  = "anomaly-profile"
	kindAnomalyIncident = "anomaly-incident"
	// bucketWindow is the ledger window the per-minute buckets are kept in:
	// a bucket is readable for about two hours, long enough for some
	// replica to learn it after it closes.
	bucketWindow = time.Hour
	// maxCatchUp bounds how many closed windows one observation learns.
	maxCatchUp = 240
)

// sharedAnomaly is anomaly.Shared over the control plane's store: counts in
// the budget ledger (one bucket per series and minute), profiles and the
// state of learning as documents. Every replica counts into the same
// buckets and learns each closed window once.
type sharedAnomaly struct {
	st     store.Store
	tenant string
	env    string
}

type anomalyProfile struct {
	Scope   anomaly.Scope `json:"scope"`
	Key     string        `json:"key"`
	Metric  string        `json:"metric"`
	Mean    float64       `json:"mean"`
	Windows int           `json:"windows"`
	// LearnedThrough is the start (unix seconds) of the last window that
	// was learned or skipped.
	LearnedThrough int64     `json:"learnedThrough"`
	LastSeen       time.Time `json:"lastSeen"`
}

func (a *sharedAnomaly) id(s anomaly.Series) string {
	h := sha256.Sum256([]byte(string(s.Scope) + "\x00" + s.Key + "\x00" + s.Metric))
	return a.env + "/" + hex.EncodeToString(h[:16])
}

func (a *sharedAnomaly) bucket(s anomaly.Series, kind string, start time.Time) string {
	return "anom/" + a.tenant + "/" + a.id(s) + "/" + kind + "/" + strconv.FormatInt(start.Unix(), 10)
}

func (a *sharedAnomaly) usage(ctx context.Context, key string, start time.Time) (int64, error) {
	return a.st.Usage(ctx, start, key, bucketWindow)
}

func ctx5() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

func (a *sharedAnomaly) Count(now time.Time, s anomaly.Series, n int64, alpha float64) (int64, float64, int, error) {
	ctx, cancel := ctx5()
	defer cancel()
	start := now.Truncate(anomaly.Window)
	key := a.bucket(s, "n", start)
	res, err := a.st.Reserve(ctx, start, []budget.Reservation{{Key: key, Limit: math.MaxInt64 / 4, Cost: n, Window: bucketWindow}})
	if err != nil {
		return 0, 0, 0, err
	}
	if !res.OK {
		return 0, 0, 0, errors.New("anomaly: counter refused")
	}
	value, err := a.usage(ctx, key, start)
	if err != nil {
		return 0, 0, 0, err
	}
	inc, err := a.LoadIncident()
	if err != nil {
		return 0, 0, 0, err
	}
	var p anomalyProfile
	for attempt := 0; attempt < 3; attempt++ {
		var ver int64
		err = a.st.Tx(ctx, a.tenant, func(tx store.Tx) error {
			var err error
			ver, err = tx.GetDoc(kindAnomalyProfile, a.id(s), &p)
			if errors.Is(err, store.ErrNotFound) {
				// No history: nothing before this window is known.
				p = anomalyProfile{Scope: s.Scope, Key: s.Key, Metric: s.Metric, LearnedThrough: start.Add(-anomaly.Window).Unix()}
				ver = store.MustCreate
				return nil
			}
			return err
		})
		if err != nil {
			return 0, 0, 0, err
		}
		changed := ver == store.MustCreate
		w := time.Unix(p.LearnedThrough, 0).Add(anomaly.Window)
		for i := 0; w.Before(start) && i < maxCatchUp; i, w = i+1, w.Add(anomaly.Window) {
			v, err := a.usage(ctx, a.bucket(s, "n", w), w)
			if err != nil {
				return 0, 0, 0, err
			}
			tainted, err := a.usage(ctx, a.bucket(s, "t", w), w)
			if err != nil {
				return 0, 0, 0, err
			}
			if tainted == 0 && inc.Learning(w) {
				if p.Windows == 0 {
					p.Mean = float64(v)
				} else {
					p.Mean += alpha * (float64(v) - p.Mean)
				}
				p.Windows++
			}
			p.LearnedThrough = w.Unix()
			changed = true
		}
		if w.Before(start) {
			// A long silence: what is older than the catch-up limit is gone.
			p.LearnedThrough = start.Add(-anomaly.Window).Unix()
		}
		if !changed && now.Sub(p.LastSeen) < time.Minute {
			break
		}
		p.LastSeen = now
		err = a.st.Tx(ctx, a.tenant, func(tx store.Tx) error {
			_, err := tx.PutDoc(kindAnomalyProfile, a.id(s), p, ver)
			return err
		})
		if errors.Is(err, store.ErrConflict) {
			// Another replica learned the same windows; take its result.
			continue
		}
		if err != nil {
			return 0, 0, 0, err
		}
		break
	}
	return value, p.Mean, p.Windows, nil
}

func (a *sharedAnomaly) Fire(now time.Time, s anomaly.Series, rule string) (bool, error) {
	ctx, cancel := ctx5()
	defer cancel()
	start := now.Truncate(anomaly.Window)
	// The window is kept out of the profile whoever fires.
	if _, err := a.st.Reserve(ctx, start, []budget.Reservation{{Key: a.bucket(s, "t", start), Limit: math.MaxInt64 / 4, Cost: 1, Window: bucketWindow}}); err != nil {
		return false, err
	}
	res, err := a.st.Reserve(ctx, start, []budget.Reservation{{Key: a.bucket(s, "f-"+rule, start), Limit: 1, Cost: 1, Window: bucketWindow}})
	if err != nil {
		return false, err
	}
	return res.OK, nil
}

func (a *sharedAnomaly) LoadIncident() (anomaly.Incident, error) {
	ctx, cancel := ctx5()
	defer cancel()
	var inc anomaly.Incident
	err := a.st.Tx(ctx, a.tenant, func(tx store.Tx) error {
		_, err := tx.GetDoc(kindAnomalyIncident, envID(a.env, "state"), &inc)
		if errors.Is(err, store.ErrNotFound) {
			inc = anomaly.Incident{}
			return nil
		}
		return err
	})
	return inc, err
}

func (a *sharedAnomaly) SaveIncident(inc anomaly.Incident) error {
	ctx, cancel := ctx5()
	defer cancel()
	return a.st.Tx(ctx, a.tenant, func(tx store.Tx) error {
		var cur anomaly.Incident
		ver, err := tx.GetDoc(kindAnomalyIncident, envID(a.env, "state"), &cur)
		if errors.Is(err, store.ErrNotFound) {
			ver = store.MustCreate
		} else if err != nil {
			return err
		}
		_, err = tx.PutDoc(kindAnomalyIncident, envID(a.env, "state"), inc, ver)
		return err
	})
}

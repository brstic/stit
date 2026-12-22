// Package timing counts durations in fixed logarithmic buckets, so that
// counts from many instances can be added and a percentile read from the
// sum. Neighbouring buckets are 2^(1/8) apart: a percentile is at most 9 %
// above the true value.
package timing

import (
	"math"
	"sync/atomic"
	"time"
)

const (
	// Buckets covers 10 µs to about 11 s; the last one holds the rest.
	Buckets = 162
	first   = 10 * time.Microsecond
	perTwo  = 8
	// most bounds one reported count, so that sums cannot overflow.
	most = int64(1) << 40
)

// Histogram is safe for concurrent use. A nil Histogram counts nothing.
type Histogram struct{ n [Buckets]atomic.Int64 }

func bucket(d time.Duration) int {
	if d <= first {
		return 0
	}
	i := int(math.Ceil(perTwo * math.Log2(float64(d)/float64(first))))
	return min(i, Buckets-1)
}

// Observe counts one duration.
func (h *Histogram) Observe(d time.Duration) {
	if h != nil {
		h.n[bucket(d)].Add(1)
	}
}

// Counts returns the counts, without empty buckets at the end.
func (h *Histogram) Counts() Counts {
	if h == nil {
		return nil
	}
	c, used := make(Counts, Buckets), 0
	for i := range h.n {
		if c[i] = h.n[i].Load(); c[i] > 0 {
			used = i + 1
		}
	}
	return c[:used]
}

// Counts are the counts of a histogram, bucket by bucket.
type Counts []int64

// Valid reports whether counts received from outside can be used.
func (c Counts) Valid() bool {
	if len(c) > Buckets {
		return false
	}
	for _, n := range c {
		if n < 0 || n > most {
			return false
		}
	}
	return true
}

// Plus returns the sum of c and o.
func (c Counts) Plus(o Counts) Counts {
	sum := make(Counts, max(len(c), len(o)))
	copy(sum, c)
	for i, n := range o {
		sum[i] += n
	}
	return sum
}

// Total is the number of durations counted.
func (c Counts) Total() (n int64) {
	for _, v := range c {
		n += v
	}
	return n
}

// Quantile returns the upper bound of the bucket that holds quantile q
// (0 < q <= 1), or 0 when nothing was counted.
func (c Counts) Quantile(q float64) time.Duration {
	rank := int64(math.Ceil(q * float64(c.Total())))
	if rank < 1 {
		return 0
	}
	for i, n := range c {
		if rank -= n; rank <= 0 {
			return time.Duration(float64(first) * math.Pow(2, float64(i)/perTwo))
		}
	}
	return 0
}

// Above returns how many durations are certainly longer than d: those in
// buckets that begin at d or later.
func (c Counts) Above(d time.Duration) (n int64) {
	for i := bucket(d) + 1; i < len(c); i++ {
		n += c[i]
	}
	return n
}

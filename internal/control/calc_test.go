package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/store"
)

// bigPolicy is the example with n more copies of its first access rule.
func bigPolicy(n int) string {
	src := string(examples.Workshop("target"))
	i := strings.Index(src, "kind: AccessPolicy")
	start := strings.LastIndex(src[:i], "\n---") + 1
	end := len(src)
	if j := strings.Index(src[i:], "\n---"); j >= 0 {
		end = i + j + 1
	}
	doc := src[start:end]
	name := doc[strings.Index(doc, "name: ")+6:]
	name = name[:strings.IndexAny(name, ",}\n ")]
	var b strings.Builder
	b.WriteString(src)
	for k := range n {
		b.WriteString("\n" + strings.Replace(doc, "name: "+name, fmt.Sprintf("name: %s-%d", name, k), 1))
	}
	return b.String()
}

// A hundred requests that compile a large policy hold the processors of a
// small control plane. Without a limit on them the revocation took 1.7 s
// where it takes 2 ms on an idle one.
func TestCalculationsLeaveRoomForARevocation(t *testing.T) {
	url := os.Getenv("STIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("STIT_TEST_DATABASE_URL is not set")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	st, drop, err := store.TempDatabase(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer drop()
	st.KeepForUrgent()
	h := NewHarness(st, time.Now())
	h.Real = true
	web := httptest.NewTLSServer(h.API)
	defer web.Close()
	web.Client().Transport.(*http.Transport).MaxIdleConnsPerHost = 200
	call := func(user, path string, body any) int {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", web.URL+path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer token-"+user)
		resp, err := web.Client().Do(req)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	revoke := func(when string) time.Duration {
		var all []time.Duration
		codes := map[int]int{}
		for range 15 {
			t0 := time.Now()
			codes[call("oto", "/v1/subjects/nobody-here/revoke", map[string]string{"reason": "x"})]++
			all = append(all, time.Since(t0))
		}
		slices.Sort(all)
		t.Log(when, "median", all[7], "max", all[14], codes)
		if codes[202] != len(all) {
			t.Fatal("not every revocation was accepted")
		}
		return all[7]
	}
	revoke("idle")
	src := bigPolicy(800)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 100 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					call("olga", "/v1/policies/validate", map[string]any{"source": src})
				}
			}
		})
	}
	time.Sleep(2 * time.Second)
	busy := revoke("busy")
	close(stop)
	wg.Wait()
	if busy > 400*time.Millisecond {
		t.Errorf("a revocation waits %s behind calculations", busy)
	}
}

func TestCalculationsLeaveProcessorsFree(t *testing.T) {
	for processors, want := range map[int]int{1: 1, 2: 1, 4: 3, 8: 6, 16: 12} {
		if got := calcPlaces(processors); got != want {
			t.Errorf("%d processors: %d places, want %d", processors, got, want)
		}
	}
}

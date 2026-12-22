package lab

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/gateway"
)

// What the control plane judges a rollout by arrives there: every answer of
// the application once, server errors and silence as failures.
func TestAnswersOfTheApplicationReachTheControlPlane(t *testing.T) {
	l, _ := startWith(t, Options{}, 0)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "broken") {
			w.WriteHeader(http.StatusInternalServerError)
		}
		time.Sleep(20 * time.Millisecond)
	}))
	defer app.Close()
	edge, err := l.StartGateway("gw-1", map[string]gateway.Backend{"shop-web": {URL: app.URL}}, func(string) ([]byte, bool) { return nil, false })
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost, MinVersion: tls.VersionTLS13}}}
	defer client.CloseIdleConnections()
	get := func(path string, want int) {
		t.Helper()
		req, _ := http.NewRequest("GET", "https://"+edge.Addr+path, nil)
		req.Host = PublicHost
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	for range 10 {
		get("/products/MF-1", 200)
	}
	get("/products/broken", 500)
	get("/no-such-route", 404) // refused here: no answer of the application
	app.Close()
	get("/products/MF-1", 502)

	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var gw map[string]any
		list, _ := l.H.Do("ana", "GET", "/v1/instances", nil).Body["instances"].([]any)
		for _, i := range list {
			if i := i.(map[string]any); i["name"] == "gw-1" {
				gw = i
			}
		}
		if gw != nil && gw["answers"] == 12.0 && gw["answersFailed"] == 2.0 && gw["answerP99Ms"].(float64) >= 20 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the control plane knows %v", gw)
		}
	}
}

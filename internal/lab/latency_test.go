package lab

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/brstic/stit/internal/gateway"
)

// A real gateway reports to the control plane how long its decisions take.
func TestGatewayReportsDecisionTimes(t *testing.T) {
	l, _ := startWith(t, Options{}, 0)
	app := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer app.Close()
	edge, err := l.StartGateway("gw-1", map[string]gateway.Backend{"shop-web": {URL: app.URL}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost, MinVersion: tls.VersionTLS13}}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	for i := 0; i < 50; i++ {
		req, _ := http.NewRequest("GET", "https://"+edge.Addr+"/", nil)
		req.Host = PublicHost
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	var got map[string]any
	if !Wait(15*time.Second, func() bool {
		for _, i := range l.H.Do("ana", "GET", "/v1/instances", nil).Body["instances"].([]any) {
			if got = i.(map[string]any); got["name"] == "gw-1" && got["decisions"] == float64(50) {
				return true
			}
		}
		return false
	}) {
		t.Fatalf("not reported: %v", got)
	}
	if p99 := got["decisionP99Ms"].(float64); p99 <= 0 || p99 > 1000 {
		t.Fatalf("p99 %v ms", p99)
	}
}

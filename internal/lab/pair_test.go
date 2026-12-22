package lab

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brstic/stit/internal/gateway"
)

// A pair of gateways serves one public address: together they give out what
// the policy allows and no more, and when one of them is lost the visitors
// are served by the other.
func TestGatewayPair(t *testing.T) {
	const limit = 100
	l, _ := startWith(t, Options{Edit: func(src string) string {
		return strings.Replace(src, "clientPerMinute: 600,", "clientPerMinute: 100,", 1)
	}}, 0)
	if !strings.Contains(string(l.Source), "clientPerMinute: 100,") {
		t.Fatal("the example changed; the edit did not apply")
	}
	app := httptest.NewServer(shop())
	defer app.Close()
	backends := map[string]gateway.Backend{"shop-web": {URL: app.URL}}
	var pair []*Edge
	for _, name := range []string{"gw-a", "gw-b"} {
		e, err := l.startGateway(name, 2, backends, nil)
		if err != nil {
			t.Fatal(err)
		}
		pair = append(pair, e)
	}

	// The client does what a browser does with two addresses of one name:
	// the next one is tried when a connection cannot be made.
	var first atomic.Int64
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := int(first.Add(1))
			c, err := (&net.Dialer{}).DialContext(ctx, network, pair[n%2].Addr)
			if err != nil {
				c, err = (&net.Dialer{}).DialContext(ctx, network, pair[(n+1)%2].Addr)
			}
			return c, err
		},
	}}
	get := func() int {
		resp, err := client.Get("https://" + PublicHost + "/")
		if err != nil {
			t.Fatalf("a visitor was not served: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// Budgets are per calendar minute: stay within one.
	room := func(need time.Duration) {
		if left := time.Until(time.Now().Truncate(time.Minute).Add(time.Minute)); left < need {
			time.Sleep(left + 100*time.Millisecond)
		}
	}
	room(15 * time.Second)
	minute := time.Now().Truncate(time.Minute)
	served, refused := 0, 0
	for range 3 * limit {
		switch code := get(); code {
		case 200:
			served++
		case 429:
			refused++
		default:
			t.Fatalf("answered %d", code)
		}
	}
	if !time.Now().Truncate(time.Minute).Equal(minute) {
		t.Skip("this machine is too slow to stay within one minute")
	}
	if served != limit || refused != 2*limit {
		t.Errorf("the pair served %d and refused %d of %d; the policy allows %d", served, refused, 3*limit, limit)
	}
	for i, e := range pair {
		if n := e.Gateway.Stats()["allowed"]; n != limit/2 {
			t.Errorf("gateway %d gave out %d", i, n)
		}
	}

	// In the next minute one of them is lost between two requests.
	time.Sleep(time.Until(minute.Add(time.Minute + 100*time.Millisecond)))
	for i := range limit / 4 {
		if i == 5 {
			pair[0].Stop()
		}
		if code := get(); code != 200 {
			t.Fatalf("request %d after the loss of a gateway: %d", i, code)
		}
	}
}

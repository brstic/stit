package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// client calls the control plane's user API with a bearer token.
type client struct {
	base        string
	token       string
	environment string
	http        *http.Client
}

// apiError is the control plane's error envelope.
type apiError struct {
	Status  int
	Code    string
	Message string
	Issues  []map[string]any
}

func (e *apiError) Error() string {
	msg := fmt.Sprintf("STIT answered %d %s: %s", e.Status, e.Code, e.Message)
	for _, i := range e.Issues {
		msg += fmt.Sprintf("\n  %v %v: %v", i["severity"], i["code"], i["message"])
	}
	return msg
}

func newClient(endpoint, token, caFile, environment string) (*client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("endpoint must be an https URL (got %q)", endpoint)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Proxy: nil}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &client{base: strings.TrimSuffix(endpoint, "/"), token: token, environment: environment, http: &http.Client{Transport: tr, Timeout: 60 * time.Second}}, nil
}

// do sends a request; a 2xx answer is decoded into out.
func (c *client) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(raw)
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path+sep+"environment="+url.QueryEscape(c.environment), rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		var env struct {
			Error struct {
				Code    string           `json:"code"`
				Message string           `json:"message"`
				Issues  []map[string]any `json:"issues"`
			} `json:"error"`
		}
		json.Unmarshal(raw, &env)
		return resp.StatusCode, &apiError{Status: resp.StatusCode, Code: env.Error.Code, Message: env.Error.Message, Issues: env.Error.Issues}
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("STIT answered %d with a body that is not JSON: %w", resp.StatusCode, err)
		}
	}
	return resp.StatusCode, nil
}

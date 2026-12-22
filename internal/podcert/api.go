package podcert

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

// The parts of the Kubernetes API used here, certificates.k8s.io/v1
// (Kubernetes 1.37). No client library: five fields and three calls.

type meta struct {
	Name              string    `json:"name"`
	Namespace         string    `json:"namespace"`
	UID               string    `json:"uid"`
	ResourceVersion   string    `json:"resourceVersion"`
	CreationTimestamp time.Time `json:"creationTimestamp"`
}

// Condition is a metav1.Condition.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

// Status is the status of a PodCertificateRequest.
type Status struct {
	Conditions       []Condition `json:"conditions,omitempty"`
	CertificateChain string      `json:"certificateChain,omitempty"`
	NotBefore        *time.Time  `json:"notBefore,omitempty"`
	BeginRefreshAt   *time.Time  `json:"beginRefreshAt,omitempty"`
	NotAfter         *time.Time  `json:"notAfter,omitempty"`
}

// Request is a PodCertificateRequest. The API server has checked that the
// node runs that pod under that account and that the requester holds the key.
type Request struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		SignerName                string            `json:"signerName"`
		PodName                   string            `json:"podName"`
		PodUID                    string            `json:"podUID"`
		ServiceAccountName        string            `json:"serviceAccountName"`
		MaxExpirationSeconds      int64             `json:"maxExpirationSeconds"`
		StubPKCS10Request         []byte            `json:"stubPKCS10Request"`
		UnverifiedUserAnnotations map[string]string `json:"unverifiedUserAnnotations"`
	} `json:"spec"`
	Status Status `json:"status"`
}

type container struct {
	Image string `json:"image"`
}

// Pod is what is looked at of a pod.
type Pod struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		ServiceAccountName  string      `json:"serviceAccountName"`
		InitContainers      []container `json:"initContainers"`
		Containers          []container `json:"containers"`
		EphemeralContainers []container `json:"ephemeralContainers"`
	} `json:"spec"`
}

// API talks to a Kubernetes API server.
type API struct {
	base, tokenFile string
	client          *http.Client
}

// NewAPI returns a client that trusts the given CA alone. The token is read
// for every call, because the kubelet replaces it.
func NewAPI(base, caFile, tokenFile string) (*API, error) {
	raw, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%s contains no certificate", caFile)
	}
	return &API{base: strings.TrimSuffix(base, "/"), tokenFile: tokenFile, client: &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// statusError is an answer other than 2xx.
type statusError struct {
	code int
	body string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("the API server answered %d: %s", e.code, e.body)
}

func (a *API) call(ctx context.Context, method, path string, query url.Values, body any) (io.ReadCloser, error) {
	token, err := os.ReadFile(a.tokenFile)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path+"?"+query.Encode(), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/merge-patch+json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		text, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, &statusError{resp.StatusCode, string(text)}
	}
	return resp.Body, nil
}

func (a *API) read(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b, err := a.call(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	defer b.Close()
	return json.NewDecoder(io.LimitReader(b, 64<<20)).Decode(out)
}

func requestsPath(namespace string) string {
	return "/apis/certificates.k8s.io/v1/namespaces/" + url.PathEscape(namespace) + "/podcertificaterequests"
}

func (a *API) list(ctx context.Context, namespace string) ([]Request, string, error) {
	var out struct {
		Metadata meta      `json:"metadata"`
		Items    []Request `json:"items"`
	}
	err := a.read(ctx, requestsPath(namespace), &out)
	return out.Items, out.Metadata.ResourceVersion, err
}

func (a *API) pod(ctx context.Context, namespace, name string) (*Pod, error) {
	var out Pod
	if err := a.read(ctx, "/api/v1/namespaces/"+url.PathEscape(namespace)+"/pods/"+url.PathEscape(name), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// watch calls each for requests that are new or changed, until seconds have
// passed or the stream ends.
func (a *API) watch(ctx context.Context, namespace, version string, seconds int, each func(Request)) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds+10)*time.Second)
	defer cancel()
	b, err := a.call(ctx, http.MethodGet, requestsPath(namespace), url.Values{"watch": {"1"}, "resourceVersion": {version}, "timeoutSeconds": {fmt.Sprint(seconds)}}, nil)
	if err != nil {
		return err
	}
	defer b.Close()
	dec := json.NewDecoder(b)
	for {
		var e struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := dec.Decode(&e); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		switch e.Type {
		case "ADDED", "MODIFIED":
			var r Request
			if err := json.Unmarshal(e.Object, &r); err != nil {
				return err
			}
			each(r)
		case "ERROR":
			return fmt.Errorf("watch: %s", e.Object)
		}
	}
}

func (a *API) setStatus(ctx context.Context, r *Request, s Status) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The version makes this fail if anybody was faster.
	patch := map[string]any{"metadata": map[string]string{"resourceVersion": r.Metadata.ResourceVersion}, "status": s}
	b, err := a.call(ctx, http.MethodPatch, requestsPath(r.Metadata.Namespace)+"/"+url.PathEscape(r.Metadata.Name)+"/status", nil, patch)
	if err != nil {
		return err
	}
	return b.Close()
}

package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
)

// S3Anchor keeps every checkpoint as an object of its own in an S3 bucket with
// Object Lock, in compliance mode: until the lock ends nobody can delete or
// change it, not even with the credentials it was written with. The bucket has
// to be created with Object Lock; without it the store refuses the write and
// no checkpoint is taken for anchored.
//
// The lock keeps versions, it does not keep a delete marker or a newer version
// from hiding them. List therefore reads the oldest version of every object,
// whatever lies on top.
type S3Anchor struct {
	// URL is the address of the bucket: https://s3.example.com/bucket or
	// https://bucket.s3.example.com.
	URL    string
	Region string
	// Prefix goes before the names of the objects ("" or ending in "/").
	Prefix               string
	AccessKey, SecretKey string
	// Lock is how long an object cannot be deleted.
	Lock   time.Duration
	Client *http.Client
	Clock  func() time.Time

	mu sync.Mutex
	// seen holds versions already read; a version never changes.
	seen map[string][]byte
}

var s3Name = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

// maxEnvelope bounds what is read of one object.
const maxEnvelope = 64 << 10

func (a *S3Anchor) dir(tenant string) (string, error) {
	if !s3Name.MatchString(tenant) {
		return "", errors.New("audit: invalid tenant name")
	}
	return a.Prefix + tenant + "/", nil
}

func (a *S3Anchor) now() time.Time {
	if a.Clock != nil {
		return a.Clock()
	}
	return time.Now()
}

// Append implements Anchor.
func (a *S3Anchor) Append(ctx context.Context, tenant string, envelope []byte) error {
	dir, err := a.dir(tenant)
	if err != nil {
		return err
	}
	env, err := dsse.Parse(envelope)
	if err != nil {
		return err
	}
	payload, err := jose.UnB64(env.Payload)
	if err != nil {
		return err
	}
	var c Checkpoint
	if err := json.Unmarshal(payload, &c); err != nil {
		return err
	}
	now := a.now().UTC()
	// The sequence first, so that names sort the way the chain grew even when
	// the clocks of two replicas differ.
	key := fmt.Sprintf("%s%020d-%020d.json", dir, c.Seq, now.UnixNano())
	sum := md5.Sum(envelope)
	_, err = a.do(ctx, http.MethodPut, key, nil, envelope, map[string]string{
		"content-md5":                         base64.StdEncoding.EncodeToString(sum[:]),
		"content-type":                        "application/json",
		"if-none-match":                       "*",
		"x-amz-object-lock-mode":              "COMPLIANCE",
		"x-amz-object-lock-retain-until-date": now.Add(a.Lock).Format(time.RFC3339),
	})
	return err
}

// S3Client is an HTTP client for an anchor: it follows no redirect, which would
// be signed for another address, and believes caPEM instead of the system's
// CAs when it is given.
func S3Client(caPEM []byte) (*http.Client, error) {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("audit: the CA of the checkpoint store is not valid PEM")
		}
	}
	return &http.Client{Timeout: 30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: conf, Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 16, IdleConnTimeout: time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

type s3Version struct {
	Key       string `xml:"Key"`
	VersionID string `xml:"VersionId"`
}

// List implements Anchor.
func (a *S3Anchor) List(ctx context.Context, tenant string) ([][]byte, error) {
	dir, err := a.dir(tenant)
	if err != nil {
		return nil, err
	}
	// The versions of one object come newest first: the last one stays.
	oldest := map[string]string{}
	q := url.Values{"versions": {""}, "prefix": {dir}}
	for {
		raw, err := a.do(ctx, http.MethodGet, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Truncated bool        `xml:"IsTruncated"`
			NextKey   string      `xml:"NextKeyMarker"`
			NextID    string      `xml:"NextVersionIdMarker"`
			Versions  []s3Version `xml:"Version"`
		}
		if err := xml.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("audit: the bucket's list cannot be read: %w", err)
		}
		for _, v := range page.Versions {
			if !strings.HasPrefix(v.Key, dir) {
				return nil, errors.New("audit: the bucket answered with objects that were not asked for")
			}
			oldest[v.Key] = v.VersionID
		}
		if !page.Truncated {
			break
		}
		if page.NextKey == "" || page.NextKey == q.Get("key-marker") && page.NextID == q.Get("version-id-marker") {
			return nil, errors.New("audit: the bucket's list does not go on")
		}
		q.Set("key-marker", page.NextKey)
		if page.NextID != "" {
			q.Set("version-id-marker", page.NextID)
		} else {
			q.Del("version-id-marker")
		}
	}
	names := make([]string, 0, len(oldest))
	for k := range oldest {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([][]byte, len(names))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16)
	for i, name := range names {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			out[i], errs[i] = a.version(ctx, name, oldest[name])
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

func (a *S3Anchor) version(ctx context.Context, key, id string) ([]byte, error) {
	a.mu.Lock()
	raw, ok := a.seen[key+"\x00"+id]
	a.mu.Unlock()
	if ok {
		return raw, nil
	}
	raw, err := a.do(ctx, http.MethodGet, key, url.Values{"versionId": {id}}, nil, nil)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxEnvelope {
		return nil, fmt.Errorf("audit: %s is no checkpoint", key)
	}
	a.mu.Lock()
	if a.seen == nil {
		a.seen = map[string][]byte{}
	}
	a.seen[key+"\x00"+id] = raw
	a.mu.Unlock()
	return raw, nil
}

// do sends one request signed with AWS Signature Version 4.
func (a *S3Anchor) do(ctx context.Context, method, key string, q url.Values, body []byte, headers map[string]string) ([]byte, error) {
	base, err := url.Parse(a.URL)
	if err != nil {
		return nil, err
	}
	path := strings.TrimSuffix(base.Path, "/")
	if key != "" || path == "" {
		path += "/" + key
	}
	u := &url.URL{Scheme: base.Scheme, Host: base.Host, Path: path, RawPath: s3Escape(path, true), RawQuery: s3Query(q)}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	now := a.now().UTC()
	hash := sha256.Sum256(body)
	req.Header.Set("x-amz-date", now.Format("20060102T150405Z"))
	req.Header.Set("x-amz-content-sha256", hex.EncodeToString(hash[:]))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	names := []string{"host"}
	for k := range req.Header {
		names = append(names, strings.ToLower(k))
	}
	slices.Sort(names)
	var canon strings.Builder
	fmt.Fprintf(&canon, "%s\n%s\n%s\n", method, s3Escape(path, true), u.RawQuery)
	for _, n := range names {
		v := req.Header.Get(n)
		if n == "host" {
			v = u.Host
		}
		fmt.Fprintf(&canon, "%s:%s\n", n, strings.TrimSpace(v))
	}
	signed := strings.Join(names, ";")
	fmt.Fprintf(&canon, "\n%s\n%s", signed, hex.EncodeToString(hash[:]))
	scope := now.Format("20060102") + "/" + a.Region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canon.String()))
	k := []byte("AWS4" + a.SecretKey)
	for _, part := range strings.Split(scope, "/") {
		k = mac(k, part)
	}
	sig := mac(k, "AWS4-HMAC-SHA256\n"+now.Format("20060102T150405Z")+"\n"+scope+"\n"+hex.EncodeToString(sum[:]))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", a.AccessKey, scope, signed, sig))

	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("audit: the checkpoint store cannot be reached: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Code string `xml:"Code"`
		}
		xml.Unmarshal(raw, &e)
		return nil, fmt.Errorf("audit: the checkpoint store answered %d %.60s", resp.StatusCode, e.Code)
	}
	return raw, nil
}

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

func s3Escape(s string, path bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 || path && c == '/' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func s3Query(q url.Values) string {
	var parts []string
	for k, vs := range q {
		for _, v := range vs {
			parts = append(parts, s3Escape(k, false)+"="+s3Escape(v, false))
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, "&")
}

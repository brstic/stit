package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/store"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The example of the AWS documentation, "Signature Calculations for the
// Authorization Header", GET Bucket Lifecycle.
func TestS3RequestsAreSignedAsDocumented(t *testing.T) {
	var got string
	a := &S3Anchor{URL: "https://examplebucket.s3.amazonaws.com", Region: "us-east-1", AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		Clock: func() time.Time { return time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC) },
		Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			got = r.Header.Get("Authorization")
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		})}}
	if _, err := a.do(context.Background(), http.MethodGet, "", url.Values{"lifecycle": {""}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if want := "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"; !strings.HasSuffix(got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}
}

// STIT_TEST_S3_URL is an S3 server (scripts/s3-lock.sh starts one). The test
// makes buckets there and then acts as somebody who holds the credentials and
// wants the checkpoints gone.
func TestLockedCheckpointsOutliveTheirCredentials(t *testing.T) {
	server := os.Getenv("STIT_TEST_S3_URL")
	if server == "" {
		t.Skip("STIT_TEST_S3_URL not set")
	}
	ctx := context.Background()
	bucket := func(name string, headers map[string]string) *S3Anchor {
		a := &S3Anchor{URL: fmt.Sprintf("%s/%s-%d", server, name, time.Now().UnixNano()), Region: "us-east-1", Prefix: "stit/", Lock: 24 * time.Hour,
			AccessKey: os.Getenv("STIT_AUDIT_S3_ACCESS_KEY"), SecretKey: os.Getenv("STIT_AUDIT_S3_SECRET_KEY")}
		if _, err := a.do(ctx, http.MethodPut, "", nil, nil, headers); err != nil {
			t.Fatal(err)
		}
		return a
	}
	st := store.NewMemory()
	k := key(7)
	root := dsse.TrustRoot{Keys: map[string]ed25519.PublicKey{"audit-1": k.Public().(ed25519.PublicKey)}, Threshold: 1}
	chain(t, st, "workshop", 5)

	open := bucket("open", nil)
	if _, err := (&Checkpointer{Store: st, Anchor: open, KeyID: "audit-1", Key: k}).Run(ctx, "workshop"); err == nil {
		t.Error("a bucket that locks nothing passed for an anchor")
	}

	a := bucket("locked", map[string]string{"x-amz-bucket-object-lock-enabled": "true"})
	cp := &Checkpointer{Store: st, Anchor: a, KeyID: "audit-1", Key: k}
	for range 3 {
		if _, err := cp.Run(ctx, "workshop"); err != nil {
			t.Fatal(err)
		}
		chain(t, st, "workshop", 4)
	}
	list := func() [][]byte {
		t.Helper()
		// A new one each time: nothing remembered.
		fresh := &S3Anchor{URL: a.URL, Region: a.Region, Prefix: a.Prefix, AccessKey: a.AccessKey, SecretKey: a.SecretKey}
		got, err := fresh.List(ctx, "workshop")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := list()
	if r := Verify(export(t, st, "workshop"), before, root, "workshop"); !r.OK || r.Checkpoints != 3 {
		t.Fatalf("%+v", r)
	}
	if other, err := a.List(ctx, "work"); err != nil || len(other) != 0 {
		t.Errorf("another organisation sees %d checkpoints: %v", len(other), err)
	}

	var victim, id string
	for k := range a.seen {
		victim, id, _ = strings.Cut(k, "\x00")
	}
	if victim == "" {
		if _, err := a.List(ctx, "workshop"); err != nil {
			t.Fatal(err)
		}
		for k := range a.seen {
			victim, id, _ = strings.Cut(k, "\x00")
		}
	}
	version := url.Values{"versionId": {id}}
	try := func(method string, q url.Values, body string, headers map[string]string) error {
		_, err := a.do(ctx, method, victim, q, []byte(body), headers)
		return err
	}
	if err := try(http.MethodDelete, version, "", nil); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Errorf("deleting a locked version: %v", err)
	}
	if err := try(http.MethodDelete, version, "", map[string]string{"x-amz-bypass-governance-retention": "true"}); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Errorf("deleting it past governance: %v", err)
	}
	shorter := "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>" + time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + "</RetainUntilDate></Retention>"
	if err := try(http.MethodPut, url.Values{"retention": {""}, "versionId": {id}}, shorter, nil); err == nil {
		t.Error("the lock was made shorter")
	}
	// These two are allowed by S3 and hide the object from a plain listing.
	try(http.MethodDelete, nil, "", nil)
	try(http.MethodPut, nil, "{}", map[string]string{"content-type": "application/json"})
	after := list()
	if len(after) != len(before) {
		t.Fatalf("%d checkpoints left of %d", len(after), len(before))
	}
	for i := range after {
		if !bytes.Equal(after[i], before[i]) {
			t.Errorf("checkpoint %d is another one now", i)
		}
	}
}

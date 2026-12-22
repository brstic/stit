// Package podcert signs the certificates of workloads in a Kubernetes
// cluster. A pod gets one through a projected volume (podCertificate, signer
// stit.io/workload): the kubelet makes the key, which leaves neither the node
// nor the pod, and the pod needs no token for it.
//
// Three things have to agree: the API server says which account a pod runs
// under, the signed policy says which workload that is and which image it
// runs, and the revocation list says whether pods as old as this one still
// count. A revoked workload therefore cannot renew its way back; a pod made
// after the revocation starts clean.
package podcert

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/identity"
)

// SignerName is what a pod's volume names.
const SignerName = "stit.io/workload"

// minLifetime is the shortest certificate the API server takes.
const minLifetime = time.Hour

// Signer answers the requests of a cluster.
type Signer struct {
	API    *API
	CA     *identity.CA
	Source enforce.Source
	Events func(audit.Event)
	Log    *slog.Logger
	Clock  func() time.Time

	TrustDomain, Tenant, Environment string
	Lifetime                         time.Duration

	mu     sync.Mutex
	counts map[string]int64
	// told are the waiting requests already reported, by UID.
	told map[string]string
}

func (s *Signer) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

// Counts returns how many requests ended how.
func (s *Signer) Counts() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int64, len(s.counts))
	for k, v := range s.counts {
		out[k] = v
	}
	return out
}

// verdict is what to do with a request.
type verdict struct {
	// answer is issue, deny or wait. A denial is final for the pod, so what
	// the next policy or the next contact with the control plane can change
	// waits.
	answer string
	reason string
	detail string
}

const (
	issue = "issue"
	deny  = "deny"
	wait  = "wait"
)

// judge decides about the request of a pod.
func (s *Signer) judge(r *Request, pod *Pod, pub any) verdict {
	switch k := pub.(type) {
	case ed25519.PublicKey:
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return verdict{deny, "UnsupportedKeyType", "ECDSAP256"}
		}
	default:
		return verdict{deny, "UnsupportedKeyType", "ECDSAP256"}
	}
	if len(r.Spec.UnverifiedUserAnnotations) > 0 {
		return verdict{deny, "InvalidUnverifiedUserAnnotations", "stit.io/workload takes no annotations"}
	}
	name := r.Spec.ServiceAccountName
	if pod.Spec.ServiceAccountName != name {
		return verdict{deny, "AccountMismatch", "the pod runs under another service account"}
	}
	// Without a fresh word from the control plane a revocation could have
	// been missed.
	act := s.Source.Current()
	if act == nil || !s.Source.LeaseValid() {
		return verdict{wait, "NoPolicy", "no policy confirmed by the control plane"}
	}
	if s.Source.Revoked().WorkloadVoid(name, pod.Metadata.CreationTimestamp.Unix()) {
		return verdict{deny, "Revoked", "the workload was revoked after this pod was made; delete the pod to start a clean one"}
	}
	w := act.Set.Workloads[name]
	if w == nil {
		return verdict{wait, "UnknownWorkload", "the policy in force has no workload " + name}
	}
	all := append(append(append([]container{}, pod.Spec.InitContainers...), pod.Spec.Containers...), pod.Spec.EphemeralContainers...)
	for _, c := range all {
		if w.Spec.ImageDigest == "" || !strings.HasSuffix(c.Image, "@"+w.Spec.ImageDigest) {
			return verdict{wait, "ImageNotApproved", c.Image + " is not the image the policy in force approves"}
		}
	}
	return verdict{answer: issue}
}

func (s *Signer) done(outcome string, r *Request, detail string) {
	s.mu.Lock()
	if s.counts == nil {
		s.counts = map[string]int64{}
	}
	s.counts[outcome]++
	s.mu.Unlock()
	level := slog.LevelWarn
	if outcome == "issued" {
		level = slog.LevelInfo
	}
	s.Log.Log(context.Background(), level, "pod certificate", "outcome", outcome, "namespace", r.Metadata.Namespace, "pod", r.Spec.PodName, "workload", r.Spec.ServiceAccountName, "detail", detail)
	if s.Events != nil {
		kind := "certificate.refused"
		if outcome == "issued" {
			kind = "certificate.issued"
		}
		s.Events(audit.Event{Type: kind, Subject: "workload:" + r.Spec.ServiceAccountName, Reason: outcome,
			Detail: map[string]any{"workload": r.Spec.ServiceAccountName, "namespace": r.Metadata.Namespace, "pod": r.Spec.PodName, "detail": detail}})
	}
}

// handle answers one request, or leaves it for the next round.
func (s *Signer) handle(ctx context.Context, r *Request) error {
	if r.Spec.SignerName != SignerName || r.Status.CertificateChain != "" || len(r.Status.Conditions) > 0 {
		return nil
	}
	pod, err := s.API.pod(ctx, r.Metadata.Namespace, r.Spec.PodName)
	var se *statusError
	if errors.As(err, &se) && se.code == http.StatusNotFound {
		return nil
	}
	if err != nil {
		return err
	}
	if pod.Metadata.UID != r.Spec.PodUID {
		return nil
	}
	now := s.now().Truncate(time.Second)
	refuse := func(v verdict) error {
		err := s.API.setStatus(ctx, r, Status{Conditions: []Condition{{Type: "Denied", Status: "True", Reason: v.reason, Message: v.detail, LastTransitionTime: now.UTC()}}})
		if err == nil {
			s.done(v.reason, r, v.detail)
		}
		return err
	}
	csr, err := x509.ParseCertificateRequest(r.Spec.StubPKCS10Request)
	if err != nil {
		return refuse(verdict{deny, "InvalidRequest", "the certificate request does not parse"})
	}
	// The API server has checked it too; the check is cheap.
	if err := csr.CheckSignature(); err != nil {
		return refuse(verdict{deny, "InvalidRequest", "the requester does not hold the key"})
	}
	switch v := s.judge(r, pod, csr.PublicKey); v.answer {
	case deny:
		return refuse(v)
	case wait:
		s.mu.Lock()
		if s.told == nil || len(s.told) > 10000 {
			s.told = map[string]string{}
		}
		again := s.told[r.Metadata.UID] == v.reason
		s.told[r.Metadata.UID] = v.reason
		s.mu.Unlock()
		if !again {
			s.done(v.reason, r, v.detail)
		}
		return nil
	}
	// A revocation is compared with the start of a certificate, so it never
	// starts before its pod.
	from := now.Add(-time.Minute)
	if from.Before(pod.Metadata.CreationTimestamp) {
		from = pod.Metadata.CreationTimestamp
	}
	life := s.Lifetime
	if most := time.Duration(r.Spec.MaxExpirationSeconds) * time.Second; most > 0 && most < life {
		life = most
	}
	life = max(life, minLifetime)
	to := from.Add(life)
	if to.After(s.CA.Cert.NotAfter) {
		return errors.New("the workload CA expires before the certificate would")
	}
	id := identity.Workload(s.TrustDomain, s.Tenant, s.Environment, r.Spec.ServiceAccountName)
	der, err := s.CA.Certify(id, csr.PublicKey, from, to)
	if err != nil {
		return err
	}
	from, to = from.UTC(), to.UTC()
	refresh := from.Add(life / 2)
	err = s.API.setStatus(ctx, r, Status{
		CertificateChain: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		NotBefore:        &from, BeginRefreshAt: &refresh, NotAfter: &to,
		Conditions: []Condition{{Type: "Issued", Status: "True", Reason: "Issued", Message: id.String(), LastTransitionTime: now.UTC()}},
	})
	if err == nil {
		s.done("issued", r, "until "+to.Format(time.RFC3339))
	}
	return err
}

// Serve answers the requests of a namespace until ctx ends. New ones come
// through a watch; every ten seconds the whole list is gone through again,
// for those that wait.
func (s *Signer) Serve(ctx context.Context, namespace string) {
	each := func(r Request) {
		if err := s.handle(ctx, &r); err != nil && ctx.Err() == nil {
			s.Log.Warn("pod certificate request not answered", "namespace", namespace, "request", r.Metadata.Name, "error", err.Error())
		}
	}
	for ctx.Err() == nil {
		began := time.Now()
		list, version, err := s.API.list(ctx, namespace)
		if err == nil {
			for _, r := range list {
				each(r)
			}
			err = s.API.watch(ctx, namespace, version, 10, each)
		}
		if err != nil && ctx.Err() == nil {
			s.Log.Warn("the requests of a namespace cannot be read", "namespace", namespace, "error", err.Error())
		}
		if err != nil || time.Since(began) < time.Second {
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}
}

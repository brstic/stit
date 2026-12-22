# ADR 0014: Pods get certificates from a CA that can only name workloads

Status: accepted. Implemented in [`internal/podcert`](../../internal/podcert) and
[`internal/identity`](../../internal/identity).

## Context

A workload proves who it is with a certificate. On a host, a person issues it. In
a cluster pods come and go, so something has to issue without a person, and
whatever holds a CA key can be broken into. The CA of the trust domain also names
the control plane, so its key must not be there.

## Decision

1. A workload CA is a root of its own whose certificate names its scope,
   `spiffe://<domain>/tenant/<t>/env/<e>/workload`. Whoever checks a certificate
   (`identity.PeerID`, `identity.ClientTLS`) refuses one from such a CA for any
   other identity, whatever the holder of the key signed. The Rust programs talk
   only to the control plane and relays and refuse a CA file that contains one.
2. The kubelet makes the key and asks for the certificate
   (`PodCertificateRequest`, stable in Kubernetes 1.37). The key does not leave the
   node, and the pod needs no token. The API server vouches for the pod's account.
3. The signer is an enforcement point: it follows the signed policy and the
   revocations. It signs when the account is a workload of the released policy and
   every container runs the approved digest, also if the admission policy is gone.
4. A revocation is compared with the age of the pod. An old pod cannot renew its way
   back; a certificate never starts before its pod. A pod made afterwards is
   clean, so a Deployment recovers by itself.
5. What a newer policy or a restored connection can change leaves the request
   waiting. A denial is final for a pod and is kept for what cannot change.

## Rejected

- An intermediate CA below the trust domain's: X.509 can limit a URI to a host, not
  to a path, so it could name the control plane. STIT's root allows none.
- SPIRE in the cluster: still possible, but a second system with its own
  registration of workloads next to the policy.
- A sidecar or an init container that asks with a service account token: puts a
  credential into the pod, which the admission policy forbids.

## Consequences

- Clusters before 1.37 have no such certificates.
- Who can create pods in the namespace with an approved image and account gets the
  identity. The generated admission policy narrows what else such a pod may be.

# A certificate per workload

`stit-podsigner` gives a pod the certificate of its workload,
`spiffe://<trust domain>/tenant/<t>/env/<e>/workload/<service account>`. The pod
needs it for the operation broker, the egress proxy and `mtls` backends. Needs
Kubernetes 1.37 (Pod Certificates). Why it is built this way:
[ADR 0014](../../../docs/adr/0014-certificates-for-pods.md).

```sh
# 1. A CA that can vouch for the workloads of one environment and nobody else.
stit ca init --dir workload-ca --trust-domain stit.example --workloads workshop/production
# 2. The signer's own identity.
stit ca issue --ca-dir ca --out podsigner --file podsigner --role gateway \
  --name podsigner-1 --tenant workshop --env production
# 3. Its files, then its rights (one Role per namespace of workloads) and itself.
kubectl -n stit create secret generic stit-podsigner-identity --from-file=podsigner
kubectl -n stit create secret generic stit-podsigner-workload-ca --from-file=workload-ca
kubectl -n stit create configmap stit-podsigner-config --from-file=podsigner.yaml
kubectl apply -f rbac.yaml -f deployment.yaml     # after replacing REPLACE
```

In `podsigner.yaml` (from [`deploy/config`](../../config/podsigner.yaml)) set
`trust: /etc/stit/trust/trust.json` and `health.listen: 0.0.0.0:8081`.

4. Add `workload-ca/ca.crt` to the CA file (`identity.ca`) of the brokers, the
   gateway, the control plane and the shared egress proxy, whoever talks to the
   workloads. Update all of them to this version first: an older one does not know
   that such a CA is limited. Connectors and host agents refuse a CA file with it.
5. Mount it in the pods:

```yaml
volumeMounts: [{name: identity, mountPath: /identity, readOnly: true}]
volumes:
  - name: identity
    projected:
      sources:
        - podCertificate:
            signerName: stit.io/workload
            keyType: ECDSAP256
            credentialBundlePath: bundle.pem   # key, then certificate
```

The file is replaced after half the certificate's life; read it again for new
connections.

| A pod that waits in `ContainerCreating` | In the signer's log |
|---|---|
| its image is not the one the released policy approves | `ImageNotApproved` |
| its service account is no workload of the released policy | `UnknownWorkload` |
| the signer has no contact with the control plane | `NoPolicy` |

These wait and start by themselves once the reason is gone. A denial is final for
the pod: `Revoked` (the workload was revoked after the pod was made; delete the
pod, the new one starts clean) and `UnsupportedKeyType` (use `ECDSAP256`,
`ECDSAP384` or `ED25519`).

[k8s-podcert.sh](../../../scripts/k8s-podcert.sh) tries all of it on a kind cluster,
with the signer outside the cluster.

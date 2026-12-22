# Kubernetes

Manifests for the control plane, the independent signer, two relay zones, a
connector, the public gateway and the orders broker, with the network
policies that hold them apart. PostgreSQL is external; its URL comes from a
Secret.

[`scripts/k8s-kind.sh`](../../scripts/k8s-kind.sh) follows this page on a kind
cluster in CI (three nodes, two zones, network policies enforced, Keycloak as
the identity provider): migrations, sign-in, a release, a session to a private
service, its revocation, and what the policies must keep apart. Other clusters
and their load balancers, storage and network plugins were not tried; do a
server-side dry run (`kubectl apply -k . --dry-run=server`) on yours first.

| File | Contents |
|---|---|
| `namespace.yaml` | Namespace `stit` with Pod Security `restricted` enforced. |
| `networkpolicies.yaml` | Default deny, then one rule per conversation (table at the top of the file). |
| `control.yaml` | Control plane: Deployment, instance API and user API Services, volume for audit anchors. |
| `signer.yaml` | Independent cosigner: Deployment, Service, volume for its record. Read the note at its top. |
| `relay.yaml` | One Deployment per zone, a public Service for users and an internal one for connectors. |
| `connector.yaml` | Connector (Rust image) with a volume for its state. |
| `gateway.yaml` | Public gateway and its load balancer Service. |
| `broker-orders.yaml` | Orders broker and its Service. |
| `pdb.yaml` | Disruption budget across the relay zones. |
| `config/*.yaml` | The processes' configuration; become ConfigMaps through `kustomization.yaml`. |
| `migrate-job.yaml`, `migrate-job-broker.yaml` | Database migrations of the control plane and of the orders broker, applied by hand, one after the other. Not in the kustomization. |
| `secrets.example.yaml` | The names and keys of every Secret the manifests expect, **without values**. Not in the kustomization. |

## Decisions built into these manifests

- **One pod per identity.** A relay zone, a gateway, a broker and a
  connector each have a name and a certificate, and the control plane counts
  rollout confirmations by name. More capacity is another Deployment with
  its own name and Secret (`stit-gateway-2`), never `replicas: 2`.
- **One control plane pod.** It coordinates waiting instances and releases
  in process; several replicas have not been validated. Instances keep
  enforcing the last signed policy while it restarts.
- **Signing keys never sit on a node's disk and are mode 0600.** The
  processes refuse key files that group or others can read; a Secret volume
  mounted for a non-root user is `0440`. An init container therefore copies
  the keys into an in-memory `emptyDir` (comment in `control.yaml`).
- **The signer belongs in another cluster.** Here it is isolated by its own
  Secret and a network policy that admits the control plane only. That is
  as far as one cluster goes.
- **Every pod**: non-root uid 10001, read-only root file system, all
  capabilities dropped, no privilege escalation, `RuntimeDefault` seccomp,
  no service account token, resource requests and a memory limit.
- **The health listener is plain HTTP on 0.0.0.0:8081** so the kubelet can
  probe it. It serves `/healthz` and `/readyz` only and no network policy
  opens the port. The gateway and the broker are *ready* only once a signed
  policy is active. The connector has no health endpoint and no probes.

## Install

Names: trust domain `stit.example`, tenant `workshop`, environment
`production`, site `belgrade-dc`. Change them in `config/*.yaml` and below.

### 1. Images

```sh
docker build -f deploy/docker/services.Dockerfile    -t registry.example/stit/stit:0.1.0  --build-arg VERSION=0.1.0 .
docker build -f deploy/docker/agent.Dockerfile -t registry.example/stit/agent:0.4.2 .
docker push registry.example/stit/stit:0.1.0
docker push registry.example/stit/agent:0.4.2
```

Set the same names in `kustomization.yaml` (`images:`) and in
`migrate-job.yaml`.

### 2. Keys and certificates (on the issuing host, not in the cluster)

```sh
TD=stit.example
stit ca init --dir pki/ca --trust-domain $TD
stit keys generate --dir keys --trust-domain $TD --ca pki/ca/ca.crt

issue() { stit ca issue --ca-dir pki/ca --ttl 720h "$@"; }
issue --out pki/control   --file control   --role control \
      --host stit-control.stit.svc,control.stit.internal
issue --out pki/signer    --file signer    --role signer --name policy \
      --host stit-signer.stit.svc
issue --out pki/relay-a   --file relay     --role relay --name zone-a \
      --host relay-a.example.com,relay.stit.internal
issue --out pki/relay-b   --file relay     --role relay --name zone-b \
      --host relay-b.example.com,relay.stit.internal
issue --out pki/connector --file connector --role connector --name connector-1 \
      --tenant workshop --env production --site belgrade-dc
issue --out pki/gateway   --file gateway   --role gateway --name gateway-1 \
      --tenant workshop --env production
issue --out pki/broker    --file broker    --role broker --name orders-broker-1 \
      --tenant workshop --env production --host stit-broker-orders.stit.svc

# The connector's configuration carries the pinned public keys.
stit config connector --trust keys/trust.json \
  --instance connector-1 --tenant workshop --env production --site belgrade-dc \
  --relay stit-relay-zone-a-tunnel.stit.svc:7444 \
  --relay stit-relay-zone-b-tunnel.stit.svc:7444 \
  --control-url https://stit-control.stit.svc:9443 \
  --cert /etc/stit/tls/connector.crt --key /etc/stit/tls/connector.key --ca /etc/stit/tls/ca.crt \
  --state-dir /var/lib/stit --out connector.json

# Each security reviewer, on their own computer: stit device init && stit device pubkey
# The name is the reviewer's subject at the identity provider (`stit whoami`
# prints it), which is often an opaque id and not the user name.
cat > approvers.yaml <<'YAML'
vera:
  - "<output of vera's stit device pubkey>"
YAML
```

`pki/ca/ca.key` stays on the issuing host. Certificates live 30 days: issue
again, replace the Secret, and restart relays and the connector (the Go
services pick a replaced certificate up within a minute or two, once the
kubelet has refreshed the volume).

### 3. Namespace, Secrets and hand-made ConfigMaps

```sh
kubectl apply -f namespace.yaml
k() { kubectl -n stit "$@"; }

# Public material
k create configmap stit-trust --from-file=trust.json=keys/trust.json
k create configmap stit-signer-pins \
  --from-file=control-keys.json=keys/signer/control-keys.json \
  --from-file=approvers.yaml=approvers.yaml
k create configmap stit-connector-config --from-file=connector.json=connector.json

# Control plane
k create secret generic stit-control-tls \
  --from-file=pki/control/control.crt --from-file=pki/control/control.key --from-file=pki/control/ca.crt
k create secret tls stit-control-api-tls --cert=api.crt --key=api.key      # for the name your staff uses
k create secret generic stit-control-keys \
  --from-file=keys/control/grant.key --from-file=keys/control/lease.key \
  --from-file=keys/control/revocation.key --from-file=keys/control/bundle.key \
  --from-file=keys/control/audit.key
k create secret generic stit-control-env         --from-env-file=control.env          # STIT_DATABASE_URL=... (service role)
k create secret generic stit-control-migrate-env --from-env-file=control-migrate.env  # STIT_DATABASE_URL=... (schema owner)

# Signer
k create secret generic stit-signer-tls \
  --from-file=pki/signer/signer.crt --from-file=pki/signer/signer.key --from-file=pki/signer/ca.crt
k create secret generic stit-signer-keys --from-file=keys/signer/cosign.key

# Relays
k create secret generic stit-relay-zone-a-tls \
  --from-file=pki/relay-a/relay.crt --from-file=pki/relay-a/relay.key --from-file=pki/relay-a/ca.crt
k create secret generic stit-relay-zone-b-tls \
  --from-file=pki/relay-b/relay.crt --from-file=pki/relay-b/relay.key --from-file=pki/relay-b/ca.crt

# Connector
k create secret generic stit-connector-tls \
  --from-file=pki/connector/connector.crt --from-file=pki/connector/connector.key --from-file=pki/connector/ca.crt

# Gateway
k create secret generic stit-gateway-identity \
  --from-file=pki/gateway/gateway.crt --from-file=pki/gateway/gateway.key --from-file=pki/gateway/ca.crt
k create secret tls stit-gateway-tls --cert=public.crt --key=public.key
k create secret generic stit-gateway-env --from-env-file=gateway.env        # PAYMENT_WEBHOOK_SECRET=...

# Orders broker
k create secret generic stit-broker-orders-identity \
  --from-file=pki/broker/broker.crt --from-file=pki/broker/broker.key --from-file=pki/broker/ca.crt
k create secret generic stit-broker-orders-env --from-env-file=broker-orders.env   # STIT_BROKER_DATABASE_URL=...
k create secret generic stit-broker-orders-migrate-env --from-env-file=broker-orders-migrate.env  # STIT_BROKER_DATABASE_URL=... (schema owner)
```

Delete the local `*.env` files and the copies of the private keys once the
Secrets exist, or keep them in the secret manager that is their source.
After `stit keys generate`, `keys/signer/cosign.key` should be handed to the
signer's administrators and removed from the issuing host.

### 4. Database

Create the databases `stit` and `stit_orders`, an owner role for
migrations, and service roles that are only members of `stit_app` (the
migrations create `stit_app`):

```sql
CREATE ROLE stit_owner LOGIN PASSWORD '...';
CREATE DATABASE stit OWNER stit_owner;
CREATE DATABASE stit_orders OWNER stit_owner;
-- after the first migration:
CREATE ROLE stit_control LOGIN PASSWORD '...';  GRANT stit_app TO stit_control;
CREATE ROLE stit_orders  LOGIN PASSWORD '...';  GRANT stit_app TO stit_orders;
```

Run the migrations of the control plane before its first start (the Job
reads the ConfigMap `stit-control-config`, which `kubectl apply -k` would
otherwise create only together with the Deployment):

```sh
kubectl -n stit create configmap stit-control-config --from-file=config/control.yaml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n stit apply -f migrate-job.yaml
kubectl -n stit wait --for=condition=complete job/stit-control-migrate --timeout=120s
```

If network policies are already enforced in the namespace, the Job needs
`networkpolicies.yaml` applied first (with the PostgreSQL range replaced):
its pod carries the label the `postgres-clients` rule selects.

`migrate-job-broker.yaml` does the same for the broker's database
(`stit-broker ... migrate`, ConfigMap `stit-broker-orders-config`, Secret
`stit-broker-orders-migrate-env`). Apply it after `stit-control-migrate` has
completed, not together with it: on one PostgreSQL cluster each of the two
creates the cluster-wide role `stit_app` if it is missing.

```sh
kubectl -n stit create configmap stit-broker-orders-config --from-file=config/broker-orders.yaml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n stit apply -f migrate-job-broker.yaml
kubectl -n stit wait --for=condition=complete job/stit-broker-orders-migrate --timeout=120s
```

### 5. Replace the placeholders, then apply

```sh
grep -n "REPLACE" *.yaml            # network ranges, node zones, namespaces
kubectl apply -k . --dry-run=server # see what the cluster says first
kubectl apply -k .
kubectl -n stit get pods,svc,networkpolicy
kubectl -n stit logs deploy/stit-control | tail
```

Then point DNS at the load balancers (`relay-a.example.com`,
`relay-b.example.com`, the gateway's site name), expose `stit-control-api`
to your staff, and continue as in `../README.md`: sign in, propose, approve,
release. The gateway and the broker turn Ready when the first policy is
released.

The identity provider's ID tokens need the claims `stit_tenant`, `groups` and
`stit_roles`, an `amr` that says how the person signed in, and `auth_time`.
Without `amr` nobody can make privileged changes, and without a risk (the claim
`stit_risk` or `auth.oidc.defaultRisk`) nobody reaches a critical service. The
realm that the script gives Keycloak shows the mappers; there `amr` is a fixed
value, which is fine for a check and for nothing else.

## Your own workloads in the cluster

`stit policy kubernetes` writes what holds the workloads of one namespace, from
the same Workload documents as everything else:

```sh
stit policy kubernetes --tenant workshop --env production --namespace shop \
  --ingress-from stit/stit-gateway policy/ > shop-namespace.yaml
kubectl apply -f shop-namespace.yaml
```

- a service account per workload, whose token is not put into the pod;
- a NetworkPolicy per workload: nothing in or out but what is declared. It
  works only if the cluster's CNI enforces NetworkPolicy. `--ingress-from` names
  the namespace and `app.kubernetes.io/name` of the pods that may connect; the
  gateway's own policy in [networkpolicies.yaml](networkpolicies.yaml) must let
  it out to them as well. A pod always reaches the node it runs on, by
  Kubernetes' own rules: keep workloads off the control plane's nodes, and
  authentication on for the kubelet. A destination is an address: for a broker in the
  cluster many CNIs compare it with the pod, not with the Service in front;
- a ValidatingAdmissionPolicy (Kubernetes 1.30 or newer). The API server then
  creates only pods labelled `stit.io/workload` with the name of a workload,
  under its service account, with its image by digest, its uid and gid, a
  read-only root, no capabilities, seccomp, and limits no higher than declared.
  There is no webhook that could be down.

Give the workloads a namespace of their own: nothing else can start in it
afterwards, and pods already there are not checked until something changes them.
One container per pod is allowed, so a mesh that injects sidecars does not fit.
Files, ports and programs inside the container are not covered by these
objects; run the program under `stit-sandbox run` for that. Whoever may change
admission policies or the namespace can lift them.

[k8s-admission.sh](../../scripts/k8s-admission.sh) asks a real API server
(1.38) which pods it takes under these objects, and
[k8s-workload.sh](../../scripts/k8s-workload.sh) runs one on a kind cluster and
tries who reaches whom.

A pod gets the certificate of its workload from
[`stit-podsigner`](podsigner/README.md) (Kubernetes 1.37 or newer).

## After a change

| Change | What to run |
|---|---|
| A file in `config/` | `kubectl apply -k .` then `kubectl -n stit rollout restart deployment/<name>` (ConfigMap names are stable, pods do not restart by themselves) |
| A certificate | replace the Secret; restart `stit-relay-zone-*` (one zone at a time) and `stit-connector`; the Go services reload |
| A signing key (rotation) | replace the Secret, restart the Deployment: the init container copies keys at pod start only |
| A new version | new image tag in `kustomization.yaml`, `migrate-job.yaml` and `migrate-job-broker.yaml`; run the two migrate Jobs one after the other; `kubectl apply -k .` |
| A new approver | recreate the ConfigMap `stit-signer-pins`; restart `stit-signer` |

## What is not here

- The licensing broker, the payment ledger and the licence signer: same
  pattern as `broker-orders.yaml` with the configuration from
  `../config/`; the ledger's `payment.key` and the licence signer's
  `entitle.key` need the init container from `control.yaml`.
- The host agent (`stit-agent`): it inspects and sandboxes workloads of a
  host and runs there under systemd (`../systemd/`), not as a pod.
- An Ingress for the user API, certificate automation, and the secret
  manager integration: they depend on the cluster.

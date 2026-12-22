#!/usr/bin/env bash
# deploy/k8s on a real cluster (kind, three nodes in two zones), following its
# README, with Keycloak as the identity provider: sign in, propose, approve,
# release, connect to a private service, revoke, and check that the network
# policies hold. Creates and deletes a kind cluster named stit-check.
# Needs docker, kind, kubectl, go, jq, openssl; root for /etc/hosts and the CA store.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
work=$(mktemp -d)
pids=()
finish() {
  local code=$?
  if [ $code -ne 0 ]; then
    kubectl get pods -A -o wide || true
    kubectl -n stit get events --sort-by=.lastTimestamp | tail -30 || true
    for d in $(kubectl -n stit get deploy,job -o name 2> /dev/null); do echo "== $d"; kubectl -n stit logs "$d" --all-containers --tail 15 || true; done
    kubectl -n idp logs deploy/keycloak --tail 30 || true
  fi
  for p in "${pids[@]}"; do kill "$p" 2> /dev/null || true; done
  [ -n "${KEEP:-}" ] || kind delete cluster --name stit-check > /dev/null 2>&1 || true
  exit $code
}
trap finish EXIT
eventually() { local what=$1; shift; for _ in $(seq 60); do if "$@" > /dev/null 2>&1; then return 0; fi; sleep 2; done; echo "did not happen: $what"; return 1; }
say() { echo; echo "== $*"; }

say "cluster and images"
cat > "$work/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - {role: worker, labels: {topology.kubernetes.io/zone: check-a}}
  - {role: worker, labels: {topology.kubernetes.io/zone: check-b}}
YAML
kind create cluster --name stit-check --config "$work/kind.yaml" --wait 120s
docker build -q -f deploy/docker/services.Dockerfile -t registry.example/stit/stit:0.1.0 --build-arg VERSION=0.1.0 .
docker build -q -f deploy/docker/agent.Dockerfile -t registry.example/stit/agent:0.4.2 .
kind load docker-image --name stit-check registry.example/stit/stit:0.1.0 registry.example/stit/agent:0.4.2
CGO_ENABLED=0 go build -o "$work/bin/stit" ./cmd/stit
export PATH="$work/bin:$PATH"

say "keys and certificates (README step 2)"
cd "$work"
TD=stit.example
stit ca init --dir pki/ca --trust-domain $TD
stit keys generate --dir keys --trust-domain $TD --ca pki/ca/ca.crt
issue() { stit ca issue --ca-dir pki/ca --ttl 720h "$@"; }
issue --out pki/control --file control --role control --host stit-control.stit.svc,control.stit.internal
issue --out pki/signer --file signer --role signer --name policy --host stit-signer.stit.svc
issue --out pki/relay-a --file relay --role relay --name zone-a --host relay-a.example.com,relay.stit.internal
issue --out pki/relay-b --file relay --role relay --name zone-b --host relay-b.example.com,relay.stit.internal
issue --out pki/connector --file connector --role connector --name connector-1 --tenant workshop --env production --site belgrade-dc
issue --out pki/gateway --file gateway --role gateway --name gateway-1 --tenant workshop --env production
issue --out pki/broker --file broker --role broker --name orders-broker-1 --tenant workshop --env production --host stit-broker-orders.stit.svc
stit config connector --trust keys/trust.json \
  --instance connector-1 --tenant workshop --env production --site belgrade-dc \
  --relay stit-relay-zone-a-tunnel.stit.svc:7444 --relay stit-relay-zone-b-tunnel.stit.svc:7444 \
  --control-url https://stit-control.stit.svc:9443 \
  --cert /etc/stit/tls/connector.crt --key /etc/stit/tls/connector.key --ca /etc/stit/tls/ca.crt \
  --state-dir /var/lib/stit --out connector.json
# The certificates a real installation has from a public or company CA.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=check CA" -keyout web-ca.key -out web-ca.crt 2> /dev/null
web() { # name host
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr" 2> /dev/null
  openssl x509 -req -in "$1.csr" -CA web-ca.crt -CAkey web-ca.key -CAcreateserial -days 2 -out "$1.crt" \
    -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth' "$2") 2> /dev/null
}
web api control.example.com
web public shop.workshop.example
web idp keycloak.idp.svc

say "PostgreSQL, Keycloak and a private service, outside STIT's namespace"
# Users are known to STIT by the provider's subject, for Keycloak a UUID.
declare -A sub=([olga]=11111111-0000-4000-8000-000000000001 [vera]=11111111-0000-4000-8000-000000000002 [oto]=11111111-0000-4000-8000-000000000003 [mila]=11111111-0000-4000-8000-000000000004)
user() { # name group stit-role
  jq -n --arg n "$1" --arg id "${sub[$1]}" --arg g "$2" --arg r "$3" '{id: $id, username: $n, enabled: true, email: ($n + "@example.com"), emailVerified: true, firstName: $n, lastName: "Check",
    credentials: [{type: "password", value: "check", temporary: false}], attributes: {stit_tenant: ["workshop"], stit_groups: [$g], stit_roles: [$r]}}'
}
mapper() { # claim attribute multivalued
  jq -n --arg c "$1" --arg a "$2" --arg m "$3" '{name: $c, protocol: "openid-connect", protocolMapper: "oidc-usermodel-attribute-mapper",
    config: {"user.attribute": $a, "claim.name": $c, "jsonType.label": "String", multivalued: $m, "id.token.claim": "true"}}'
}
# Sign-in here is with a password, by a script; amr is therefore stated by the
# realm, where a real one would derive it from the authenticator used.
jq -n --argjson users "$(jq -s . <(user olga owners service-owner) <(user vera security security-reviewer) <(user oto ops operator) <(user mila dba ""))" \
  --argjson mappers "$(jq -s . <(mapper stit_tenant stit_tenant false) <(mapper groups stit_groups true) <(mapper stit_roles stit_roles true) \
    <(jq -n '{name: "amr", protocol: "openid-connect", protocolMapper: "oidc-hardcoded-claim-mapper", config: {"claim.name": "amr", "claim.value": "[\"hwk\"]", "jsonType.label": "JSON", "id.token.claim": "true"}}'))" \
  '{realm: "workshop", enabled: true, users: $users, components: {"org.keycloak.userprofile.UserProfileProvider": [{providerId: "declarative-user-profile", config: {"kc.user.profile.config": ["{\"attributes\":[{\"name\":\"username\"},{\"name\":\"email\"},{\"name\":\"firstName\"},{\"name\":\"lastName\"}],\"unmanagedAttributePolicy\":\"ENABLED\"}"]}}]},
    clients: [{clientId: "stit", enabled: true, publicClient: true, standardFlowEnabled: true, redirectUris: ["http://127.0.0.1:18999/*"], protocolMappers: $mappers}]}' > realm.json
kubectl create namespace db; kubectl create namespace idp; kubectl create namespace site
kubectl -n idp create secret tls idp-tls --cert=idp.crt --key=idp.key
kubectl -n idp create configmap realm --from-file=workshop-realm.json=realm.json
kubectl -n site create configmap standin --from-file="$root/deploy/compose/standin/echo.py"
kubectl apply -f - <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: {name: postgres, namespace: db}
spec:
  selector: {matchLabels: {app: postgres}}
  template:
    metadata: {labels: {app: postgres}}
    spec:
      containers:
        - name: postgres
          image: postgres:17
          env: [{name: POSTGRES_PASSWORD, value: check}]
          readinessProbe: {exec: {command: [pg_isready, -h, 127.0.0.1, -U, postgres]}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: db}
spec: {selector: {app: postgres}, ports: [{port: 5432}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak, namespace: idp}
spec:
  selector: {matchLabels: {app: keycloak}}
  template:
    metadata: {labels: {app: keycloak}}
    spec:
      containers:
        - name: keycloak
          image: quay.io/keycloak/keycloak:26.4
          args: [start-dev, --import-realm, --https-port=443, --https-certificate-file=/tls/tls.crt, --https-certificate-key-file=/tls/tls.key, --hostname=https://keycloak.idp.svc]
          readinessProbe: {tcpSocket: {port: 443}, periodSeconds: 3}
          volumeMounts: [{name: tls, mountPath: /tls}, {name: realm, mountPath: /opt/keycloak/data/import}]
      volumes: [{name: tls, secret: {secretName: idp-tls}}, {name: realm, configMap: {name: realm}}]
---
apiVersion: v1
kind: Service
metadata: {name: keycloak, namespace: idp}
spec: {selector: {app: keycloak}, ports: [{port: 443}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: echo, namespace: site}
spec:
  selector: {matchLabels: {app: echo}}
  template:
    metadata: {labels: {app: echo}}
    spec:
      containers:
        - name: echo
          image: python:3-alpine
          command: [python, /standin/echo.py, "5432"]
          volumeMounts: [{name: standin, mountPath: /standin}]
      volumes: [{name: standin, configMap: {name: standin}}]
---
apiVersion: v1
kind: Service
metadata: {name: echo, namespace: site}
spec: {selector: {app: echo}, ports: [{port: 5432}]}
YAML
kubectl -n db rollout status deploy/postgres --timeout=180s
kubectl -n site rollout status deploy/echo --timeout=180s
kubectl -n idp rollout status deploy/keycloak --timeout=300s
psql() { kubectl -n db exec -i deploy/postgres -- psql -v ON_ERROR_STOP=1 -U postgres -h 127.0.0.1 "$@"; }
eventually "PostgreSQL" psql -c "select 1"
psql <<'SQL'
CREATE ROLE stit_owner LOGIN CREATEROLE PASSWORD 'owner';
CREATE DATABASE stit OWNER stit_owner;
CREATE DATABASE stit_orders OWNER stit_owner;
SQL

say "reviewer's device, Secrets and ConfigMaps (README step 3)"
as() { local u=$1; shift; STIT_HOME="$work/home/$u" stit "$@"; }
for u in olga vera oto mila; do as "$u" device init > /dev/null; done
printf '%s:\n  - "%s"\n' "${sub[vera]}" "$(as vera device pubkey)" > approvers.yaml
kubectl apply -f "$root/deploy/k8s/namespace.yaml"
k() { kubectl -n stit "$@"; }
k create configmap stit-trust --from-file=trust.json=keys/trust.json
k create configmap stit-signer-pins --from-file=control-keys.json=keys/signer/control-keys.json --from-file=approvers.yaml=approvers.yaml
k create configmap stit-connector-config --from-file=connector.json=connector.json
db() { echo "$1=postgres://$2@postgres.db.svc:5432/$3?sslmode=disable"; }
db STIT_DATABASE_URL stit_control:control stit > control.env
db STIT_DATABASE_URL stit_owner:owner stit > control-migrate.env
db STIT_BROKER_DATABASE_URL stit_orders:orders stit_orders > broker.env
db STIT_BROKER_DATABASE_URL stit_owner:owner stit_orders > broker-migrate.env
echo "PAYMENT_WEBHOOK_SECRET=$(openssl rand -hex 24)" > gateway.env
k create secret generic stit-control-tls --from-file=pki/control/control.crt --from-file=pki/control/control.key --from-file=pki/control/ca.crt --from-file=web-ca.crt
k create secret tls stit-control-api-tls --cert=api.crt --key=api.key
k create secret generic stit-control-keys --from-file=keys/control/grant.key --from-file=keys/control/lease.key --from-file=keys/control/revocation.key --from-file=keys/control/bundle.key --from-file=keys/control/audit.key
k create secret generic stit-control-env --from-env-file=control.env
k create secret generic stit-control-migrate-env --from-env-file=control-migrate.env
k create secret generic stit-signer-tls --from-file=pki/signer/signer.crt --from-file=pki/signer/signer.key --from-file=pki/signer/ca.crt
k create secret generic stit-signer-keys --from-file=keys/signer/cosign.key
k create secret generic stit-relay-zone-a-tls --from-file=pki/relay-a/relay.crt --from-file=pki/relay-a/relay.key --from-file=pki/relay-a/ca.crt
k create secret generic stit-relay-zone-b-tls --from-file=pki/relay-b/relay.crt --from-file=pki/relay-b/relay.key --from-file=pki/relay-b/ca.crt
k create secret generic stit-connector-tls --from-file=pki/connector/connector.crt --from-file=pki/connector/connector.key --from-file=pki/connector/ca.crt
k create secret generic stit-gateway-identity --from-file=pki/gateway/gateway.crt --from-file=pki/gateway/gateway.key --from-file=pki/gateway/ca.crt --from-file=web-ca.crt
k create secret tls stit-gateway-tls --cert=public.crt --key=public.key
k create secret generic stit-gateway-env --from-env-file=gateway.env
k create secret generic stit-broker-orders-identity --from-file=pki/broker/broker.crt --from-file=pki/broker/broker.key --from-file=pki/broker/ca.crt
k create secret generic stit-broker-orders-env --from-env-file=broker.env
k create secret generic stit-broker-orders-migrate-env --from-env-file=broker-migrate.env

say "placeholders (README step 5)"
cp -r "$root/deploy/k8s" k8s
pods=$(kubectl get nodes -o jsonpath='{.items[0].spec.podCIDR}' | cut -d. -f1-2).0.0/16
sed -i -E "s#cidr: .*( +\# REPLACE.*)#cidr: $pods\1#" k8s/networkpolicies.yaml
sed -i "s/REPLACE-zone-a/check-a/; s/REPLACE-zone-b/check-b/" k8s/relay.yaml
sed -i 's#issuer: https://login.example.com/realms/workshop#issuer: https://keycloak.idp.svc/realms/workshop\n    ca: /etc/stit/tls/web-ca.crt\n    defaultRisk: low#' k8s/config/control.yaml
sed -i 's#issuer: https://login.example.com/realms/shop#issuer: https://keycloak.idp.svc/realms/workshop\n    ca: /etc/stit/identity/web-ca.crt#' k8s/config/gateway.yaml
kubectl apply -f k8s/networkpolicies.yaml

say "migrations (README step 4), then a server-side dry run and the real thing"
k create configmap stit-control-config --from-file=k8s/config/control.yaml --dry-run=client -o yaml | kubectl apply -f -
k apply -f k8s/migrate-job.yaml
k wait --for=condition=complete job/stit-control-migrate --timeout=120s
k create configmap stit-broker-orders-config --from-file=k8s/config/broker-orders.yaml --dry-run=client -o yaml | kubectl apply -f -
k apply -f k8s/migrate-job-broker.yaml
k wait --for=condition=complete job/stit-broker-orders-migrate --timeout=120s
psql <<'SQL'
CREATE ROLE stit_control LOGIN PASSWORD 'control'; GRANT stit_app TO stit_control;
CREATE ROLE stit_orders LOGIN PASSWORD 'orders'; GRANT stit_app TO stit_orders;
SQL
kubectl apply -k k8s --dry-run=server > /dev/null
kubectl apply -k k8s
for d in stit-signer stit-relay-zone-a stit-relay-zone-b stit-control stit-connector; do k rollout status deploy/$d --timeout=180s; done

say "sign in with Keycloak, then propose, approve, release"
printf '127.0.0.1 control.example.com keycloak.idp.svc relay-a.example.com\n127.0.0.2 relay-b.example.com\n' | sudo tee -a /etc/hosts > /dev/null
forward() { ( while true; do kubectl "$@" > /dev/null 2>&1 || true; sleep 1; done ) & pids+=($!); }
forward -n stit port-forward svc/stit-control-api 8443:443
sudo sysctl -q -w net.ipv4.ip_unprivileged_port_start=443
forward -n idp port-forward svc/keycloak 443:443
forward -n stit port-forward --address 127.0.0.1 deploy/stit-relay-zone-a 7443:7443
forward -n stit port-forward --address 127.0.0.2 deploy/stit-relay-zone-b 7443:7443
sudo cp web-ca.crt /usr/local/share/ca-certificates/stit-check.crt && sudo update-ca-certificates > /dev/null
eventually "Keycloak answers" curl -fsS https://keycloak.idp.svc/realms/workshop/.well-known/openid-configuration
eventually "the control plane answers" curl -sS https://control.example.com:8443/healthz
# `stit login` waits for a browser; curl is the browser here.
signin() {
  local u=$1 url form
  rm -f "jar-$u" "login-$u.log"
  as "$u" login --control https://control.example.com:8443 --trust keys/trust.json \
    --issuer https://keycloak.idp.svc/realms/workshop --client-id stit --redirect-port 18999 --timeout 60s > "login-$u.log" 2>&1 &
  local waiting=$!
  for _ in $(seq 50); do url=$(grep -o 'https://keycloak[^ ]*' "login-$u.log" | head -1 || true); [ -n "$url" ] && break; sleep 0.2; done
  form=$(curl -fsSL -c "jar-$u" -b "jar-$u" "$url" | grep -o 'action="[^"]*"' | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g' || true)
  [ -n "$form" ] || { cat "login-$u.log"; echo "no sign-in form"; return 1; }
  curl -sSL -o /dev/null -c "jar-$u" -b "jar-$u" --data-urlencode "username=$u" --data-urlencode password=check "$form"
  wait $waiting || { cat "login-$u.log"; return 1; }
  tail -n 4 "login-$u.log"
}
for u in olga vera oto mila; do signin $u; done
as oto whoami
as vera device register --name vera-laptop
mkdir policy
for f in "$root"/examples/workshop/target/*.yaml; do sed 's|destination: 10\.0\.4\.12:5432|destination: echo.site.svc:5432|' "$f" > policy/"$(basename "$f")"; done
as olga policy propose --summary "Workshop example" policy
as vera approve policy 1 --yes
as oto instances list --wait 3
as oto policy release 1 --wait 120s
k rollout status deploy/stit-gateway-1 --timeout=120s
k rollout status deploy/stit-broker-orders-1 --timeout=120s

say "a session through the relays to the private service, and its end"
as mila device register --name mila-laptop
as mila connect orders-db -L 15432 --purpose maintenance > connect.log 2>&1 &
pids+=($!)
echoed() { [ "$(printf 'hello through stit\n' | timeout 5 nc -w 2 127.0.0.1 15432)" = "hello through stit" ]; }
eventually "the echo from the private service" echoed || { cat connect.log; exit 1; }
session=$(as oto sessions list --json | jq -r '[.sessions[] | select(.revokedAt == null)][0].id')
as oto revoke session "$session" --reason check --wait 20s
if echoed; then echo "the port still works after the session was revoked"; exit 1; fi
as oto audit verify

say "the control plane restarts while the identity provider is down"
kubectl -n idp scale deploy/keycloak --replicas=0
kubectl -n idp wait --for=delete pod -l app=keycloak --timeout=60s
k rollout restart deploy/stit-control
k rollout status deploy/stit-control --timeout=120s
# The forwarders still hold the pods that are gone; their loops start new ones.
again() { pkill -f "port-forward svc/$1" || true; }
again stit-control-api
refused() { (as oto instances list 2>&1 || true) | tee refused.log | grep "identity provider"; }
eventually "a sign-in refused for the right reason" refused || { cat refused.log; exit 1; }
cat refused.log
# Instances need no identity provider: they go on synchronising.
sleep 5
if k logs deploy/stit-connector --since=4s | grep "sync failed"; then echo "the connector lost the control plane"; exit 1; fi
kubectl -n idp scale deploy/keycloak --replicas=1
kubectl -n idp rollout status deploy/keycloak --timeout=180s
again keycloak
back() { signin oto > /dev/null && as oto instances list; }
eventually "sign-in works again" back
as oto instances list

say "network policies"
# A pod that looks like nothing in particular must not reach the signer, and
# the signer must reach nothing. A pod with the control plane's label can: so
# the refusals above come from the policy and not from a broken service.
try() { # name label host port
  kubectl -n stit run "$1" --rm -i --restart=Never --quiet --image=registry.example/stit/stit:0.1.0 --labels="$2" \
    --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":10001,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"'"$1"'","image":"registry.example/stit/stit:0.1.0","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},"command":["bash","-c","sleep 3; timeout 5 bash -c \"</dev/tcp/'"$3/$4"'\" && echo open || echo closed"]}]}}'
}
ip() { k get pod -l app.kubernetes.io/name="$1" -o jsonpath='{.items[0].status.podIP}'; }
signer=$(ip stit-signer); pg=$(kubectl -n db get pod -l app=postgres -o jsonpath='{.items[0].status.podIP}')
[ "$(try as-control app.kubernetes.io/name=stit-control "$signer" 7445)" = open ] || { echo "control cannot reach the signer"; exit 1; }
[ "$(try stranger app=stranger "$signer" 7445)" = closed ] || { echo "a stranger reaches the signer"; exit 1; }
[ "$(try as-signer app.kubernetes.io/name=stit-signer "$pg" 5432)" = closed ] || { echo "the signer reaches the database"; exit 1; }
[ "$(try as-gateway app.kubernetes.io/name=stit-gateway "$pg" 5432)" = closed ] || { echo "the gateway reaches the database"; exit 1; }
k get pods -o wide
echo "deploy/k8s works on a cluster"

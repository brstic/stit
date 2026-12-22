#!/usr/bin/env bash
# A certificate per workload in Kubernetes, on a real cluster (kind, 1.37): a
# pod starts with the certificate of its workload, STIT's egress proxy knows
# it by that, a namespace that is not the signer's gets none, and after a
# revocation the old pod is refused while a new one starts clean.
# The signer runs in the cluster, from deploy/k8s/podsigner and with the
# network policies of deploy/k8s; the control plane and the proxy run on this
# machine.
# Creates and deletes a kind cluster named stit-podcert. Needs docker, kind
# 0.33 or newer, kubectl and python3; BIN is a directory with the STIT
# programs, CONNECTOR the path of stit-connector.
set -euo pipefail
cd "$(dirname "$0")/.."
bin=$(cd "${BIN:?directory of the STIT programs}" && pwd)
node_image=${NODE_IMAGE:-kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5}
work=$(mktemp -d)
d=$work/stack
pids=()
finish() {
  local code=$?
  if [ $code != 0 ]; then
    kubectl get pods -A || true
    kubectl -n shop get podcertificaterequests -o yaml | tail -40 || true
    kubectl -n stit describe pods | tail -15 || true
    kubectl -n stit logs deployment/stit-podsigner --tail 15 || true
    for f in "$work"/*.log; do echo "-- $f"; tail -n 5 "$f"; done
  fi
  for p in "${pids[@]}"; do kill "$p" 2> /dev/null || true; done
  wait 2> /dev/null || true
  kind delete cluster --name stit-podcert > /dev/null 2>&1 || true
  exit $code
}
trap finish EXIT
say() { echo; echo "== $*"; }
no() { echo "BAD  $*"; exit 1; }

say "a control plane, and a cluster"
STIT_DEV_BIN=$bin STIT_CONNECTOR_BIN=${CONNECTOR:?path of stit-connector} STIT_DEV_DIR=$d STIT_DEV_API_PORT=18443 STIT_DEV_PORT_BASE=17600 \
  scripts/dev-stack.sh --bootstrap > "$work/stack.log" 2>&1 & pids+=($!)
kind create cluster --name stit-podcert --image "$node_image" --wait 120s
docker pull -q python:3.13-alpine
image=$(docker inspect -f '{{index .RepoDigests 0}}' python:3.13-alpine)
for _ in $(seq 120); do if grep -q "development stack is running" "$work/stack.log"; then break; fi; sleep 1; done
grep -q "development stack is running" "$work/stack.log" || no "the control plane did not start"
as() { local user=$1; shift; "$bin/stit" "$@" --home "$d/users/$user"; }

say "the image in the policy, and the objects of the namespace"
awk -v d="${image##*@}" '/name: shop-web}/ {w = 1} w && /imageDigest:/ {sub(/sha256:[0-9a-f]+/, d); w = 0} {print}' \
  examples/workshop/target/10-workloads.yaml > "$d/policy/10-workloads.yaml"
as olga policy propose --summary "the image of the cluster" "$d/policy" > /dev/null
as vera approve policy 2 --yes > /dev/null
as oto policy release 2 --wait 60s
kubectl create namespace shop
kubectl create namespace stit
kubectl create namespace elsewhere
"$bin/stit" policy kubernetes --tenant workshop --namespace shop "$d/policy" | kubectl apply -f - > /dev/null
# The proxy stands outside the cluster here, where the policy names nothing.
kubectl -n shop delete networkpolicy --all > /dev/null
kubectl apply -f deploy/k8s/podsigner/rbac.yaml > /dev/null

say "a CA for the workloads alone, the signer and the proxy"
"$bin/stit" ca init --dir "$work/wca" --trust-domain stit.test --workloads workshop/production > /dev/null
if "$bin/stit" ca issue --ca-dir "$work/wca" --out "$work/no" --role control > /dev/null 2>&1; then no "the workload CA issues a control plane"; fi
host=$(docker network inspect kind | python3 -c 'import json, sys; print(next(c["Gateway"] for c in json.load(sys.stdin)[0]["IPAM"]["Config"] if "." in c.get("Gateway", "")))')
for n in podsigner egress; do "$bin/stit" ca issue --ca-dir "$d/pki/ca" --out "$work/$n" --file "$n" --role gateway --name $n-1 --tenant workshop --env production --host "$host" > /dev/null; done
cat "$work/wca/ca.crt" >> "$work/egress/ca.crt"
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$work/k8s-ca.crt"
kubectl -n stit create token stit-podsigner --duration 1h > "$work/token" # for the refusal below only
point() { cat <<YAML
trustDomain: stit.test
tenant: workshop
environment: production
name: $1-1
identity: {cert: $work/$1/$1.crt, key: $work/$1/$1.key, ca: $work/$1/ca.crt}
control: {url: "https://127.0.0.1:17601"}
trust: $d/keys/trust.json
stateDir: $work/state-$1
syncWaitSeconds: 5
YAML
}
signer_config() { # certificate and key of the CA
  point podsigner
  echo "workloadCA: {cert: $1, key: $2}"
  echo "namespaces: [shop]"
  echo "kubernetes: {url: \"$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')\", ca: $work/k8s-ca.crt, tokenFile: $work/token}"
}
signer_config "$d/pki/ca/ca.crt" "$d/pki/ca/ca.key" > "$work/wrong.yaml"
if timeout 10 "$bin/stit-podsigner" --config "$work/wrong.yaml" > "$work/wrong.out" 2>&1; then no "the signer takes the CA of the whole trust domain"; fi
grep -q "not a CA for the workloads" "$work/wrong.out" || no "$(cat "$work/wrong.out")"
echo "ok   the signer refuses the CA of the whole trust domain"
# The control plane listens on loopback; the cluster reaches it through this.
python3 -c 'import socket, socketserver, sys, threading
class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        up = socket.create_connection(("127.0.0.1", 17601))
        def copy(a, b):
            try:
                while data := a.recv(65536): b.sendall(data)
                b.shutdown(socket.SHUT_WR)
            except OSError: pass
        t = threading.Thread(target=copy, args=(up, self.request), daemon=True); t.start()
        copy(self.request, up); t.join()
class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True; daemon_threads = True
Server((sys.argv[1], 9443), Forward).serve_forever()' "$host" > "$work/forward.log" 2>&1 & pids+=($!)
mkdir "$work/image" && cp "$bin/stit-podsigner" "$work/image/"
printf 'FROM scratch\nENV PATH=/usr/local/bin\nCOPY stit-podsigner /usr/local/bin/\n' > "$work/image/Dockerfile"
docker build -q -t stit/stit:check "$work/image" > /dev/null
kind load docker-image stit/stit:check --name stit-podcert > /dev/null 2>&1
sed -e "s|https://control.example.internal:9443|https://$host:9443|; s|^trustDomain:.*|trustDomain: stit.test|" \
  -e 's|^trust: .*|trust: /etc/stit/trust/trust.json|; s|127.0.0.1:9190|0.0.0.0:8081|' deploy/config/podsigner.yaml > "$work/podsigner.yaml"
kubectl -n stit create secret generic stit-podsigner-identity --from-file="$work/podsigner"
kubectl -n stit create secret generic stit-podsigner-workload-ca --from-file="$work/wca"
kubectl -n stit create configmap stit-podsigner-config --from-file="$work/podsigner.yaml"
kubectl -n stit create configmap stit-trust --from-file="$d/keys/trust.json"
# Everything closed in the namespace, names resolved, and the signer's own
# rules with the addresses of this place. The control plane is no pod here.
node=$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
awk '/^# 3\./ {exit} {print}' deploy/k8s/networkpolicies.yaml | kubectl apply -f -
python3 - "$host" "$node" deploy/k8s/podsigner/deployment.yaml > "$work/deployment.yaml" <<'PY'
import sys
host, node, path = sys.argv[1:]
text = open(path).read()
pod = "        - podSelector:\n            matchLabels: {app.kubernetes.io/name: stit-control}\n"
for old, new in ((pod, "        - ipBlock: {cidr: %s/32}\n" % host), ("192.0.2.10/32", node + "/32"), ("image: stit/stit", "image: stit/stit:check")):
    assert text.count(old) == 1, old
    text = text.replace(old, new)
print(text)
PY
kubectl apply -f "$work/deployment.yaml"
{ point egress; echo "listen: 0.0.0.0:17690"; } > "$work/egress.yaml"
"$bin/stit-egress" --config "$work/egress.yaml" > "$work/egress.log" 2>&1 & pids+=($!)

say "a pod of the workload"
cat > "$work/ask.py" <<'PY'
# One request through the proxy with the certificate from the volume; prints
# the proxy's verdict.
import socket, ssl, sys
c = ssl.create_default_context(cafile="/ask/ca.crt")
c.check_hostname = False
if len(sys.argv) < 3: c.load_cert_chain("/identity/bundle.pem")
try:
    s = c.wrap_socket(socket.create_connection((sys.argv[1], 17690), 5))
    s.sendall(b"GET http://exfil.example/ HTTP/1.1\r\nHost: exfil.example\r\nConnection: close\r\n\r\n")
    head = s.makefile("rb").read().decode("latin-1").split("\r\n\r\n")[0]
    print(next((l.split(": ")[1] for l in head.split("\r\n") if l.lower().startswith("stit-reason")), head.split("\r\n")[0]))
except (ssl.SSLError, ConnectionError) as e: print("no connection")
PY
for ns in shop elsewhere; do kubectl -n $ns create configmap ask --from-file=ask.py="$work/ask.py" --from-file=ca.crt="$d/pki/ca/ca.crt" > /dev/null; done
kubectl -n elsewhere create serviceaccount shop-web > /dev/null
pod() { # namespace
  cat <<YAML
apiVersion: v1
kind: Pod
metadata: {name: shop, namespace: $1, labels: {stit.io/workload: shop-web}}
spec:
  serviceAccountName: shop-web
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 1
  securityContext: {runAsUser: 2001, runAsGroup: 2001, runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: "$image"
      command: [sleep, "3600"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      resources: {limits: {memory: 256Mi, cpu: "1"}}
      volumeMounts: [{name: identity, mountPath: /identity, readOnly: true}, {name: ask, mountPath: /ask, readOnly: true}]
  volumes:
    - {name: ask, configMap: {name: ask}}
    - name: identity
      projected:
        sources: [{podCertificate: {signerName: ${2:-stit.io/workload}, keyType: ECDSAP256, credentialBundlePath: bundle.pem}}]
YAML
}
refused=no
kubectl -n stit rollout status deployment/stit-podsigner --timeout 90s
for _ in $(seq 30); do
  answer=$(pod shop other.example/signer | kubectl apply --dry-run=server -f - 2>&1 || true)
  if grep -q "must be from stit-podsigner" <<< "$answer"; then refused=yes; break; fi
  sleep 1
done
[ $refused = yes ] || no "a certificate of another signer is not refused: $answer"
echo "ok   a pod with a certificate of another signer is refused"
pod shop | kubectl apply -f - > /dev/null
pod elsewhere | kubectl apply -f - > /dev/null
kubectl -n shop wait --for=condition=Ready pod/shop --timeout 90s
kubectl -n shop exec shop -- cat /identity/bundle.pem | sed -n '/BEGIN CERT/,$p' > "$work/pod.crt"
openssl x509 -in "$work/pod.crt" -noout -ext subjectAltName | grep -q "URI:spiffe://stit.test/tenant/workshop/env/production/workload/shop-web" || no "another identity"
echo "ok   the pod holds spiffe://stit.test/tenant/workshop/env/production/workload/shop-web"
ask() { kubectl -n shop exec shop -- python3 /ask/ask.py "$host" "$@"; }
expect() { [ "$1" = "$2" ] || no "$3: $1, want $2"; echo "ok   $3: $1"; }
for _ in $(seq 30); do if [ "$(ask)" = egress_not_allowed ]; then break; fi; sleep 1; done
expect "$(ask)" egress_not_allowed "the proxy knows the workload and applies its rules"
expect "$(ask anonymous)" "no connection" "without the certificate"
[ "$(kubectl -n elsewhere get pod shop -o jsonpath='{.status.phase}')" = Pending ] || no "a pod elsewhere got the identity"
echo "ok   the same account name in another namespace gets none"

say "the workload is revoked"
as oto revoke workload --reason "drill" --wait 30s shop-web
expect "$(ask)" workload_revoked "the pod that was there"
kubectl -n shop delete pod shop --wait > /dev/null
sleep 1
pod shop | kubectl apply -f - > /dev/null
kubectl -n shop wait --for=condition=Ready pod/shop --timeout 90s
expect "$(ask)" egress_not_allowed "a new pod"
echo
echo "all checks passed"

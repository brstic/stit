#!/usr/bin/env bash
# What `stit policy kubernetes` writes for the workloads of a namespace, on a
# real cluster (kind) whose network enforces it: a declared pod starts, the
# gateway reaches it on its declared port, it reaches its named destination,
# and nothing else passes in either direction.
# Creates and deletes a kind cluster named stit-workload. Needs docker, kind,
# kubectl; STIT is the path of the stit program.
set -euo pipefail
cd "$(dirname "$0")/.."
stit=${STIT:?path of the stit program}
work=$(mktemp -d)
finish() {
  local code=$?
  [ $code = 0 ] || { kubectl get pods -A -o wide; kubectl -n shop get events; } || true
  [ -n "${KEEP:-}" ] || kind delete cluster --name stit-workload > /dev/null 2>&1 || true
  exit $code
}
trap finish EXIT
say() { echo; echo "== $*"; }
# Two nodes: a NetworkPolicy never holds between a pod and the node it runs on.
printf 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnodes: [{role: control-plane}, {role: worker}]\n' > "$work/kind.yaml"
kind create cluster --name stit-workload --config "$work/kind.yaml" --wait 120s
docker pull -q python:3.13-alpine
image=$(docker inspect -f '{{index .RepoDigests 0}}' python:3.13-alpine)
echo "$image"

say "a destination the policy names and one it does not, outside the namespace"
kubectl create namespace elsewhere
kubectl create namespace stit
kubectl create namespace shop
until kubectl -n elsewhere get serviceaccount default > /dev/null 2>&1 && kubectl -n stit get serviceaccount default > /dev/null 2>&1; do sleep 1; done
pod() { # namespace name label port
  cat <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1, labels: {$3}}
spec:
  containers:
    - {name: app, image: "$image", command: [python3, -m, http.server, "$4"]}
---
YAML
}
{ pod elsewhere named "app: named" 8443; pod elsewhere unnamed "app: unnamed" 8443
  pod elsewhere imposter "app.kubernetes.io/name: stit-gateway" 8000; pod stit gateway "app.kubernetes.io/name: stit-gateway" 8000; pod stit other "app: other" 8000; } | kubectl apply -f -
kubectl wait --for=condition=Ready pod --all -n elsewhere --timeout 120s
kubectl wait --for=condition=Ready pod --all -n stit --timeout 120s
ip() { kubectl -n "$1" get pod "$2" -o jsonpath='{.status.podIP}'; }
named=$(ip elsewhere named) unnamed=$(ip elsewhere unnamed)

say "the generated objects"
cp -r examples/workshop/target "$work/policy"
awk -v d="${image##*@}" '/name: shop-web}/ {w = 1} w && /imageDigest:/ {sub(/sha256:[0-9a-f]+/, d); w = 0} {print}' examples/workshop/target/10-workloads.yaml > "$work/policy/10-workloads.yaml"
sed -i "s/10\.0\.5\.10:8443/$named:8443/" "$work"/policy/*.yaml
"$stit" policy kubernetes --tenant workshop --namespace shop --ingress-from stit/stit-gateway "$work/policy" > "$work/objects.yaml"
grep -q "$named/32" "$work/objects.yaml"
kubectl apply -f "$work/objects.yaml"
cat > "$work/pod.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata: {name: shop, namespace: shop, labels: {stit.io/workload: shop-web}}
spec:
  serviceAccountName: shop-web
  automountServiceAccountToken: false
  securityContext: {runAsUser: 2001, runAsGroup: 2001, runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: "$image"
      command: [sh, -c, "python3 -m http.server 9000 -d /var/empty & exec python3 -m http.server 9001 -d /var/empty"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      resources: {limits: {memory: 256Mi, cpu: "1"}}
YAML
refused=no
for _ in $(seq 30); do
  if grep -q "must name a workload" <<< "$(kubectl run probe -n shop --image="$image" --dry-run=server 2>&1 || true)"; then refused=yes; break; fi
  sleep 1
done
[ $refused = yes ] || { echo "an undeclared pod is not refused"; exit 1; }
echo "an undeclared pod is refused"
kubectl apply -f "$work/pod.yaml"
kubectl -n shop wait --for=condition=Ready pod/shop --timeout 120s
sleep 3
shop=$(ip shop shop)

say "who reaches whom"
bad=0
try() { # yes|no namespace pod address port what
  local got=no
  if kubectl -n "$2" exec "$3" -- python3 -c "import socket; socket.create_connection(('$4', $5), 3).close()" > /dev/null 2>&1; then got=yes; fi
  if [ "$got" = "$1" ]; then echo "ok   $6: $got"; else echo "BAD  $6: $got, want $1"; bad=1; fi
}
# Without these the refusals below would prove nothing.
try yes elsewhere imposter "$named" 8443 "another namespace to the named destination"
try yes elsewhere imposter "$unnamed" 8443 "another namespace to the unnamed one"
try yes shop shop "$named" 8443 "the workload to its named destination"
try no shop shop "$unnamed" 8443 "the workload to one the policy does not name"
try no shop shop "$(kubectl get service kubernetes -o jsonpath='{.spec.clusterIP}')" 443 "the workload to the API server"
node() { kubectl get node "$1" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}'; }
try yes elsewhere imposter "$(node stit-workload-control-plane)" 6443 "another namespace to the control plane node"
try no shop shop "$(node stit-workload-control-plane)" 6443 "the workload to the control plane node"
if kubectl -n shop exec shop -- python3 -c "import socket; socket.create_connection(('$(node stit-workload-worker)', 10250), 3)" > /dev/null 2>&1; then
  echo "note the workload reaches the node it runs on; Kubernetes exempts that from every NetworkPolicy"
fi
try yes stit gateway "$shop" 9000 "the gateway to the declared port"
try no stit gateway "$shop" 9001 "the gateway to another port"
try no stit other "$shop" 9000 "another pod of STIT's namespace"
try no elsewhere imposter "$shop" 9000 "a pod elsewhere that calls itself the gateway"
if kubectl -n shop exec shop -- python3 -c "import socket; socket.getaddrinfo('kubernetes.default.svc.cluster.local', 443)" > /dev/null; then echo "ok   names are resolved"; else echo "BAD  no DNS"; bad=1; fi
if kubectl -n shop exec shop -- ls /var/run/secrets/kubernetes.io 2> /dev/null; then echo "BAD  a token is in the pod"; bad=1; else echo "ok   no token in the pod"; fi
exit $bad

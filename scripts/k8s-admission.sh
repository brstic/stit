#!/usr/bin/env bash
# Asks a real API server which pods it takes under the objects that
# `stit policy kubernetes` writes. No nodes and no containers are involved:
# etcd, kube-apiserver and kubectl from the directory KUBEBUILDER_ASSETS
# (controller-tools "envtest" archive) are enough.
#
#   STIT=./stit KUBEBUILDER_ASSETS=DIR scripts/k8s-admission.sh
set -euo pipefail
cd "$(dirname "$0")/.."
stit=${STIT:?}; bin=${KUBEBUILDER_ASSETS:?}
work=$(mktemp -d)
pids=()
# Nothing here is worth an orderly shutdown, which the API server cannot
# finish once etcd is gone.
stop() { [ ${#pids[@]} = 0 ] || kill -9 "${pids[@]}" 2> /dev/null || true; wait 2> /dev/null || true; }
trap stop EXIT
port=${PORT:-16443}
"$bin/etcd" --data-dir "$work/etcd" --listen-client-urls "http://127.0.0.1:$((port + 1))" --advertise-client-urls "http://127.0.0.1:$((port + 1))" \
  --listen-peer-urls "http://127.0.0.1:$((port + 2))" --initial-advertise-peer-urls "http://127.0.0.1:$((port + 2))" --initial-cluster "default=http://127.0.0.1:$((port + 2))" > "$work/etcd.log" 2>&1 &
pids+=($!)
openssl genrsa -out "$work/sa.key" 2048 2> /dev/null
token=$(openssl rand -hex 16)
echo "$token,admin,admin,system:masters" > "$work/tokens"
"$bin/kube-apiserver" --etcd-servers "http://127.0.0.1:$((port + 1))" --secure-port "$port" --bind-address 127.0.0.1 --cert-dir "$work/certs" \
  --service-account-issuer https://check.invalid --service-account-key-file "$work/sa.key" --service-account-signing-key-file "$work/sa.key" \
  --service-cluster-ip-range 10.96.0.0/24 --token-auth-file "$work/tokens" --authorization-mode RBAC > "$work/api.log" 2>&1 &
pids+=($!)
k() { KUBECONFIG=/dev/null "$bin/kubectl" --server "https://127.0.0.1:$port" --insecure-skip-tls-verify --token "$token" "$@"; }
ready=no
for _ in $(seq 60); do if k get --raw /readyz > /dev/null 2>&1; then ready=yes; break; fi; sleep 1; done
[ $ready = yes ] || { tail -20 "$work/api.log"; exit 1; }
k version | grep Server

k create namespace shop > /dev/null
k create namespace elsewhere > /dev/null
# No controllers run here, so nobody else makes the default accounts.
k create serviceaccount default -n shop > /dev/null
k create serviceaccount default -n elsewhere > /dev/null
"$stit" policy kubernetes --tenant workshop --namespace shop --ingress-from stit/stit-gateway examples/workshop/target > "$work/objects.yaml"
k apply -f "$work/objects.yaml"

image=registry.example/shop@$(awk '/name: shop-web}/ {w = 1} w && /imageDigest:/ {print $2; exit}' examples/workshop/target/10-workloads.yaml)
cat > "$work/pod.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata: {name: good, namespace: shop, labels: {stit.io/workload: shop-web}}
spec:
  serviceAccountName: shop-web
  automountServiceAccountToken: false
  securityContext: {runAsUser: 2001, runAsGroup: 2001, runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $image
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      resources: {limits: {memory: 512Mi, cpu: "2"}}
YAML
# The API server needs a moment before a new policy is in force.
in_force=no
for _ in $(seq 30); do
  if grep -q "must name a workload" <<< "$(k run probe -n shop --image=busybox --dry-run=server 2>&1 || true)"; then in_force=yes; break; fi
  sleep 1
done
[ $in_force = yes ] || { echo "the policy never came into force"; exit 1; }

k create -f "$work/pod.yaml"
bad=0
# refused NAME WORDS PATCH: the good pod with one thing changed.
refused() {
  local out
  k patch --local -f "$work/pod.yaml" --type=json -p "$3" -o yaml | sed 's/name: good$/name: other/' > "$work/changed.yaml"
  cmp -s "$work/changed.yaml" "$work/pod.yaml" && { echo "BAD  $1: nothing changed"; bad=1; return; }
  if out=$(k create -f "$work/changed.yaml" --dry-run=server 2>&1); then echo "BAD  $1: accepted"; bad=1
  elif grep -q -- "$2" <<< "$out"; then echo "ok   $1 refused"
  else echo "BAD  $1: refused for another reason: $out"; bad=1; fi
}
c=/spec/containers/0
sc=$c/securityContext
refused "no label" "must name a workload" '[{"op":"remove","path":"/metadata/labels"}]'
refused "an unknown workload" "must name a workload" '[{"op":"replace","path":"/metadata/labels/stit.io~1workload","value":"miner"}]'
refused "another workload's name" "service account of its workload" '[{"op":"replace","path":"/metadata/labels/stit.io~1workload","value":"orders-api"}]'
refused "another account" "service account of its workload" '[{"op":"replace","path":"/spec/serviceAccountName","value":"orders-api"}]'
refused "a mounted token" "token must not be mounted" '[{"op":"remove","path":"/spec/automountServiceAccountToken"}]'
refused "a projected token" "token must not be mounted" '[{"op":"add","path":"/spec/volumes","value":[{"name":"t","projected":{"sources":[{"serviceAccountToken":{"path":"t"}}]}}]}]'
refused "a certificate of another signer" "must be from stit-podsigner" '[{"op":"add","path":"/spec/volumes","value":[{"name":"t","projected":{"sources":[{"podCertificate":{"signerName":"kubernetes.io/kube-apiserver-client-pod","keyType":"ED25519","credentialBundlePath":"b"}}]}}]}]'
refused "a tag instead of a digest" "approved one, by digest" '[{"op":"replace","path":"'$c'/image","value":"registry.example/shop:latest"}]'
refused "another digest" "approved one, by digest" '[{"op":"replace","path":"'$c'/image","value":"registry.example/shop@sha256:'$(printf '0%.0s' $(seq 64))'"}]'
refused "an init container of another image" "approved one, by digest" '[{"op":"add","path":"/spec/initContainers","value":[{"name":"i","image":"busybox"}]}]'
refused "a second container" "one container per pod" '[{"op":"add","path":"/spec/containers/-","value":{"name":"b","image":"'$image'"}}]'
refused "the host's network" "network, processes or IPC" '[{"op":"add","path":"/spec/hostNetwork","value":true}]'
refused "the host's processes" "network, processes or IPC" '[{"op":"add","path":"/spec/hostPID","value":true}]'
refused "a directory of the node" "directory of the node" '[{"op":"add","path":"/spec/volumes","value":[{"name":"h","hostPath":{"path":"/"}}]}]'
refused "a port of the node" "port of the node" '[{"op":"add","path":"'$c'/ports","value":[{"containerPort":9000,"hostPort":9000}]}]'
refused "root" "own uid and gid" '[{"op":"add","path":"'$sc'/runAsUser","value":0}]'
refused "no account given" "own uid and gid" '[{"op":"remove","path":"/spec/securityContext/runAsUser"}]'
refused "another group" "own uid and gid" '[{"op":"replace","path":"/spec/securityContext/runAsGroup","value":0}]'
refused "an additional group" "additional groups" '[{"op":"add","path":"/spec/securityContext/supplementalGroups","value":[0]}]'
refused "a volume group" "additional groups" '[{"op":"add","path":"/spec/securityContext/fsGroup","value":0}]'
refused "a kernel parameter" "kernel parameters" '[{"op":"add","path":"/spec/securityContext/sysctls","value":[{"name":"net.ipv4.ip_unprivileged_port_start","value":"0"}]}]'
refused "privilege escalation" "allowPrivilegeEscalation" '[{"op":"remove","path":"'$sc'/allowPrivilegeEscalation"}]'
refused "privileged" "privileged" '[{"op":"remove","path":"'$sc'/allowPrivilegeEscalation"},{"op":"add","path":"'$sc'/privileged","value":true}]'
refused "kept capabilities" "capabilities" '[{"op":"remove","path":"'$sc'/capabilities"}]'
refused "an added capability" "capabilities" '[{"op":"add","path":"'$sc'/capabilities/add","value":["NET_RAW"]}]'
refused "a writable root" "read only" '[{"op":"remove","path":"'$sc'/readOnlyRootFilesystem"}]'
refused "no seccomp" "seccomp" '[{"op":"remove","path":"/spec/securityContext/seccompProfile"}]'
refused "seccomp switched off in the container" "seccomp" '[{"op":"add","path":"'$sc'/seccompProfile","value":{"type":"Unconfined"}}]'
refused "AppArmor switched off" "AppArmor" '[{"op":"add","path":"'$sc'/appArmorProfile","value":{"type":"Unconfined"}}]'
refused "no memory limit" "memory limit" '[{"op":"remove","path":"'$c'/resources/limits/memory"}]'
refused "more memory" "memory limit" '[{"op":"replace","path":"'$c'/resources/limits/memory","value":"513Mi"}]'
refused "more CPU" "CPU limit" '[{"op":"replace","path":"'$c'/resources/limits/cpu","value":"2001m"}]'
refused "no security context at all" "own uid and gid" '[{"op":"remove","path":"/spec/securityContext"},{"op":"remove","path":"'$sc'"}]'

# A pod that got in cannot be changed into another one.
expect() { if grep -q -- "$2" <<< "$3"; then echo "ok   $1 refused"; else echo "BAD  $1: $3"; bad=1; fi; }
expect "a new image in a running pod" "approved one, by digest" "$(k set image -n shop pod/good app=busybox 2>&1 || true)"
expect "a new label on a running pod" "must name a workload" "$(k label -n shop pod/good stit.io/workload- 2>&1 || true)"
expect "a debug container" "attached later" "$(k debug -n shop good --image=busybox -- sh 2>&1 || true)"
# And the policy ends at the namespace.
if k run free -n elsewhere --image=busybox --dry-run=server > /dev/null 2>&1; then echo "ok   another namespace is not touched"
else k run free -n elsewhere --image=busybox --dry-run=server || true; echo "BAD  another namespace"; bad=1; fi
[ $bad = 0 ] || exit 1
echo "the API server takes the declared workloads and nothing else"

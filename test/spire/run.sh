#!/usr/bin/env bash
# Starts a SPIRE server and agent in Docker, registers STIT identities for the
# calling user, fetches the X.509-SVIDs through the Workload API into $1 and
# leaves the containers running (stop them with: docker rm -f stit-spire-server stit-spire-agent).
set -euo pipefail
out=${1:?output directory}
here=$(cd "$(dirname "$0")" && pwd)
img=${STIT_SPIRE_VERSION:-1.11.2}
mkdir -p "$out" /tmp/stit-spire-sockets
chmod 777 /tmp/stit-spire-sockets
docker run -d --name stit-spire-server --network host -v "$here/server.conf:/etc/spire/server.conf:ro" \
  ghcr.io/spiffe/spire-server:$img -config /etc/spire/server.conf >/dev/null
srv() { docker exec stit-spire-server /opt/spire/bin/spire-server "$@"; }
for i in $(seq 1 60); do srv healthcheck >/dev/null 2>&1 && break; sleep 1; done
token=$(srv token generate -spiffeID spiffe://stit.test/host | awk '{print $2}')
uid=$(id -u)
reg() { srv entry create -parentID spiffe://stit.test/host -spiffeID "$1" -selector "unix:uid:$uid" -x509SVIDTTL 3600 >/dev/null; }
reg spiffe://stit.test/control
reg spiffe://stit.test/tenant/workshop/env/production/workload/shop-web
reg spiffe://stit.test/payments/legacy-batch
docker run -d --name stit-spire-agent --network host --pid host -v "$here/agent.conf:/etc/spire/agent.conf:ro" \
  -v /tmp/stit-spire-sockets:/run/spire/sockets ghcr.io/spiffe/spire-agent:$img \
  -config /etc/spire/agent.conf -joinToken "$token" >/dev/null
for i in $(seq 1 60); do
  # The caller of the Workload API is this user's process: the unix
  # attestor sees it through the shared pid namespace.
  if docker run --rm --pid host --network host --user "$uid" -v /tmp/stit-spire-sockets:/run/spire/sockets -v "$out:/out" \
      --entrypoint /opt/spire/bin/spire-agent ghcr.io/spiffe/spire-agent:$img \
      api fetch x509 -socketPath /run/spire/sockets/api.sock -write /out >/dev/null 2>&1 \
      && [ "$(ls "$out"/svid.*.pem 2>/dev/null | wc -l)" -ge 3 ]; then
    ls "$out"
    exit 0
  fi
  sleep 2
done
echo "no SVIDs from the workload API" >&2
docker logs stit-spire-agent >&2 || true
exit 1

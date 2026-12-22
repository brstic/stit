#!/usr/bin/env bash
# deploy/README.md, step by step, with the images built from the Dockerfiles.
# Starts and deletes the evaluation stack, volumes included.
set -euo pipefail
cd "$(dirname "$0")/../deploy"
[ -e .env ] && { echo "deploy/.env exists: is a stack in use here?"; exit 2; }
echo "POSTGRES_PASSWORD=$(openssl rand -hex 16)" > .env
trust=/var/lib/stit/users/trust.json
finish() {
  local code=$?
  if [ $code -ne 0 ]; then docker compose ps -a; docker compose logs --tail 40; fi
  docker compose down -v --timeout 5 > /dev/null 2>&1 || true
  rm -f .env stit-eval-ca.crt
  exit $code
}
trap finish EXIT

as() { local u=$1; shift; docker compose exec -T -e STIT_HOME=/var/lib/stit/users/"$u" cli stit "$@"; }
eventually() { local what=$1; shift; for _ in $(seq 60); do if "$@" > /dev/null 2>&1; then return 0; fi; sleep 1; done; echo "did not happen: $what"; return 1; }

docker compose up -d --build --wait --wait-timeout 180 \
  postgres control cli signer relay-a relay-b connector gateway shop-web private-echo broker

for u in olga vera oto mila; do
  as "$u" login --control https://127.0.0.1:8443 --trust $trust --user "$u"
done
docker compose exec -T cli sh -c '
  mkdir -p /var/lib/stit/users/policy &&
  for f in /usr/share/stit/examples/workshop/target/*.yaml; do
    sed "s|destination: 10\.0\.4\.12:5432|destination: private-echo:7007|" "$f" \
      > /var/lib/stit/users/policy/$(basename "$f")
  done'
as vera device register --name vera-laptop
as olga policy validate /var/lib/stit/users/policy
as olga policy propose --summary "Workshop example" /var/lib/stit/users/policy
as vera approve policy 1 --yes
as oto instances list --wait 3
as oto policy release 1 --wait 90s

as mila device register --name mila-laptop
docker compose exec -T -d -e STIT_HOME=/var/lib/stit/users/mila cli \
  stit connect orders-db -L 0.0.0.0:15432 --purpose maintenance
echoed() { [ "$(printf 'hello through stit\n' | timeout 5 nc -w 2 127.0.0.1 15432)" = "hello through stit" ]; }
eventually "the echo through both sides" echoed

session=$(as oto sessions list --json | jq -r '.sessions[] | select(.revokedAt == null) | .id' | head -1)
as oto revoke session "$session" --reason "walk-through" --wait 20s
if echoed; then echo "the port still works after the session was revoked"; exit 1; fi

docker compose cp cli:/var/lib/stit/users/ca.crt ./stit-eval-ca.crt
page() { curl -fsS --cacert ./stit-eval-ca.crt --resolve shop.workshop.example:8443:127.0.0.1 https://shop.workshop.example:8443/; }
eventually "a page through the gateway" page
as oto audit verify
echo "the walk-through works"

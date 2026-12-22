# Operating STIT

What to watch, and what to do when something is wrong. Losing the database is
in [recovery.md](recovery.md), new versions in [updates.md](updates.md), and what
each component does by itself in [failure-matrix.md](failure-matrix.md).

Before going live, write down who is on call, who holds the roles `operator`,
`security-reviewer` and `break-glass` (nobody should hold the first two alone),
who can reach the hosts when STIT is down, and where the keys are.

## What to watch

| Signal | Where | What it means |
|---|---|---|
| health other than `healthy` | `stit instances list`, console | see the table below |
| `release.halt` | audit trail | a release stopped itself; the reason says why |
| `breakglass` | outbox webhook | somebody took emergency access; ask them now |
| `anomaly.finding` | audit trail, console | an identity or process was restricted |
| `audit.gap`, `bundle.foreign`, `instance.regressed` | audit trail | treat as an incident until explained |
| "audit export failed" | control plane log | the SIEM does not take the trail; nothing is lost, but the database grows |
| "audit checkpoint failed" | control plane log | the trail is no longer anchored outside the database |
| "the identity provider does not answer" | control plane and gateway log | nobody new can sign in; sessions, revocations already made and policy go on. Restarting STIT does not help and does no harm |
| "signals of other replicas do not arrive" | control plane log | with several replicas a revocation reaches some instances up to 2 s later. Each replica keeps one connection (`stit-signals`) outside the pool for them; it needs a direct connection to PostgreSQL, not a pooler in transaction mode |
| `busy` (503) | user API | ordinary requests have filled the database connections (organisations are served in turn, so one that sends many mostly waits for itself), or calculations (policy checks, simulations, exposure) wait longer than 20 s for a processor; revocations have room of their own. If it stays, raise `pool_max_conns` in the database URL or give the control plane more processors |
| failed `stit-update.service` | systemd | no new version, an expired manifest, or a release that did not stay up |

| Health | First step |
|---|---|
| `silent` | host up? network to the control plane? certificate expired? Critical flows there have ended by now |
| `clock-skew` | repair time synchronisation. A clock ahead refuses good grants; one behind accepts expired ones |
| `revocations-behind` | normal for seconds. If it stays, isolate the host: a revoked session may live there |
| `bundle-rejected` | the reason is in `bundle.ack`; `bundle_agent_too_old` means update the host |
| `pending` | normal during a release |

## A person or device is compromised

```sh
stit revoke subject --reason "stolen laptop" --wait 30s mila
stit revoke workload --reason "taken over" --wait 30s shop-web
```

`--wait` ends when every enforcement point has confirmed. Block the person at
the identity provider too: otherwise they sign in again. Then remove the device
(`stit device remove`).

A revoked application also loses the network on its host where the agent applies
the network layer; `network.applied` with the name in `contained` says so. Its
processes keep running for whoever investigates. To bring it back, install it
from a clean image, give it a new certificate, then write the time into
`nethelper.json` as `"reinstalled": {"shop-web": <output of date +%s>}` and
restart `stit-nethelper` and `stit-agent`.

## A grant key may have leaked

Whoever has it can issue themselves access to anything. If that is likely, do not
wait for step 2: revoke at once with `--in-use`. All sessions end and nobody gets
a new one until step 3 is done.

1. Create the new key where the control plane's keys are kept, and a trust file
   with both. `*.json` are the public halves of the other keys, from
   `stit keys public`:

   ```sh
   stit keys new --dir /root/next grant > grant-new.json
   stit keys trust --trust-domain example.internal --ca ca.crt -o trust.json \
     grant-new.json grant.json lease.json revocation.json bundle.json audit.json cosign.json
   ```

2. Install the trust file on every enforcement point and restart it. For
   connectors and agents write the configuration anew with
   `stit config connector --trust trust.json`.
   With both keys trusted, nothing changes for users.
3. Replace `grant.key` in the control plane's key directory and restart it.
4. In every organisation and environment:
   `stit revoke key --reason "suspected leak" --wait 30s grant-<old id>`.
   Everything the old key signed is void and its flows are cut.
5. Take the old key out of the trust file when convenient.

Lease, revocation and audit keys are replaced through the trust file in the same
way, without step 4. Put the public half of a replaced audit key into
`audit.formerKeys` of the control plane, or the checkpoints it signed no longer
verify. Of the two keys that sign releases only one of each may be
trusted at a time: with two keys of one side, that side alone could meet the
threshold of two. So the new trust file replaces the old one everywhere in one
go: for `bundle`, put the new public half into the signer's `controlKeysFile`, the
key into the control plane's directory and restart both; for `cosign`, the key into
the signer's directory; then restart every enforcement point with the new trust
file. One that restarts has no policy, and passes nothing, until its first sync.
Prepare the files first and it takes seconds.

[key-rotation.sh](../scripts/key-rotation.sh) replaces all six in turn on one
machine, with the shipped programs, and tries after each whether people still get
through.

## The CA or several keys are compromised

Start a new trust domain; a CA cannot be repaired from inside.

1. New CA and key set (`stit ca init`, `stit keys generate`) on clean machines, with
   a new trust domain name. Nothing of the old one is accepted there, nor the
   other way round.
2. New certificates and trust files for every component. The database can stay:
   it holds no private keys. `stit audit verify` first, against the anchored
   checkpoints. Put `audit` of the old trust file into `audit.formerKeys` of the
   control plane's configuration, or the old checkpoints no longer verify.
3. Start the control plane, then void everything issued before:
   `stit revoke everything --reason "keys stolen" --wait 60s`.
   Instances keep their names; the first sync under the new trust domain replaces
   the old record (`instance.replaced`).
4. Users sign in again and register their devices again if those are in doubt. The
   released policy stays in force; the new signer signs it again.
5. Switch the old control plane and relays off.

[key-recovery.sh](../scripts/key-recovery.sh) is this procedure as a drill, with the
shipped programs on one machine. Run it before you need it.

## A key is lost

Private keys are not backed up by STIT, and need not be: every one can be
replaced as above. The exception is the key of the licence signer: licences
already issued verify only against its public half, so keep that public half
trusted for as long as they are valid.

## A person loses a hardware key

Everybody who approves or releases policy, and everybody with `break-glass`,
keeps **two hardware keys**: one in daily use, one in a safe place elsewhere.

- **Before going live.** Each person registers both in the console (*Sessions and
  permissions → My keys*) and at the identity provider, which signs them in and
  has its own list. Then set `webauthn.hardwareKeys: 2`: from there on nobody
  approves or releases policy without a spare. Revoking, halting, returning to a
  policy that was in force and emergency access never wait for the second key, so
  check by hand that those with `break-glass` have theirs.
- **Buy one or two models** and name them in `webauthn.attestation` with the
  certificates of their maker, before anybody registers: then a program that says
  it is a key does not count as one, and neither does a passkey in an account.
  Keys registered earlier have to be removed and registered again. When a maker
  withdraws a model, take it off the list; its keys stop counting at the restart.
- With `webauthn.required: true` administrators confirm in the console only. The
  commands in this document that revoke or halt are then refused; use the same
  action in the console, and rehearse it.
- **Every six months** each person signs in and confirms once with the spare. *My
  keys* shows when a key was last used here; "never tried" is not a spare.
- **One lost.** Sign in with the spare, remove the lost key (*Remove*, confirmed
  with the spare), remove it at the identity provider, buy and register a new one.
- **Both lost.** A security reviewer makes sure in person who is asking and resets
  the keys (*Somebody lost every key*); nobody can do it for themselves. The
  person signs in again and registers two new ones.

## A release did harm

While the release is in progress, `stit policy halt RELEASE` gives every instance
the previous policy back. Afterwards release the previous revision again
(`stit policy release --rollback-of N M`).
Revocations are kept. If the control plane cannot be reached, instances go on with
their last bundle until it expires.

## Drills

Twice a year: revoke a test person and measure `--wait`; lose a zone; fail the
database over ([recovery.md](recovery.md)); replace the grant key. Write down how
long each took. The tests in this repository do these on one machine
(`TestReplacingAGrantKey`, `TestRevokingAGrantKeyCutsItsFlows`,
`TestT15ZoneOutageAccess`, `TestReferenceLoad` with `STIT_LOAD_ZONE_LOSS=1`,
`TestDatabaseFailoverLosesNothingConfirmed`); they do
not tell how fast your people are. The new trust domain has no test.

## The router of a site

The connectors are the way in only if there is no other. On a Linux router
between the segments of a site:

```sh
stit policy firewall --tenant workshop --env production --site belgrade-dc \
  --connector 10.0.8.10 --connector 10.0.8.11 \
  --out 192.0.2.10:7444 --out 192.0.2.20:7444 --out 192.0.2.5:8444 \
  --host shop-web=10.0.3.21 policy/ > stit-site.nft
nft -c -f stit-site.nft && nft -f stit-site.nft
```

`--out` names every relay and the control plane, as an address and a port.
Read what the command says about workloads without a `--host`: they will be
refused.

- Load the file at boot too, after the router's other rules, and write it again
  after every release that adds a service or changes a destination. Loading
  replaces the earlier version at once.
- Connections open at that moment stay open. `conntrack -D -p tcp --dport 5432`
  ends those to a database, for example.
- The router does not see traffic within a segment. Put the services in one
  without other machines, or have the host agent and the hosts' own rules close
  it there.
- Only the listed services and the connectors are concerned. Other traffic is
  decided by the router's other rules; administer a connector from its console,
  since nobody can connect to it afterwards.
- `nft list chain inet stit_site_belgrade_dc refuse` counts the refusals; the log
  has them under `stit-site-deny`, at most ten a second.

## A pair of gateways in every region

For a customer with an installation of their own, or wherever one gateway is
not enough:

1. Every gateway has its own `name`, certificate and `stateDir`. The policy,
   the trust file and `listen` are the same.
2. Set `instances` to the number of gateways that serve the same public
   addresses, 2 for a pair, on all of them. Gateways do not share a counter:
   each gives out its part of `clientPerMinute` and `servicePerMinute`, so
   together they never exceed the policy. While one is down the other still
   gives out only its part. If a pair has to carry everything with one member,
   the policy's budgets must be twice what is needed.
3. Publish both addresses in the region's DNS name, or put them behind a load
   balancer that passes TLS through and asks `/readyz` on `health.listen`. One that terminates TLS
   belongs in `trustedProxies`, or every visitor counts as one client.
4. A region is a pair of gateways, a pair of relays and the applications they
   lead to. The gateways go on by the policy they hold when the control plane
   is out of reach, until it expires.

What a pair does not share: uploads in quarantine are on the gateway that
received them, so release them there or keep `quarantine` on storage both see.
A webhook the sender repeats may arrive at the other gateway; that it takes
effect once is the broker's matter (intent), not the gateway's.

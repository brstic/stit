# Database recovery

What to do when the control plane's PostgreSQL is lost. Running flows, the
gateway and the connectors do not need the database; new sessions, releases
and approvals do. Critical services end when their lease does (at most 60 s).

## Set up

- A streaming standby in another zone or region, with
  `synchronous_standby_names` on the primary and `synchronous_commit = on`
  if no confirmed write may be lost (RPO 0). Every write then waits for the
  standby: across regions that is one round trip more per change, and with
  the standby gone writes stop until it is back or the setting is removed.
- Give `synchronous_standby_names` to the primary only (command line or a
  file outside the data directory). A promoted standby that inherited it
  would wait for a standby it does not have.
- Name both servers in `STIT_DATABASE_URL`:
  `postgres://…@db-a:5432,db-b:5432/stit?sslmode=verify-full&connect_timeout=2&target_session_attrs=read-write`.
  The control plane finds the writable one by itself, without a restart.
- Fence the old primary. Two writable servers would each accept a different
  history; STIT cannot merge them.

## Fail over

1. Make sure the old primary is down and stays down (fencing).
2. Promote the standby: `pg_ctl promote` or `SELECT pg_promote()`.
3. `GET /v1/recovery`. `consistent: true` means no enforcement point knows
   more than the database: done.
4. `consistent: false` means confirmed writes were lost, at least one of them
   a revocation or a release. Nothing new is issued. Look at what is missing
   if the old primary can still be read, revoke what must stay revoked, then
   `POST /v1/recovery/reconcile` with a reason. Everything issued before it
   becomes void everywhere, and people connect again.
5. `stit audit verify`: the trail must be whole up to its last checkpoint. With
   lost writes a checkpoint outside the database may commit to events that no
   longer exist; that is reported, and it is the truth.
6. Build a new standby and put `synchronous_standby_names` back. Until then
   the loss of this server loses data.

Restoring from a backup follows the same steps from step 3.

## One organisation

Backups of the whole database hold all organisations. For a customer who wants
a copy of their own, or moves to an installation of their own:

```sh
export STIT_DATABASE_URL=postgres://stit_backup@db-a/stit   # password in ~/.pgpass
scripts/tenant-backup.sh dump workshop workshop.sql
```

It reads as the role `stit_app` under row security, so the database leaves out
the others, whatever the script does; the login must be a member of that role.
The file is readable by its owner only and not encrypted: encrypt it before it
leaves the machine.

To restore, run `stit-control migrate` on an empty database and then
`tenant-backup.sh restore workshop workshop.sql` as the owner of the schema. A
database that already holds an organisation is refused. Then go on from step 3,
and reconcile in any case: the new installation has other keys, and records of
used proofs are not in the copy. The audit checkpoints are outside the database;
copy that organisation's too.

### An installation of their own

Stricter customers get a separate database, keys and instance: an installation
made like the first one, with its own CA (`stit ca init`), its own key set
(`stit keys generate`, or its own mount in Vault), database and relays. Nothing
is shared, not even with equal names in both:
`TestInstallationsTrustNothingOfEachOther`.

## Measured

`TestDatabaseFailoverLosesNothingConfirmed` and
`TestDatabaseFailoverThatLostWritesIsNoticed`
([failover_test.go](../internal/lab/failover_test.go)) run this with two real
PostgreSQL servers on one machine, in CI too. One run on a developer's
machine: the primary killed under load with 690 sessions confirmed, none
lost, the first new session 192 ms after the loss, running flows not cut.

That time contains no detection and no human: the drill promotes at once. The
specification's targets (RTO 30 min, RPO 5 min) therefore depend on how fast
the loss is noticed and decided on. The drill does not cover two regions with
real distance between them.

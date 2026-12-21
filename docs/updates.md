# Updating the programs on a host

STIT's programs are updated by `stit update`, a short-lived program started by a
timer, and never by the control plane or the agent. Someone who takes over the
control plane can therefore not hand out programs.

## What protects it

- **Offline keys.** A release is a manifest with the hash and size of every
  file, signed by a threshold of release keys (two people by default). The keys
  are not on the build system and not on the server with the files.
- **No way back.** A host remembers the highest manifest number it accepted and
  refuses lower ones. It also remembers the highest *floor*: no version below it
  is installed again, not even from a new and properly signed manifest, and not
  when the version that replaces it fails.
- **No standing still unnoticed.** A manifest expires; from then on the update
  fails and the unit shows it.
- **Whole or not at all.** All files are fetched and checked before the first is
  replaced. If a restarted unit does not stay up for `healthSeconds`, the version
  before comes back, if it may still run, and the release is not tried again.

The state in `stateDir` holds the floor. A damaged state file stops updates; it
is not replaced automatically. A host without one starts from `floor` in its
configuration, so set that to the lowest version you accept.

## Make a release

After [verifying the files](RELEASE-VERIFY.md):

```sh
stit release key --dir /media/release-key          # once per signer; prints the public half
stit release manifest --version 0.4.0 --floor 0.3.2 --sequence 17 \
  -o manifest.json stit-agent stit-sandbox stit-connector stit
stit release sign --dir /media/release-key manifest.json    # each signer; shows what is signed
```

Put the files and `manifest.json` into one directory of a web server. Raise
`--floor` when a version turns out to be vulnerable. Make a new manifest before
the old one expires (90 days by default), also when nothing changed.

## Set up a host

```sh
install -m 0644 update.json /etc/stit/update.json      # deploy/config/update.json with your keys
install -m 0644 stit-update.service stit-update.timer /etc/systemd/system/
systemctl enable --now stit-update.timer
stit update --check
```

`bundle_agent_too_old` is the other half: with `minAgentVersion` the control plane
refuses policy to instances that were not updated.

## Limits

Restarting `stit-connector` ends the flows through it; use two per site and
different times. The updater replaces itself when `stit` is listed in `files`.
Release keys are changed by changing `update.json` on the hosts.

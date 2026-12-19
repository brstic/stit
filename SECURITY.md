# Security policy

STIT is security software; reports of weaknesses are welcome and are handled
before anything else.

## Reporting a vulnerability

Use GitHub's **private vulnerability reporting** for this repository
("Security" → "Report a vulnerability"). Do not open a public issue for a
vulnerability.

Please include what is affected (component and commit), how to reproduce it,
and what an attacker gains. A minimal test in the style of the acceptance
tests (`internal/lab`) is the most useful form.

## What happens next

- An acknowledgement within three working days.
- An assessment and, if confirmed, a fix with a regression test; the fix
  and the test are published together.
- Credit in the release notes, unless you ask otherwise.

## Scope

Everything in this repository: the control plane, signer, relay, gateway,
broker, egress proxy, the Rust connector, host agent and sandbox launcher,
the console, the CLI and the Terraform provider. The threat model
([docs/threat-model.md](docs/threat-model.md)) states what STIT assumes and
which residual risks are already known.

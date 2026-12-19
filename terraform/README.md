# Terraform / OpenTofu provider for STIT

A separate Go module (`github.com/brstic/stit/terraform`), so that the
Terraform plugin libraries stay out of the main module.

It manages what a pipeline may do in STIT's policy lifecycle:

| | |
|---|---|
| `stit_policy` | proposes a policy revision from source; a change of the source proposes a new revision (revisions are immutable history) |
| `stit_release` | starts the staged rollout of an approved revision, naming the reviewed hash |
| `data.stit_policy_revision` | reads a revision: hash, state, number of approvals |

Approval is deliberately not a resource. A revision is approved by another
person, with that person's device key (`stit approve policy`), never by the
pipeline that proposed it — so a release through Terraform fails until a
human has approved exactly that hash, and it needs an operator token with a
fresh, strong sign-in.

```hcl
terraform {
  required_providers {
    stit = { source = "brstic/stit" }
  }
}

provider "stit" {
  endpoint = "https://control.example.internal"   # or STIT_CONTROL
  # token  = ...                                   # or STIT_TOKEN
  ca_file  = "/etc/stit/tls/ca.crt"
}

resource "stit_policy" "workshop" {
  summary = "change ticket CHG-1042"
  source  = join("\n---\n", [for f in fileset("${path.module}/policy", "*.yaml") : file("${path.module}/policy/${f}")])
}

# After a second person approved the revision:
resource "stit_release" "workshop" {
  revision = stit_policy.workshop.number
  hash     = stit_policy.workshop.hash
}
```

Build and test (the acceptance test runs Terraform or OpenTofu against an
in-memory control plane):

```sh
cd terraform
go build -o terraform-provider-stit .
go test ./...
```

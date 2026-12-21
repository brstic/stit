# Verifying a STIT release

Every file of a release is signed with Sigstore by the `release` workflow
of this repository (keyless: the signing certificate names the workflow
and the tag, and the signature is in Sigstore's public transparency log).
`stit.spdx.json` is the SBOM of the release.

```sh
f=stit-connector
cosign verify-blob --bundle "$f.sigstore.json" \
  --certificate-identity "https://github.com/brstic/stit/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$f"
sha256sum -c SHA256SUMS

# Where it came from: SLSA v1 provenance (source commit, workflow, run)
cosign verify-blob-attestation --type slsaprovenance1 --bundle "$f.provenance.sigstore.json" \
  --certificate-identity "https://github.com/brstic/stit/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$f"
```

Use the tag you downloaded in place of `v0.1.0`. A file that fails either
check did not come from this repository's release workflow.

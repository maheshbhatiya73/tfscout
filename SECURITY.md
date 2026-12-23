# Security

## Report a problem

Please use **Security > Report a vulnerability** on the GitHub repository. Do
not open a public issue, and never send a real state file. You should get an
answer within a week. Only the latest release gets fixes.

## What tfscout does with your data

- **AWS is read-only.** Every call must be listed in
  `internal/aws/readonly.go`. Anything else is blocked before it is sent.
- **Credentials** come from the normal AWS credential chain. tfscout never asks
  for them, stores them or prints them.
- **State can hold secrets in plain text.** tfscout decodes only the fields it
  compares, and never prints the rest. A test checks this.
- **Reports are not secret-free by design.** They contain resource IDs, tags
  and security group rules. Treat them as internal data.
- tfscout sends nothing anywhere except to the AWS APIs.

## Check a release

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/maheshbhatiya73/tfscout/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing checksums.txt
```

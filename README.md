# tfscout

Find what Terraform does not know about your AWS account.

tfscout compares Terraform state with real AWS resources and answers three
questions:

| Command | Question |
|---|---|
| `tfscout scan` | What was changed outside Terraform? |
| `tfscout unmanaged` | What exists in AWS but in no state file? |
| `tfscout waste` | What is running or stored but unused? |

It is read-only. It never changes anything in AWS.

```text
$ tfscout scan --state state.json --region ap-south-1
SEVERITY  KIND   RESOURCE                     ID                     DETAILS
HIGH      drift  aws_security_group.separate  sg-54e991fa7d783c00e   ingress changed: added tcp/22 0.0.0.0/0 (SSH open to 0.0.0.0/0)
LOW       drift  aws_instance.demo            i-d0943368710271fd2    tags changed: added owner="someone"

2 findings in ap-south-1 (1 high, 0 medium, 1 low)
```

## Install

**Binary** (Linux and macOS, amd64 and arm64): download it from the
[releases page](https://github.com/maheshbhatiya73/tfscout/releases).
[SECURITY.md](SECURITY.md) shows how to check the signature.

**Go 1.25 or later:**

```bash
go install github.com/maheshbhatiya73/tfscout/cmd/tfscout@latest
```

**Docker:**

```bash
terraform show -json | docker run --rm -i \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  ghcr.io/maheshbhatiya73/tfscout scan --state - --region ap-south-1
```

## Quick start

1. Give your AWS user or role the read-only policy in
   [examples/iam-policy.json](examples/iam-policy.json).
2. In your Terraform folder, run:

```bash
terraform show -json > state.json
tfscout scan --state state.json --region ap-south-1
```

`state.json` can contain secrets in plain text. Do not commit it. To keep it off
the disk, use a pipe:

```bash
terraform show -json | tfscout scan --state -
```

## Commands

```bash
# Give every state file of the account, or managed resources look unmanaged
tfscout unmanaged --state network.json --state app.json --region ap-south-1

# Import what is missing (Terraform 1.5 or later)
tfscout unmanaged --state state.json --output import > imports.tf
terraform plan -generate-config-out=generated.tf

# No state needed
tfscout waste --region ap-south-1
```

Terraform's generated config often needs small edits, above all for
`aws_instance`, where it can write arguments that conflict with each other.

| Flag | Meaning |
|---|---|
| `--state` | State JSON file. Can be repeated; `-` reads standard input |
| `--region` | AWS region. Default: config file, then your AWS settings |
| `--profile` | AWS profile |
| `--output`, `-o` | `table`, `json`, or `import` (`unmanaged` only) |
| `--fail-on` | Exit with code 1 at `low`, `medium` or `high` and above |
| `--config` | Config file. Default: `.tfscout.yaml` |
| `--timeout` | Time limit for the whole scan. Default: `5m` |

| Exit code | Meaning |
|---|---|
| `0` | Scan completed, nothing at or above `--fail-on` |
| `1` | Scan completed, findings at or above `--fail-on` |
| `2` | Error or incomplete scan |

Without `--fail-on`, findings never cause a failure. If AWS denies a call,
tfscout lists it under "Not checked" and exits with `2`. It never reports such a
resource as missing.

## What is checked

| Terraform type | Drift | Waste |
|---|---|---|
| `aws_instance` | instance type, security groups, tags | stopped |
| `aws_security_group` | ingress, egress, tags | |
| `aws_s3_bucket` | public access block, versioning, encryption, tags | |
| `aws_ebs_volume` | size, type, encryption, tags | not attached |
| `aws_eip` | associated instance, tags | not associated |
| `aws_lb` | scheme, security groups, tags | no registered targets |

| Severity | Used for |
|---|---|
| High | SSH, RDP, a database port or all traffic opened to the internet; S3 public access block turned off |
| Medium | Other changes, missing resources, unmanaged resources |
| Low | Tag changes, unused resources |

## Config file

Copy [examples/tfscout.yaml](examples/tfscout.yaml) to `.tfscout.yaml`. You can
ignore resources by ID, type or tag. This matters for EKS and Auto Scaling,
which create resources that are never in state:

```yaml
region: ap-south-1
ignore:
  tags:
    - key: aws:autoscaling:groupName
    - key: eks:cluster-name
```

## GitHub Action

```yaml
- uses: maheshbhatiya73/tfscout@v0.1.0
  with:
    state: state.json
    region: ap-south-1
    fail-on: high
```

[examples/github-workflow.yml](examples/github-workflow.yml) is a full workflow
that signs in to AWS with OIDC, without stored keys.

## JSON output

```json
{
  "schema_version": "1.0",
  "command": "scan",
  "region": "ap-south-1",
  "complete": true,
  "summary": {"total": 1, "high": 1, "medium": 0, "low": 0},
  "findings": [
    {
      "kind": "drift",
      "severity": "high",
      "resource": {"type": "aws_security_group", "id": "sg-0abc", "address": "aws_security_group.web", "region": "ap-south-1"},
      "field": "ingress",
      "expected": [],
      "actual": ["tcp/22 0.0.0.0/0"],
      "message": "ingress changed: added tcp/22 0.0.0.0/0 (SSH open to 0.0.0.0/0)"
    }
  ],
  "not_checked": [],
  "warnings": []
}
```

- `kind` is `drift`, `missing`, `unmanaged` or `waste`.
- `field`, `expected` and `actual` are only present for `drift`.
- `complete` is `false` if `not_checked` has any entry.
- `schema_version` gets a new minor number when a field is added, and a new
  major number when one is changed or removed.

## Limits

- One account and one region per run.
- **State is compared as it was last saved.** `terraform apply` and
  `terraform refresh` copy manual changes into state, for example rules added by
  hand to a security group. After that, they are no longer drift.
- Security group rule descriptions are not compared.
- S3 encryption and versioning are only compared if your state clearly sets
  them. The provider also copies AWS defaults into state, and those are skipped.
- A load balancer that only redirects has no targets, so `waste` lists it.

## Other tools

`terraform plan -refresh-only` shows drift only for resources that Terraform
already manages; tfscout also finds the ones it has never seen. driftctl covers
the same problem with far more resource types, but its README says that it is in
maintenance mode; tfscout covers six types in more depth and adds unused
resources. Cloud Custodian enforces rules and can change or delete resources,
but it does not compare them with Terraform state; tfscout only reads.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [MIT](LICENSE).

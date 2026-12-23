# Changelog

This project follows [Semantic Versioning](https://semver.org). Commands, flags,
exit codes and JSON fields are the public interface.

## 0.1.0 - 2026-12-23

### Added

- `scan`: drift between Terraform state and AWS for EC2 instances, security
  groups, S3 buckets, EBS volumes, Elastic IPs and load balancers
- `unmanaged`: AWS resources that are in no state file, with `import` blocks
- `waste`: stopped instances, unattached volumes, unused Elastic IPs and load
  balancers without targets
- Table and JSON output, `--fail-on`, and exit codes for CI
- Ignore rules by ID, type and tag in `.tfscout.yaml`
- GitHub Action and Docker image
- A guard that blocks every AWS call that is not on the read-only list

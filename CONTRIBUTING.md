# Contributing

You need Go 1.25 or later and golangci-lint v2. No AWS account is needed for
the tests.

```bash
make test    # all tests with the race detector
make lint    # lint and format check
make build   # bin/tfscout
```

## Rules

- **Read-only.** A new AWS call must be a `Describe`, `Get` or `List`. Add it to
  `internal/aws/readonly.go` and `examples/iam-policy.json`; a test compares them.
- **No false alarms.** If something could not be read, leave the attribute out.
  An absent attribute means "unknown" and is never compared.
- **No real data in tests.** Invent every ID, name and account number.
- **Small scope.** Open an issue before a large change.

## Add a resource type

1. `internal/model`: add the type and the fields to compare.
2. `internal/state/decode.go`: decode only those fields.
3. `internal/aws`: write a scanner that produces the same attribute values.
4. `internal/rules`: add severity or waste rules if needed.
5. Test pagination, empty results and denied access.

If you change the output, check it and update the saved examples:

```bash
go test ./internal/report -update
```

## Test against real AWS before a release

Use your own account, never an employer's, and set a billing alert first.

1. Run `terraform apply` in `examples/terraform`.
2. `scan` must give no findings.
3. In the console, open port 22 in a demo security group and create an
   unattached 1 GB volume.
4. Check the results of `scan`, `unmanaged` and `waste`.
5. Delete the volume, run `terraform destroy`, and check that nothing is left.

## Release

Update `CHANGELOG.md`, then push a tag such as `v1.0.0`. The release workflow
runs every check, then publishes signed binaries and the Docker image.

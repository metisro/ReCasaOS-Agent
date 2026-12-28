# Contributing to ReCasaOS Agent

Keep changes focused on the member. Target the existing ReCasaOS
v0.5.352 Fleet protocol. For a protocol change, include evidence from
the target release, a synthetic fixture and a regression test. Keep
the master and dashboard unchanged.

## Before submitting

Use Linux, Go 1.26.12, GNU Make and Python 3.10 or later. Run as an
ordinary user. Run the race detector with a working C toolchain.

```sh
make check
go test -race ./...
go mod tidy -diff
make beta
```

Include the reason for the change, tested CPU and distribution, the
checks you ran and any remaining gaps. Distinguish native hardware
from emulation and a real Fleet master from a simulated peer. For
installer changes, use a disposable systemd guest. Exclude generated
archives, binaries and machine-specific files from the change.

## Security and reports

Preserve TLS and pin verification, stdin-only enrollment, owner-only
state and the exact relay allowlist. Keep privileged operations off
by default. Never add a general command runner or a management listener.

Use synthetic data in tests. For bug reports include the agent version,
OS, architecture, expected behavior and redacted error. Omit raw logs,
codes, credentials, certificate fingerprints, private hostnames, IPs
and state files. Report suspected security issues privately to the
maintainers before disclosing details publicly.

## License

Contribute only material you have the right to submit under the
[Apache License 2.0](LICENSE). Keep third-party licenses and notices
with the material they cover.

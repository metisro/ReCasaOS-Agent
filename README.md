# ReCasaOS Agent

Add a Linux systemd machine to an existing ReCasaOS Fleet without
installing ReCasaOS on the member. The agent connects outbound over
HTTPS and WSS. It uses the existing Fleet dashboard and opens no public
management port.

**Public beta · v0.0.24-beta.2** targets Direct mode on ReCasaOS
v0.5.352. The CLI and Fleet report 0.0.24. Test on a spare or backed-up
Linux ARM64 or amd64 member.

## Try it

1. Read the [release notes](docs/RELEASE_NOTES.md) for platform coverage.
2. Get the Linux archive matching `uname -m` and `SHA256SUMS`.
   Confirm the digest through a trusted channel.
3. Follow the [installation guide](docs/PUBLIC_BETA.md) to verify the
   package, enter a fresh Direct code at the hidden prompt and check
   the member in Fleet. The guide covers updates and reversible removal.

## What Fleet can see

The default service reports OS, CPU, memory, disk and network data.
It keeps a rolling week of local host statistics. Use `--no-history`
at setup for request-only measurements. Docker inventory is off by
default. Enabling it exposes container names, full IDs, states and valid
Compose project names. Docker socket access gives the service
root-equivalent authority even for view-only inventory.

The installer grants no container controls, package updates or power
actions. It requires normal TLS validation and checks any supplied leaf
pin. This build has no certificate override. Never share enrollment
codes or the contents of the private state directory.

## Build from source

On Linux with Go 1.26.12, Python 3.10+ and GNU Make, run the following
as an ordinary user from the repository root.

```sh
make check
make beta
```

The two local archives and checksums appear in `dist/v0.0.24-beta.2/`.
The build checks both archives and exercises the native CLI without
installing a service or contacting Fleet.

To check the contents of a rebuild against the reviewed beta.2 packages,
run `python3 -B tools/test-beta.py dist --candidate`. This compares both
file manifests even if gzip compression differs. The first push creating
`main` and manual CI runs include this check. Regular development builds
can change the files.

## Contributing and license

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes.
ReCasaOS Agent is licensed under the [Apache License 2.0](LICENSE).
Binary archives include Go's license and third-party notices.

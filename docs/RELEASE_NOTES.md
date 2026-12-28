# ReCasaOS Agent v0.0.24-beta.2

Connect a new Linux systemd member to ReCasaOS Fleet v0.5.352 in
Direct mode. This packaging revision adds the Apache-2.0 license and
updates the documentation. The agent, installer and service files are
unchanged from beta.1. Fleet and the CLI still report **0.0.24**.
Existing beta.1 testers can keep their installation.

## Try it on a test machine

Choose the archive for your CPU and get `SHA256SUMS`. Verify the
digest through a trusted channel and follow the included README.
The installer reads a hidden Direct code, sets up the boot service
and checks its connection. It supports updates and reversible removal
while preserving private state.

| Linux target | Test coverage |
|---|---|
| amd64 | Native Go tests and CLI checks. Ubuntu systemd guest with a simulated Fleet master. |
| ARM64 | The identical beta.1 CLI ran on native Armbian hardware in an isolated directory. The installer and service were tested in an emulated Ubuntu systemd guest with a simulated master. |

Both guests exercised wrong-master refusal, enrollment, reconnect,
update, duplicate installation refusal, removal and restore.
The guests used simulated password input and journal responses.
Fresh enrollment against a real Fleet master and full installation on
physical ARM64 hardware remain unverified.

## Defaults and limits

Host reporting includes a rolling week of local history by default.
Docker inventory is opt-in and view-only. Direct Docker socket access
gives the process root-equivalent authority. The installer grants no
container controls, package jobs or host power operations.

Normal HTTPS verification and any supplied certificate pin must succeed.
There is no certificate override, automatic pin rotation, network join
or self-update. Keep using the original installer on existing private
deployments. Report problems without credentials, private hostnames,
enrollment details, state files or raw logs.

ReCasaOS Agent is licensed under Apache-2.0. Each archive includes
`LICENSE`, `THIRD_PARTY_NOTICES.txt` and a file manifest.

# ReCasaOS Agent · Public beta

Connect a **new Linux systemd member** to an existing ReCasaOS v0.5.352
Fleet master in Direct mode. Run these commands on the new member.
No Go toolchain, workstation SSH access or changes to the master are
needed. The agent connects outbound over HTTPS/WSS.

Already using the private workstation installer? Keep using its update
command. This package has no workstation certificate override or renewal
command. Do not install it over an existing member.

## Before you start

- Use a disposable or backed-up test machine. This is a beta.
- Check `uname -m`. Use **amd64** for `x86_64` and **arm64** for `aarch64`.
- Use a Debian or Ubuntu based system with Bash, systemd as PID 1,
  systemd-ask-password, systemd-analyze, journalctl, GNU coreutils,
  util-linux (flock), grep, sed, cmp, tar, gzip and trusted CA certificates.
- Verify that the member reaches the exact HTTPS master URL and trusts
  its certificate. Check the system clock. Join any required private
  network separately. Use the existing Fleet UI to generate a fresh
  **Direct** code for this member. Keep it private.
- Obtain the matching archive and `SHA256SUMS` from the maintainer.
  Verify the digest through a trusted channel. Checksums alone cannot
  establish who published the files.

## Verify and install

Open a root shell in a private directory on the member containing just
your downloaded files. Keep the directory and extracted files writable
only by root. The following example is for ARM64. Set `arch=amd64` for
a 64-bit Intel or AMD member.

```bash
arch=arm64
bundle="recasaos-agent-0.0.24-beta.2-linux-$arch"
grep -F "  $bundle.tar.gz" SHA256SUMS | sha256sum --check - &&
  tar -xzf "$bundle.tar.gz" &&
  cd "$bundle" &&
  sha256sum --check CONTENTS.sha256
```

Continue only if **your archive** and every extracted file showed
`OK`. Replace the URL below with the exact master address from Fleet,
including any port or path. Omit a trailing slash unless Fleet uses it.

```bash
bash install.sh https://master.example.org
```

Paste the code into the hidden prompt and press Enter. The terminal
will not echo it. Never put it in a command, environment variable, log
or support request. The installer checks the master address before
connecting. After the first authenticated hello, it starts the service
with the saved identity and waits for a new connection. No terminal
needs to stay open afterwards.

The default service reports host measurements and stores a rolling week
of host statistics locally, sampled every 30 seconds. Add `--no-history`
at first install for request-only measurements. To opt into view-only
Docker inventory, add `--docker-inventory` **before** `--no-history`.
Direct socket access gives the process root-equivalent authority.
Fleet readers can see all container names, full IDs, states and valid
Compose project names. Leave it off unless that access is acceptable.

The quick installer grants no container controls, host power operations,
package jobs or automatic APT refresh. It installs no privileged helpers.
The service runs as root under systemd restrictions. State and approvals
under `/var/lib/recasaos-agent` contain sensitive information.

## Check the result

```bash
bash install.sh --check-service
systemctl is-active recasaos-agent.service
/usr/local/bin/recasaos-agent --version
```

Verify that Fleet shows the new member **Online · ReCasaOS Agent 0.0.24**
and that Overview displays its OS and utilization. Local status alone
cannot prove that the tunnel is online. The dashboard's automatic
“Up to date” badge does not check for agent releases.

## Troubleshooting

| Symptom | Next step |
|---|---|
| Code rejected or different master | Check Direct mode, exact HTTPS URL and code freshness. Relay and one-time network join keys are unsupported by this installer. |
| TLS failure or pin mismatch | Check the member clock, CA trust and DNS. Verify independently that the certificate served by HTTPS matches the one Fleet pins. Stop if they differ. Never bypass verification. |
| Installation did not reconnect | Check network and Fleet status. If rollback finished, rerun the same command with the same options. The installer can reuse a saved staging identity under `/root/recasaos-beta`. Protect it. |
| Existing files or custom unit | Stop and inspect the previous installation. Do not delete identity or trust files to force installation. |
| Service inactive | Review `systemctl status recasaos-agent.service` locally. Check systemd support for the packaged unit, permissions and journal availability. |
| Certificate rotated | A changed pinned leaf stops reconnects. This beta has no general pin replacement mechanism. Arrange recovery with the Fleet administrator. |

For a support report include architecture, OS, systemd version, agent
version and a redacted error. Never send codes, keys, fingerprints,
private hostnames, raw logs or state files.

## Updates and reversible removal

Keep the verified archive. From the extracted directory of a newer
compatible public package run `bash install.sh --update`. It preserves
your service options and tries to roll back a failed reconnect.

For temporary removal, run `bash install.sh --uninstall` and type
`UNINSTALL`. The member goes offline. Its configuration, identity,
approvals and history remain on disk. Protect the local recovery copy
in `/root/recasaos-agent-recovery`. From the same package run
`bash install.sh --restore` and type `RESTORE` to restore the saved
version and permissions. If interrupted, preserve that directory and
retry restore. This procedure neither revokes Fleet membership nor
erases retained credentials.

## License

ReCasaOS Agent is licensed under the Apache License, Version 2.0
(see LICENSE). The archive includes Go notices in THIRD_PARTY_NOTICES.txt.

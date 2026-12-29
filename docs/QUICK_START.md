# Join Fleet with a new Linux member

Use a **spare or backed-up machine** with a Debian or Ubuntu base, systemd,
Bash, curl, GNU coreutils and tar. This is the unofficial **v0.0.24-beta.2**
release for Linux ARM64 and amd64. The agent runs as root under systemd,
reports host metrics and keeps one week of local history. Docker access,
container actions, power controls and package changes stay off.

Already enrolled? Use your original installer. For manual downloads,
prerequisites, optional view-only Docker inventory, disabling history or
reversible removal, see the [full guide](PUBLIC_BETA.md).

## 1. Prepare Fleet

On the ReCasaOS v0.5.352 master, use **Advanced → Direct** and note
the exact HTTPS master URL. The new member must trust that certificate
and be able to reach the address. Keep Fleet open to add a box after
the download finishes.

## 2. Download, verify and join

Open a root Bash terminal **on the new member**. Review the commands
and confirm the SHA-256 for your architecture through a trusted channel
before running them. The digest checks the download against this guide.
It cannot authenticate the guide itself.

After verification the terminal waits for the **master URL**. While
it waits, add a box in Fleet. Enter the exact URL (for example
`https://master.example.org`). Copy the fresh Direct code and paste
it only at the hidden **Fleet code** prompt. Press Enter and clear your
clipboard. If the prompt times out, never paste at the shell prompt.

```bash
(
  set -euo pipefail
  umask 077
  [[ $EUID == 0 && -d /run/systemd/system ]] || { echo "Use a root Bash shell on a systemd member."; exit 1; }
  case "$(uname -m)" in
    x86_64)
      arch=amd64
      sha=34284a7d154f2e57a3929b9bcfd659e9c49a5d62aa2a9abc1a44330c81c8ca0f ;;
    aarch64)
      arch=arm64
      sha=b49ee989c1bb3e3e5ce48a6caf9cef98fbe6425bed0cc7f4d4bb603a8af18969 ;;
    *) echo "Use Linux x86_64 or aarch64."; exit 1 ;;
  esac
  base=https://github.com/metisro/ReCasaOS-Agent/releases/download/v0.0.24-beta.2
  bundle="recasaos-agent-0.0.24-beta.2-linux-$arch"
  work=$(mktemp -d /root/recasaos-download.XXXXXXXX)
  cd "$work"
  echo "Keep this directory for recovery: $work"
  curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 180 \
    -o "$bundle.tar.gz" "$base/$bundle.tar.gz"
  printf '%s  %s\n' "$sha" "$bundle.tar.gz" | sha256sum --check -
  tar -xzf "$bundle.tar.gz"
  cd "$bundle"
  sha256sum --check CONTENTS.sha256
  read -r -p 'Fleet master HTTPS URL (not the code): ' master </dev/tty
  [[ $master == https://* ]] || { echo "Expected an HTTPS URL."; exit 1; }
  bash ./install.sh "$master"
  bash ./install.sh --check-service
)
```

If a checksum fails, stop and discard the download. For TLS or pin errors,
verify the certificate with your Fleet administrator. Keep verification on.

## 3. Check the dashboard

Look for **Online · ReCasaOS Agent 0.0.24** and the OS, CPU and memory
readings in Overview. The service check alone cannot confirm a live tunnel.
The “Up to date” badge does not check for agent releases.

If setup stops, see [troubleshooting](PUBLIC_BETA.md#troubleshooting).
Keep the printed directory private. Use the extracted package inside
it for service checks and [reversible removal](PUBLIC_BETA.md#updates-and-reversible-removal).
For public feedback, open **Issues → New issue** in the agent repository
and choose **Beta test results** or **Bug report**. Never share codes,
keys, fingerprints, addresses, screenshots of setup, logs or state files.

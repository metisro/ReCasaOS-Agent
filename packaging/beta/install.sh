#!/usr/bin/env bash
# Run from a verified public beta archive on the member.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fail() { echo "$*" >&2; exit 1; }
[[ $EUID == 0 && -d /run/systemd/system ]] || fail "Run as root on a Linux systemd member."
cd "$(dirname "$0")"
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) fail "Unsupported CPU." ;;
esac
[[ $(<ARCH) == "$arch" ]] || fail "Use the Linux $arch archive."
sha256sum --check --status CONTENTS.sha256 || fail "Package integrity check failed."

stage=/root/recasaos-beta
src=./recasaos-agent
marker='# ReCasaOS Agent public beta'
case ${1-} in
    --check-service|--update|--uninstall|--restore)
        [[ $# == 1 ]] || fail "Use one service option."
        mode=${1#--}
        if [[ $mode == check-service ]]; then mode=check; fi
        config=/etc/recasaos-agent/config.yaml
        [[ ! -L $config && -f $config ]] && grep -Fxq "$marker" "$config" ||
            fail "Existing installation is not a public beta. Use its original installer."
        if [[ $mode == uninstall || $mode == restore ]]; then
            echo "Removal takes Fleet offline. Restore resumes saved permissions and any enabled timer."
            read -r -p "Type ${mode^^} to continue: " answer </dev/tty
            [[ $answer == "${mode^^}" ]] || fail "Cancelled."
        fi
        set -- "$mode" ;;
    https://*)
        master=$1
        shift
        [[ ${#master} -le 2048 && ! $master =~ [[:space:][:cntrl:]] ]] || fail "Invalid master address."
        mode=host
        history=on
        if [[ ${1-} == --docker-inventory ]]; then
            echo "Docker socket access is root-equivalent. Fleet readers can see all containers."
            mode=inventory
            shift
        fi
        if [[ ${1-} == --no-history ]]; then history=off; shift; fi
        [[ $# == 0 ]] || fail "Unknown installation option."
        set -- "$mode" "$history" ;;
    *) fail "Usage: bash install.sh https://master.example.org [--docker-inventory] [--no-history] or --check-service, --update, --uninstall, --restore" ;;
esac
work=$(mktemp -d /root/.recasaos-beta.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cp recasaos-agent recasaos-agent.service service.sh lifecycle.sh "$work/"
cd "$work"
chmod 700 "$src"

prepare_stage() {
    for old in /root/recasaos-ra013 /usr/local/sbin/recasaos-agent-{apt,power} /etc/systemd/system/recasaos-agent-apt-refresh.{service,timer}; do
        [[ ! -e $old && ! -L $old ]] || fail "Previous installation detected. Preserve it and use its original installer."
    done
    printf '%s\nmaster_url: %s\nsystem_enabled: true\n' "$marker" "$master" > expected.yaml
    # Validate the address with the production parser before asking for a code.
    mkdir -p check/etc/recasaos-agent
    cp expected.yaml check/etc/recasaos-agent/config.yaml
    "$src" init --root "$work/check" >/dev/null
    if [[ ! -e $stage && ! -L $stage ]]; then
        mkdir -m 700 "$stage"
        : > "$stage/join.lock"
    fi
}
prepare_membership() {
    if [[ -e $identity || -L $identity ]]; then
        cmp -s "$config" expected.yaml || fail "A different staged enrollment exists. Preserve it for recovery."
        echo "Reusing staged enrollment from an interrupted installation."
        return
    fi
    mkdir -p "$stage/etc/$name"
    install -m 600 expected.yaml "$config"
    "$src" init --root "$stage" >/dev/null
    echo "Use a fresh Direct code for the HTTPS address you specified."
    systemd-ask-password --echo=no 'Fleet code' |
        timeout -k 5s 60s "$src" join --root "$stage" --code - --once ||
        fail "Enrollment did not finish. Check TLS, the address and the Direct code."
}
# Keep the install transaction's rollback traps separate from scratch cleanup.
(
    source ./service.sh
    # A successful handoff needs only the installed identity.
    if cmp -s "$identity" "$state/identity.json" && cmp -s "$config" "$etc/config.yaml"; then
        rm -- "$identity" "$config" "$stage/join.lock"
        rmdir "$stage/var/lib/$name" "$stage/var/lib" "$stage/var" "$stage/etc/$name" "$stage/etc" "$stage" ||
            echo "Additional staging files retained under $stage." >&2
    fi
)

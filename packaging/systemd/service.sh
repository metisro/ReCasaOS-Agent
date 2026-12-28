# Shared installation transaction. Sourced only by a trusted installer.
name=recasaos-agent
bin=/usr/local/bin/$name
etc=/etc/$name
state=/var/lib/$name
unit=/etc/systemd/system/$name.service

history=${2-auto}
case $history in auto|on|off) ;; *) fail "Unknown history mode." ;; esac
cache=$state/history
made_cache=0
prepare_history() {
    if [[ -e $cache || -L $cache ]]; then
        [[ ! -L $cache && -d $cache && $(stat -c %u:%a "$cache") == 0:700 ]] || fail "Unsafe history directory."
    elif [[ $history != off ]]; then
        mkdir -m 700 "$cache"
        made_cache=1
    fi
}
clear_history() {
    [[ -d $cache && ! -L $cache ]] || return 0
    rm -f -- "$cache"/host-[0-9][0-9][0-9].json
    rmdir "$cache" 2>/dev/null || true
}
# Generate only known templates. Never edit or normalize arbitrary overrides.
render() {
    case $1 in
        legacy) sed '/^ReadWritePaths=/d' "$name.service" ;;
        off) sed 's/^ReadWritePaths=.*/Environment=RECASAOS_HOST_HISTORY=off/' "$name.service" ;;
        *) cat "$name.service" ;;
    esac | sed "s|^ExecStart=$bin resume$|ExecStart=$bin resume$flags|"
}

# Only a current, still-active invocation can satisfy the reconnect gate.
connected() {
    local invocation attempt
    invocation=$(systemctl show -p InvocationID --value "$name.service") || return 1
    [[ $invocation =~ ^[0-9a-f]{32}$ ]] || return 1
    for ((attempt=0; attempt<15; attempt++)); do
        sleep 2
        systemctl is-active --quiet "$name.service" || return 1
        if journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$invocation" |
            grep -Fx 'Fleet tunnel reconnected.' >/dev/null; then
            [[ $(systemctl show -p InvocationID --value "$name.service") == "$invocation" ]]
            return
        fi
    done
    return 1
}

exec 8<"${unit%/*}"
flock -n 8 || fail "Another installer is running."
recovery=/root/recasaos-agent-recovery
case ${1-} in
    check|uninstall|restore)
        [[ $# == 1 ]] || fail "Unexpected lifecycle options."
        source ./lifecycle.sh
        exit 0 ;;
esac
[[ ! -e $recovery && ! -L $recovery ]] || fail "Recovery files present. Use --restore first."

# Keep same-filesystem backups until the new invocation reconnects.
if [[ ${1-} == update ]]; then
    [[ -f $unit && ! -L $unit && -f $bin && ! -L $bin && -x $bin ]] ||
        fail "Expected an existing service installation."
    [[ $(systemctl show -p FragmentPath --value "$name.service") == "$unit" ]] ||
        fail "Unexpected service unit."
    overrides=$(systemctl show -p DropInPaths --value "$name.service")
    [[ -z $overrides ]] || fail "Unexpected service overrides."
    flags=
    if grep -Fxq "ExecStart=$bin resume --docker-inventory --service-controls" "$unit"; then
        flags=' --docker-inventory --service-controls'
    elif grep -Fxq "ExecStart=$bin resume --docker-inventory" "$unit"; then
        flags=' --docker-inventory'
    fi
    previous=
    for variant in on off legacy; do
        # Compare the installed file byte for byte. Only strip the new
        # sandbox directives from our template to recognize older units.
        if render "$variant" | cmp -s - "$unit" ||
            render "$variant" | sed '/^ProtectClock=yes$/,/^SystemCallFilter=~@mount$/d' | cmp -s - "$unit"; then
            previous=$variant
            break
        fi
    done
    [[ -n $previous ]] || fail "Custom service unit preserved."
    if [[ $history == auto && $previous == off ]]; then history=off; fi
    render "$history" > service.unit
    systemctl is-active "$name.service" || fail "Start the installed service first."
    [[ ! -e $state/leave.request && ! -L $state/leave.request ]] || fail "Leave requested."
    chmod 700 "$src"
    "$src" check-config | grep -Fx 'Configuration and member identity valid.' ||
        fail "Cannot validate installed membership."
    "$src" --version
    unit_change=0
    cmp -s service.unit "$unit" || unit_change=1
    if (( ! unit_change )) && cmp -s "$src" "$bin"; then
        echo "This binary is already installed. No restart needed."
        exit 0
    fi
    work=$(mktemp -d "$bin.update.XXXXXXXX")
    unit_work=
    restore() {
        trap - EXIT HUP INT TERM
        if [[ -n $unit_work && -f $unit_work/previous && ! $unit_work/previous -ef $unit ]]; then
            mv -fT "$unit_work/previous" "$unit" || fail "Restore unit from $unit_work/previous."
            systemctl daemon-reload || fail "Previous unit restored. Reload systemd."
        fi
        if [[ -f $work/previous && ! $work/previous -ef $bin ]]; then
            echo "Update failed. Restoring previous binary." >&2
            mv -fT "$work/previous" "$bin" || fail "Restore failed. Backup retained at $work/previous."
            systemctl restart "$name.service" || fail "Previous binary restored. Check service status."
        fi
        if ((made_cache)); then clear_history; fi
        if [[ -n $unit_work ]]; then rm -rf -- "$unit_work"; fi
        rm -rf -- "$work"
        exit 1
    }
    trap restore EXIT
    trap 'exit 1' HUP INT TERM
    prepare_history
    if ((unit_change)); then
        unit_work=$(mktemp -d "$unit.update.XXXXXXXX")
        install -m 644 service.unit "$unit_work/$name.service"
        ln "$unit" "$unit_work/previous"
    fi
    install -m 755 "$src" "$work/new"
    cmp -s "$src" "$work/new"
    ln "$bin" "$work/previous"
    mv -fT "$work/new" "$bin"
    if ((unit_change)); then
        mv -fT "$unit_work/$name.service" "$unit"
        systemd-analyze verify "$unit"
        systemctl daemon-reload
    fi
    systemctl restart "$name.service"
    connected || fail "Fleet reconnection was not confirmed."
    trap - EXIT HUP INT TERM
    if [[ -n $unit_work ]]; then rm -rf -- "$unit_work"; fi
    rm -rf -- "$work"
    if [[ $history == off ]]; then clear_history; fi
    echo "Service updated. Fleet tunnel reconnected."
    exit 0
fi

flags=
case "${1-}" in
    host) ;;
    inventory) flags=' --docker-inventory' ;;
    controls) flags=' --docker-inventory --service-controls' ;;
    *) fail "Unknown installation mode." ;;
esac
for path in "$unit" "$unit.d" "$bin" "$etc" "$state"; do
    [[ ! -e $path && ! -L $path ]] || fail "Existing $path preserved. First installation only."
done
load=$(systemctl show -p LoadState --value "$name.service") || [[ $load == not-found ]]
[[ $load == not-found ]] || fail "A system service already exists."
prepare_stage
[[ -d $stage && ! -L $stage && $(stat -c %u:%a "$stage") == 0:700 ]] || fail "Unsafe staging directory."
[[ -f $stage/join.lock && ! -L $stage/join.lock ]] || fail "Missing staging lock."
exec 9<"$stage/join.lock"
flock -n 9 || fail "Stop the old foreground test with Ctrl+C, then retry."
[[ ! -e $stage/var/lib/$name/leave.request && ! -L $stage/var/lib/$name/leave.request ]] ||
    fail "Leave requested. Refusing installation."
# First install copies only the original enrollment. Never drop a renewed pin.
for record in elite.required elite.pin; do
    path=$stage/var/lib/$name/$record
    [[ ! -e $path && ! -L $path ]] || fail "Staged renewal state requires separate recovery."
done
config=$stage/etc/$name/config.yaml
identity=$stage/var/lib/$name/identity.json
prepare_membership
[[ -f $identity && -f $config ]] || fail "No staged enrollment."
chmod 700 "$src"
"$src" check-config --root "$stage" | grep -Fx 'Configuration and member identity valid.' ||
    fail "Could not validate staged membership."
render "$history" > service.unit
grep -Fxq "ExecStart=$bin resume$flags" service.unit || fail "Unexpected service template."

# Only files created by this installation are eligible for rollback.
made_etc=0 made_state=0 made_bin=0 made_unit=0 enabling=0
rollback() {
    local rc=$?
    trap - EXIT
    set +e
    if ((enabling)); then
        systemctl disable --now "$name.service" || {
            echo "Could not disable the service. Installed files retained for recovery." >&2
            exit 1
        }
    fi
    if ((made_unit)); then rm -f -- "$unit"; systemctl daemon-reload; fi
    if ((made_bin)); then rm -f -- "$bin"; fi
    if ((made_cache)); then clear_history; fi
    if ((made_state)); then rm -f -- "$state/identity.json"; rmdir "$state"; fi
    if ((made_etc)); then rm -f -- "$etc/config.yaml"; rmdir "$etc"; fi
    echo "Installation failed. The staging identity is intact." >&2
    exit "$rc"
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 755 "$etc"
made_etc=1
mkdir -m 700 "$state"
made_state=1
prepare_history
install -m 600 "$identity" "$state/identity.json"
install -m 644 "$config" "$etc/config.yaml"
made_bin=1
install -m 755 "$src" "$bin"
cmp -s "$src" "$bin"
"$bin" check-config | grep -Fx 'Configuration and member identity valid.' ||
    fail "Could not validate installed membership."
made_unit=1
install -m 644 service.unit "$unit"
systemd-analyze verify "$unit"
systemctl daemon-reload
[[ $(systemctl show -p FragmentPath --value "$name.service") == "$unit" ]] ||
    fail "Service unit shadowed."
overrides=$(systemctl show -p DropInPaths --value "$name.service")
[[ -z $overrides ]] ||
    fail "Unexpected service overrides."
enabling=1
systemctl enable --now "$name.service"
sleep 2
systemctl is-enabled "$name.service"
systemctl is-active "$name.service"
connected || fail "First installation did not reconnect to Fleet."
trap - EXIT HUP INT TERM
echo "Service installed. Fleet tunnel reconnected."

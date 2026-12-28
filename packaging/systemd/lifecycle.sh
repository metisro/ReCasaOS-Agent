# Sourced by install.sh under its systemd directory lock. No user paths.
action=$1
units=${unit%/*}
sbin=/usr/local/sbin
service=$name.service
timer=$name-apt-refresh.timer
refresh=$name-apt-refresh.service
apt=$name-apt
power=$name-power
paths=("$bin" "$unit" "$sbin/$apt" "$sbin/$power" "$units/$timer" "$units/$refresh")
modes=(755 644 700 700 644 644)
absent() { [[ ! -e $1 && ! -L $1 ]]; }
regular() {
    [[ ! -L $1 && -f $1 && $(stat -c %u:%a:%h "$1") == "0:$2:1" ]] ||
        fail "Unexpected ownership, permissions or file type for ${1##*/}."
}
idle() {
    local state
    state=$(systemctl show -p ActiveState --value "$1") || [[ $state == inactive ]] ||
        fail "Cannot check $1."
    [[ $state == inactive || $state == failed ]] || fail "$1 is busy. Retry later."
}
check_jobs() {
    local job status
    for job in "$apt.service" "$power.timer" "$power.service" "$refresh"; do idle "$job"; done
    if ! absent "$base/$apt"; then
        status=$("$base/$apt" status) || fail "Check APT status locally."
        case $status in
            "APT checks disabled."|"APT checks enabled. Update state: idle"|"APT checks enabled. Update state: succeeded") ;;
            *) fail "Resolve the package approval or transaction before proceeding." ;;
        esac
    else
        absent "$state/apt.state" || fail "APT state without a helper."
    fi
}
check_unit() {
    local file=$1 load overrides
    absent "$units/$file.d" || fail "Unit overrides preserved."
    overrides=$(systemctl show -p DropInPaths --value "$file") || fail "Cannot inspect unit overrides."
    [[ -z $overrides ]] || fail "Unit overrides preserved."
    if absent "$units/$file"; then
        load=$(systemctl show -p LoadState --value "$file") || [[ $load == not-found ]]
        [[ $load == not-found ]] || fail "Another unit exists."
    else
        [[ $(systemctl show -p FragmentPath --value "$file") == "$units/$file" ]] ||
            fail "Unexpected unit location."
    fi
}
# Hash only fixed file names. Never source a manifest or pass it to sha256sum -c.
manifest() {
    local file
    (
        cd "$1"
        for file in "$name" "$service" "$apt" "$power" "$timer" "$refresh" timer-state; do
            if ! absent "$file"; then sha256sum "$file" || exit 1; fi
        done
        sha256sum "$state/identity.json" "$etc/config.yaml"
    )
}
if ! absent "$stage"; then
    [[ -d $stage && ! -L $stage && $(stat -c %u:%a "$stage") == 0:700 ]] || fail "Unsafe staging directory."
    [[ -f $stage/join.lock && ! -L $stage/join.lock ]] || fail "Unsafe staging lock."
    exec 9<"$stage/join.lock"
    flock -n 9 || fail "Stop staging first."
fi
absent "$state/leave.request" || fail "Leave requested."
regular "$state/identity.json" 600
regular "$etc/config.yaml" 644
if [[ $action == restore ]]; then
    [[ -d $recovery && ! -L $recovery && $(stat -c %u:%a "$recovery") == 0:700 ]] ||
        fail "Expected a private recovery directory."
    regular "$recovery/manifest" 600
    regular "$recovery/timer-state" 600
    base=$recovery
    template=$base/$service
    agent=$base/$name
else
    absent "$recovery" || fail "Recovery files present. Use --restore."
    base=$sbin
    template=$unit
    agent=$bin
fi
for i in "${!paths[@]}"; do
    path=${paths[i]}
    saved=$recovery/${path##*/}
    if ! absent "$path"; then regular "$path" "${modes[i]}"; fi
    if [[ $action == restore ]]; then
        if ! absent "$saved"; then regular "$saved" "${modes[i]}"; fi
        absent "$path" || cmp -s "$path" "$saved" || fail "Conflicting installed file preserved."
    fi
done
if [[ $action == restore ]]; then
    manifest "$recovery" | cmp -s - "$recovery/manifest" || fail "Recovery files or enrollment changed."
fi
regular "$agent" 755
regular "$template" 644
# Accept only current packaged units and the six supported mode/history pairs.
known=0
for flags in '' ' --docker-inventory' ' --docker-inventory --service-controls'; do
    for variant in on off; do
        if render "$variant" | cmp -s - "$template"; then known=1; fi
    done
done
((known)) || fail "Custom or earlier service unit preserved. Check the installed version."
"$agent" check-config | grep -Fxq 'Configuration and member identity valid.' || fail "Cannot validate enrollment."
check_unit "$service"
timer_state=absent
source_units=${template%/*}
if ! absent "$source_units/$timer" || ! absent "$source_units/$refresh"; then
    regular "$base/$apt" 700
    for file in "$timer" "$refresh"; do
        cmp -s "$file" "$source_units/$file" || fail "Custom or incomplete refresh units preserved."
        check_unit "$file"
    done
    if [[ $action == restore ]]; then
        timer_state=$(<"$recovery/timer-state")
        [[ $timer_state == enabled || $timer_state == disabled ]] || fail "Invalid timer state."
    else
        timer_state=$(systemctl show -p UnitFileState --value "$timer")
        case $timer_state in
            enabled) systemctl is-active --quiet "$timer" || fail "Check the enabled timer first." ;;
            disabled) idle "$timer" ;;
            *) fail "Unexpected timer configuration." ;;
        esac
    fi
else
    # Another unit with the same name must not lose its helper.
    check_unit "$timer"
    check_unit "$refresh"
    idle "$timer"
fi
check_jobs
if [[ $action != restore ]]; then
    [[ $(systemctl show -p UnitFileState --value "$service") == enabled ]] ||
        fail "Expected the standard enabled service."
    if [[ $action == check ]]; then
        systemctl is-active --quiet "$service" || fail "Agent inactive."
        "$bin" --version
        echo "Service files and membership valid. Refresh timer: $timer_state. No changes."
        exit 0
    fi

    # Finish a verified local copy before stopping anything. An interrupted
    # removal can be recovered even when only some originals remain.
    tmp=$(mktemp -d "$recovery.tmp.XXXXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    for path in "${paths[@]}"; do
        if ! absent "$path"; then
            cp -p -- "$path" "$tmp/"
            cmp -s "$path" "$tmp/${path##*/}" || fail "Recovery copy failed."
        fi
    done
    echo "$timer_state" > "$tmp/timer-state"
    manifest "$tmp" > "$tmp/manifest"
    mv -T "$tmp" "$recovery"
    trap 'echo "Removal incomplete. Recovery copy retained. Use --restore." >&2' EXIT
    if [[ $timer_state == enabled ]]; then systemctl disable --now "$timer"; fi
    systemctl disable --now "$service"
    idle "$service"
    if [[ $timer_state != absent ]]; then idle "$timer"; fi
    check_jobs
    manifest "$recovery" | cmp -s - "$recovery/manifest" || fail "Recovery files or enrollment changed."
    for path in "${paths[@]}"; do
        saved=$recovery/${path##*/}
        if ! absent "$saved"; then
            cmp -s "$path" "$saved" || fail "Installed file changed."
            rm -- "$path"
        fi
    done
    systemctl daemon-reload
    trap - EXIT
    echo "Service uninstalled. Private state retained locally. Use --restore to resume."
    exit 0
fi

# Retry safely after partial removal or restore. Never overwrite another file.
trap 'echo "Restore incomplete. Recovery copy retained." >&2' EXIT
for i in "${!paths[@]}"; do
    path=${paths[i]}
    saved=$recovery/${path##*/}
    if ! absent "$saved" && absent "$path"; then
        tmp=$(mktemp "$path.restore.XXXXXXXX")
        install -m "${modes[i]}" "$saved" "$tmp"
        cmp -s "$saved" "$tmp"
        mv -nT "$tmp" "$path"
        absent "$tmp" || fail "Restore destination changed. Existing file preserved."
    fi
done
systemd-analyze verify "$unit"
systemctl daemon-reload
check_unit "$service"
if [[ $timer_state != absent ]]; then
    check_unit "$timer"
    check_unit "$refresh"
fi
if ! systemctl enable --now "$service" || ! connected; then
    systemctl disable --now "$service"
    fail "Fleet reconnection failed. Check connectivity and retry --restore."
fi
if [[ $timer_state == enabled ]]; then
    systemctl enable --now "$timer"
    systemctl is-active --quiet "$timer"
fi
# Retire the copy only after reconnection. Keep unrelated files untouched.
retired=$(mktemp -d "$recovery.done.XXXXXXXX")
mv -T "$recovery" "$retired"
trap - EXIT
for path in "${paths[@]}"; do rm -f -- "$retired/${path##*/}"; done
rm -- "$retired/manifest" "$retired/timer-state"
rmdir "$retired" || echo "Additional files preserved in $retired." >&2
echo "Service restored. Fleet tunnel reconnected."

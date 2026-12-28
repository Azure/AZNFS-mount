#!/bin/bash
# Exercise the package hooks in a temporary tree without root or a running systemd.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
trap 'echo "FAIL at line $LINENO" >&2' ERR
lib=$root/usr/libexec/nfs-foresight
gate=$lib/foresight-gate.sh
public=$root/usr/sbin/nfs-foresight
unit=$root/lib/systemd/system/nfs-foresight.service
config=$root/etc/nfs-foresight
data=$root/opt/microsoft/aznfs/data
mkdir -p "$lib" "$data" "$root"/{bin,run,usr/sbin,sys/kernel/btf,etc/systemd/system,lib/systemd/system}
export PATH="$root/bin:$PATH" root kernel=6.8.0
if ! command -v flock >/dev/null; then
    echo 'SKIP: lock contention (no flock)'
    printf '#!/bin/bash\nexit 0\n' > "$root/bin/flock"
fi
cat > "$root/bin/uname" <<'SH'
#!/bin/bash
echo "$kernel"
SH
cat > "$root/bin/systemctl" <<'SH'
#!/bin/bash
echo "$*" >> "$root/calls"
if [[ $1 == "${fail:-}" ]]; then echo "failed $1" >&2; exit 1; fi
case "$1" in
    enable) touch "$root/boot" ;;
    disable) rm -f "$root/boot" ;;
    start) echo 100 > "$root/running" ;;
    stop) rm -f "$root/running" ;;
    is-active) [[ -e $root/running ]] ;;
    is-enabled) [[ -e $root/boot ]] ;;
    show) if [[ -e $root/running ]]; then cat "$root/running"; else echo 0; fi ;;
esac
SH
cat > "$root/bin/sleep" <<'SH'
#!/bin/bash
case ${startup:-} in
    exit) rm -f "$root/running" ;;
    restart) echo 101 > "$root/running" ;;
esac
SH
cat > "$lib/nfs-foresight" <<'SH'
#!/bin/bash
if [[ ${1:-} == --status ]]; then
    if [[ -z ${startup:-} ]]; then echo 'live: ready=1 mode=observe'; fi
    exit 0
fi
printf '%s\n' "${0##*/}" "$@"
SH
cp "$lib/nfs-foresight" "$lib/nfs-foresight-legacy"
echo '[Service]' > "$lib/nfs-foresight.service"
echo defaults > "$lib/foresight.conf"
sed -e "s|^\\([A-Z_]*=\\)/|\\1$root/|" -e "s| /sys/| $root/sys/|g" \
    -e "s|\"/etc/|\"$root/etc/|g" -e "s|\"/run/|\"$root/run/|g" \
    "$repo/packaging/aznfs/foresight/foresight-gate.sh" > "$gate"
chmod +x "$root/bin/"* "$gate" "$lib/nfs-foresight" "$lib/nfs-foresight-legacy"

# Installation must not depend on the currently booted kernel or start a stopped unit.
"$gate" install
[[ $(cat "$root/calls") == $'daemon-reload\ntry-restart nfs-foresight.service' ]]
rc=0; "$public" 2>/dev/null || rc=$?
[[ $rc == 78 ]]
touch "$root/sys/kernel/btf/vmlinux"
rc=0; kernel=5.11.0 "$public" 2>/dev/null || rc=$?
[[ $rc == 78 ]]
[[ $(kernel=4.18.0-477 "$public" remove) == $'nfs-foresight-legacy\nremove' ]]
[[ $(kernel=5.12.0 "$public" install 'one argument') == $'nfs-foresight\ninstall\none argument' ]]
echo 'PASS: runtime selection and command arguments'

poll() { : > "$root/calls"; "$gate" apply 2> "$root/log"; }
request() { printf 'nfs-foresight_mode=%s\n' "$1" > "$data/config"; }
running() { [[ -e $root/boot && -e $root/running && $(cat "$config/enabled") == "$1" ]]; }
stopped() { [[ ! -e $root/boot && ! -e $root/running && $(cat "$config/enabled") == 0 ]]; }
printf 'AUTO_UPDATE_AZNFS=false\n#nfs-foresight_mode=ACTIVE\n' > "$data/config"
poll
[[ ! -s $root/calls && ! -s $root/log ]]
printf 'nfs-foresight_mode=STOPPED\r\n nfs-foresight_mode = active  # opt in' > "$data/config"
cp "$data/config" "$root/original"
poll; running 1
cmp "$data/config" "$root/original"
request OBSERVER; poll; running 0
request STOPPED; poll; stopped
request OBSERVER; poll; running 0
request ACTIVE; poll; running 1
rm "$root/boot" "$root/running"
echo 0 > "$config/enabled"
"$gate" install
poll; stopped
[[ ! -s $root/calls ]]
request 'A CTIVE'
if poll; then exit 1; fi
grep -q 'expected ACTIVE' "$root/log"
if poll; then exit 1; fi
[[ ! -s $root/log && ! -s $root/calls ]]
rm "$data/config"
poll; stopped
request ACTIVE; poll; stopped
echo 'PASS: one-shot modes, invalid input, manual overrides and upgrade'

request STOPPED; poll
request OBSERVER
if startup='exit' poll; then exit 1; fi
[[ ! -e $root/running ]]
if startup='restart' poll; then exit 1; fi
startup=idle poll; running 0
poll; [[ ! -s $root/calls ]]
rm "$root/boot"
request ACTIVE
if fail=enable poll; then exit 1; fi
[[ ! -e $root/boot && -e $root/running && $(cat "$config/enabled") == 0 ]]
poll; running 1
request STOPPED
: > "$root/calls"
"$gate" install 2> "$root/log"
stopped
if grep -q '^try-restart ' "$root/calls"; then exit 1; fi
# An already applied STOPPED must not suppress refresh of a manually started daemon.
touch "$root/running"
: > "$root/calls"
"$gate" install
grep -q '^try-restart ' "$root/calls"
[[ -e $root/running ]]
rm "$root/running"
echo 'PASS: delayed startup failure, idle recovery, failed enable and pending stop on upgrade'

for action in enable start is-active; do
    request ACTIVE
    if fail=$action poll; then exit 1; fi
    grep -q "failed $action" "$root/log"
    if fail=$action poll; then exit 1; fi
    [[ -s $root/calls && ! -s $root/log ]]
    request STOPPED; poll; stopped
done
for action in stop disable; do
    request ACTIVE; poll
    request STOPPED
    if fail=$action poll; then exit 1; fi
    [[ $(cat "$config/enabled") == 0 ]]
    if [[ $action == disable ]]; then [[ ! -e $root/running ]]; else [[ ! -e $root/boot ]]; fi
    poll; stopped
done
request ACTIVE
if [[ ! -e $root/bin/flock ]]; then
    ( flock -x 8; poll; [[ ! -s $root/calls ]] ) 8>>"$root/run/aznfs-foresight.lock"
fi
mkdir "$root/saved-state"
mv "$data/nfs-foresight.applied" "$root/saved-state/"
mkdir "$data/nfs-foresight.applied"
if poll; then exit 1; fi
[[ ! -s $root/calls ]]
stopped
rmdir "$data/nfs-foresight.applied"
mv "$root/saved-state/nfs-foresight.applied" "$data/"
export real_mv
real_mv=$(command -v mv)
cat > "$root/bin/mv" <<'SH'
#!/bin/bash
if [[ $3 == */nfs-foresight.applied && $(cat "$2") == ACTIVE ]]; then exit 1; fi
exec "$real_mv" "$@"
SH
chmod +x "$root/bin/mv"
if poll; then exit 1; fi
running 1
rm "$root/bin/mv"
request STOPPED; poll; stopped
request ACTIVE
poll; running 1
echo 0 > "$config/enabled"
mkdir "$root/payload"
mv "$lib/nfs-foresight" "$lib/nfs-foresight-legacy" "$root/payload/"
"$gate" install
stopped
mv "$root/payload/"* "$lib/"
"$gate" install
poll; running 0
# Losing and regaining the runtime restores the service, not the last request.
rm "$root/running"
"$gate" remove; "$gate" install
[[ -e $root/boot && ! -e $root/running ]]
request STOPPED; poll; stopped
echo 100 > "$root/running"
"$gate" remove; stopped
"$gate" install
[[ ! -e $root/boot && -e $root/running ]]
rm "$root/running"
"$gate" install; stopped
request ACTIVE; poll
"$gate" remove
request STOPPED
: > "$root/calls"
"$gate" install 2> "$root/log"; stopped
if grep -q '^start ' "$root/calls"; then exit 1; fi
# A failure first seen by the package manager must still reach the watchdog's log.
request ACTIVE
fail=start "$gate" install 2> "$root/log"
if fail=start poll; then exit 1; fi
grep -q 'failed start' "$root/log"
request STOPPED; poll; stopped
echo 'PASS: retries, superseded requests, failed state persistence and payload replacement'

request OBSERVER
kernel=5.11.0 poll
[[ -e $root/boot && ! -e $root/running && $(cat "$config/enabled") == 0 ]]
request STOPPED; poll; stopped
request ACTIVE
ln -s /dev/null "$root/etc/systemd/system/nfs-foresight.service"
if poll; then exit 1; fi
[[ ! -s $root/calls ]]
stopped
rm "$root/etc/systemd/system/nfs-foresight.service"
"$gate" install
running 1
request STOPPED; poll; stopped
rm "$data/config"
echo 'PASS: unsupported kernel, mask and preconfigured installation'

# A failed stop must abort removal before any other service or file is touched.
check_failed_stop() {
    : > "$root/calls"
    if fail=stop "$@" 2> "$root/log"; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
    [[ $(grep -v '^is-' "$root/calls") == 'stop nfs-foresight.service' && -f $unit && -L $public ]]
}
sed -e "s|/usr/libexec/|$root/usr/libexec/|g" -e "s|/opt/microsoft/|$root/opt/microsoft/|g" \
    -e '/^flag_file=/,$d' "$repo/packaging/aznfs/DEBIAN/prerm" > "$root/prerm"
sed -n '/^%preun$/,/^%postun$/p' "$repo/packaging/aznfs/RPM/aznfs.spec" |
    sed -e '1d;$d' -e "s|/usr/libexec/|$root/usr/libexec/|g" \
        -e "s|/opt/microsoft/|$root/opt/microsoft/|g" > "$root/preun"
fail=try-restart "$gate" install 2> "$root/log"
check_failed_stop "$gate" remove
check_failed_stop bash "$root/prerm" remove
check_failed_stop bash "$root/preun" 0
echo 'PASS: optional refresh and failed removal through both package hooks'

# Operator settings survive an upgrade and a removal.
echo custom > "$config/foresight.conf"
echo 1 > "$config/enabled"
"$gate" install
[[ $(cat "$config/foresight.conf") == custom && $(cat "$config/enabled") == 1 ]]
"$gate" remove
[[ ! -L $public && ! -e $unit ]]
[[ $(cat "$config/foresight.conf") == custom && $(cat "$config/enabled") == 1 ]]
echo 'PASS: upgrade and configuration retention'

for path in "$public" "$root/etc/systemd/system/nfs-foresight.service" "$unit"; do
    echo standalone > "$path"
    : > "$root/calls"
    "$gate" install 2> "$root/log"
    "$gate" remove 2>> "$root/log"
    request ACTIVE
    if poll; then exit 1; fi
    rm "$data/config"
    [[ ! -s $root/calls && $(cat "$path") == standalone ]]
    rm "$path"
done
"$gate" install
echo replacement > "$unit"
: > "$root/calls"
"$gate" install 2> "$root/log"
"$gate" remove 2>> "$root/log"
[[ ! -s $root/calls && $(cat "$unit") == replacement ]]
echo 'PASS: standalone and replaced units'

if command -v dpkg >/dev/null; then
    cat > "$root/bin/dpkg-query" <<'SH'
#!/bin/bash
echo 2.0-1
SH
    chmod +x "$root/bin/dpkg-query"
    rm "$unit"
    "$gate" install
    bash "$root/prerm" upgrade 2.1-1
    [[ -L $public && -f $unit ]]
    check_failed_stop bash "$root/prerm" upgrade 1.9-1
    bash "$root/prerm" upgrade 1.9-1
    [[ ! -L $public && ! -e $unit && $(cat "$config/foresight.conf") == custom ]]
    echo 'PASS: Debian upgrade and downgrade'
fi

# RPM postun must work after the gate has already been erased.
sed -n '/^elif .*foresight-gate.sh/,$p' "$repo/packaging/aznfs/RPM/aznfs.spec" |
    sed -e '1s/^elif /if /' -e "s|/usr/|$root/usr/|g" -e "s|/lib/systemd/|$root/lib/systemd/|g" \
        -e "s|/etc/systemd/|$root/etc/systemd/|g" -e "s|/run/systemd/|$root/run/systemd/|g" \
        -e "s|/opt/|$root/opt/|g" -e "s|/etc/nfs-|$root/etc/nfs-|g" > "$root/downgrade"
rm -f "$unit"
"$gate" install
echo replacement > "$unit"
: > "$root/calls"
mv "$gate" "$root/saved"
bash "$root/downgrade"
[[ ! -s $root/calls && $(cat "$unit") == replacement ]]
mv "$root/saved" "$gate"
rm "$unit"
"$gate" install
rm "$gate"
touch "$root/boot" "$root/running"
bash "$root/downgrade"
[[ $(cat "$data/nfs-foresight.restore") == 'enable start' ]]
[[ ! -L $public && ! -e $unit && $(cat "$config/foresight.conf") == custom ]]
echo 'PASS: RPM downgrade with and without a replacement unit'

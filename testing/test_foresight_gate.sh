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
mkdir -p "$lib" "$root"/{bin,usr/sbin,sys/kernel/btf,etc/systemd/system,lib/systemd/system}
export PATH="$root/bin:$PATH" root kernel=6.8.0
cat > "$root/bin/uname" <<'SH'
#!/bin/bash
echo "$kernel"
SH
cat > "$root/bin/systemctl" <<'SH'
#!/bin/bash
echo "$*" >> "$root/calls"
[[ $1 != "${fail:-}" ]]
SH
cat > "$lib/nfs-foresight" <<'SH'
#!/bin/bash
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

# A failed stop must abort removal before any other service or file is touched.
check_failed_stop() {
    : > "$root/calls"
    if fail=stop "$@" 2> "$root/log"; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
    [[ $(cat "$root/calls") == 'stop nfs-foresight.service' && -f $unit && -L $public ]]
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

# Upgrade from the previous direct-link layout, keeping operator settings.
ln -sfn "$lib/nfs-foresight" "$public"
cp "$lib/nfs-foresight.service" "$unit"
echo custom > "$config/foresight.conf"
echo 1 > "$config/enabled"
"$gate" install
[[ $(readlink "$public") == "$gate" ]]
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
        -e "s|/etc/systemd/|$root/etc/systemd/|g" -e "s|/run/systemd/|$root/run/systemd/|g" > "$root/downgrade"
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
bash "$root/downgrade"
[[ ! -L $public && ! -e $unit && $(cat "$config/foresight.conf") == custom ]]
echo 'PASS: RPM downgrade with and without a replacement unit'

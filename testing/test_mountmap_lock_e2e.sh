#!/bin/bash
# --------------------------------------------------------------------------------------------
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License. See License.txt in the project root for license information.
# --------------------------------------------------------------------------------------------
#
# End-to-end test for the NFSv4 watchdog mountmap locking, with REAL Azure Files
# NFSv4 mounts made through an installed AZNFS package.
#
# Workers mount and unmount the share in parallel, each on its own mount point,
# while aznfswatchdogv4 is restarted, or stopped and started again, every few
# seconds. If the watchdog sets the immutable flag on a mountmap without holding
# the mountmap lock, a mount helper's update of that mountmap fails with EPERM
# and the mount helper reports it ("Operation not permitted", "MOUNTMAPv4 may be
# in inconsistent state", "failed to update ...mountmapv4").
#
# The race window is short, so this test does not hit an unfixed watchdog on
# every run. testing/test_mountmap_lock.sh is the deterministic regression test,
# this one checks the locking holds up with real mounts.
#
# After every restart the test checks that a new watchdog process is running,
# and that a mount made right after succeeds.
#
# TLS mounts only. A non-TLS mount of an endpoint that is already mounted does
# not update its mountmap, so it would not exercise the locking.
# testing/test_mountmap_lock.sh covers the non-TLS mountmap.
#
# Must run as root. Like testscript.sh, when RELEASE_NUMBER is set it installs
# that AZNFS release first and removes it again at the end, it refuses to run
# then if AZNFS is already installed. Otherwise it tests the AZNFS version
# already installed, and leaves it installed. Either way it only creates mount
# points under a new directory in /mnt and restarts aznfswatchdogv4, and leaves
# no mount behind.
#
# Usage: sudo NFSV4_STORAGE_ACCOUNTS="<account> [...]" ./testing/test_mountmap_lock_e2e.sh
#
# RELEASE_NUMBER             AZNFS release to install for the test and remove
#                            afterwards.
# NFSV4_STORAGE_ACCOUNTS     Space-separated Azure Files storage accounts with an
#                            NFS file share named githubtest. The first one is
#                            used.
# AZNFS_LOCK_E2E_SHARE       Share to mount instead, <host>:/<account>/<share>.
# AZNFS_LOCK_E2E_OPTIONS     Mount options, default vers=4,minorversion=1,sec=sys.
#                            nconnect is left out by default, the kernels of
#                            some supported distros (f.e. RHEL 7) lack it.
# AZNFS_LOCK_E2E_SECS        Seconds to run, default 120.
# AZNFS_LOCK_E2E_WORKERS     Parallel mount workers, default 10.
#
DURATION=${AZNFS_LOCK_E2E_SECS:-120}
WORKERS=${AZNFS_LOCK_E2E_WORKERS:-10}
OPTIONS=${AZNFS_LOCK_E2E_OPTIONS:-vers=4,minorversion=1,sec=sys}
MOUNTMAPv3=/opt/microsoft/aznfs/data/mountmap
MOUNTMAPv4=/opt/microsoft/aznfs/data/mountmapv4
MOUNTMAPv4NOTLS=/opt/microsoft/aznfs/data/mountmapv4notls
WATCHDOG=aznfswatchdogv4

if [[ "$OPTIONS" == *notls* ]]; then
    echo "notls is not supported, this test needs TLS mounts."
    exit 1
fi

# Mount helper output when an update of a mountmap was refused.
MOUNTMAP_ERRORS='Operation not permitted|inconsistent state|failed to update .*mountmap|failed to add to .*mountmap|Failed to touch'

# Mount helper refusing to mount while the watchdog is stopped, expected here.
WATCHDOG_DOWN='service not running'

# A single mount is not expected to take longer than this.
MOUNT_TIMEOUT=120

#
# Nor a single unmount. A hard mount's unmount can otherwise wait for the
# server indefinitely, and with it the test.
#
UMOUNT_TIMEOUT=30

if [ "$(id -u)" != "0" ]; then
    echo "Must be run as root."
    exit 1
fi

for cmd in mount umount mountpoint systemctl timeout lsattr pgrep; do
    if ! command -v $cmd >/dev/null 2>&1; then
        echo "'$cmd' is not installed, cannot run the test."
        exit 1
    fi
done

for var in DURATION WORKERS; do
    if ! [[ "${!var}" =~ ^[1-9][0-9]*$ ]]; then
        echo "Invalid $var '${!var}', must be a positive number."
        exit 1
    fi
done

if [ -n "$AZNFS_LOCK_E2E_SHARE" ]; then
    SHARE=$AZNFS_LOCK_E2E_SHARE
else
    read -r account _ <<< "$NFSV4_STORAGE_ACCOUNTS"
    if [ -z "$account" ]; then
        echo "Set NFSV4_STORAGE_ACCOUNTS (or AZNFS_LOCK_E2E_SHARE) to the share to mount."
        exit 1
    fi
    SHARE="${account}.file.core.windows.net:/${account}/githubtest"
fi

INSTALLED_BY_TEST=

#
# Same as testscript.sh. Refuses to install over an AZNFS that is already
# there, the test removes what it installed at the end and must not remove an
# installation it did not make.
#
install_release()
{
    local release_url="https://github.com/Azure/AZNFS-mount/releases/download/${RELEASE_NUMBER}/aznfs_install.sh"

    if [ -e /sbin/mount.aznfs ]; then
        echo "AZNFS is already installed. Remove it, or unset RELEASE_NUMBER to test the installed version."
        exit 1
    fi

    if ! command -v wget >/dev/null 2>&1; then
        echo "'wget' is not installed, cannot install AZNFS ${RELEASE_NUMBER}."
        exit 1
    fi

    echo "Installing AZNFS ${RELEASE_NUMBER} from $release_url"
    export AZNFS_NONINTERACTIVE_INSTALL=1

    # pipefail, else a failed download runs an empty script and succeeds.
    if ! (set -o pipefail; wget -O - -q "$release_url" | bash); then
        echo "[ERROR] Not able to install AZNFS ${RELEASE_NUMBER}."
        exit 1
    fi
    INSTALLED_BY_TEST=1
}

has_entries()
{
    [ -f "$1" ] && grep -q '^[^[:space:]]' "$1"
}

#
# Like testscript.sh. Package removal refuses to proceed while a mountmap has
# entries, and stops the watchdog that removes them along with the DNAT rules
# of non-TLS mounts, so first give the watchdog the time to remove the ones for
# the share this test unmounted.
#
remove_release()
{
    local distro_id i rc

    for ((i = 0; i < 60; i++)); do
        has_entries "$MOUNTMAPv4" || has_entries "$MOUNTMAPv4NOTLS" || has_entries "$MOUNTMAPv3" || break
        sleep 2
    done

    #
    # Not removed then. The package's removal checks only some of the
    # mountmaps, and would leave the DNAT rules of non-TLS mounts behind.
    #
    if has_entries "$MOUNTMAPv4" || has_entries "$MOUNTMAPv4NOTLS" || has_entries "$MOUNTMAPv3"; then
        echo "[ERROR] Mountmaps still have entries, not removing AZNFS ${RELEASE_NUMBER}."
        return 1
    fi

    if [ -f /etc/centos-release ]; then
        distro_id="centos"
    else
        distro_id=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"' | tr '[:upper:]' '[:lower:]')
    fi

    case "$distro_id" in
        ubuntu|debian)
            apt-get purge -y aznfs ;;
        centos|rocky|rhel|almalinux|ol|azurelinux|mariner)
            yum remove -y aznfs ;;
        sles|suse|opensuse*)
            zypper remove -y aznfs_sles ;;
        *)
            echo "[ERROR] Unknown Linux distribution '$distro_id', not able to remove AZNFS."
            return 1 ;;
    esac
    rc=$?

    if [ $rc -ne 0 ]; then
        echo "[ERROR] Not able to remove AZNFS ${RELEASE_NUMBER}, exit code $rc."
        return 1
    fi
    echo "Removed AZNFS ${RELEASE_NUMBER}."
}

#
# A new directory for every run, so the test never mounts over, or unmounts,
# anything that was there before.
#
MPROOT=$(mktemp -d /mnt/aznfs-lock-e2e.XXXXXX) || exit 1
chmod 0755 "$MPROOT"
ANCHOR="$MPROOT/anchor"
PROBE="$MPROOT/probe"
RESULTS="$MPROOT/results"
STOP="$MPROOT/stop"
mkdir -p "$ANCHOR" "$PROBE" "$RESULTS"

PASS=0
FAIL=0
FAILED_TESTS=()
WORKER_PIDS=

pass()
{
    echo "  PASS: $1"
    PASS=$((PASS + 1))
}

fail()
{
    echo "  FAIL: $1"
    FAIL=$((FAIL + 1))
    FAILED_TESTS+=("$1")
}

# Random number of tenths of a second in [$1, $2], as a sleep argument.
random_secs()
{
    local t=$(( $1 + RANDOM % ($2 - $1 + 1) ))
    echo "$((t / 10)).$((t % 10))"
}

start_watchdog()
{
    # Repeated starts must not run into the unit's start rate limit.
    systemctl reset-failed $WATCHDOG 2>/dev/null
    systemctl start $WATCHDOG
}

# MainPID of the watchdog, 0 if it is not running. (--value is too new for RHEL 7.)
watchdog_pid()
{
    systemctl show -p MainPID $WATCHDOG | cut -d= -f2
}

#
# Succeeds once a watchdog process other than $1 is active and has reached its
# main loop, the first place it runs "sleep $MONITOR_INTERVAL_SECS". Until then
# it may still be waiting for the mountmap lock, or exit.
#
watchdog_restarted()
{
    local old=$1 pid i

    for ((i = 0; i < 60; i++)); do
        pid=$(watchdog_pid)
        if [ "$pid" != 0 ] && [ "$pid" != "$old" ] && systemctl is-active -q $WATCHDOG &&
           pgrep -P "$pid" -xf "sleep $MONITOR_INTERVAL_SECS" >/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Appends "<rc> <mount helper output on one line>" to $1.
record_mount()
{
    echo "$2 $(echo "$3" | sed 's/\x1b\[[0-9;]*m//g' | tr '\n' ' ')" >> "$1"
}

#
# Unmounts $1 until nothing is mounted on it any more, retrying for a while as
# a share can still be busy right after it was mounted. Every attempt is
# bounded by UMOUNT_TIMEOUT. Fails, with the last umount error in UMOUNT_ERROR,
# if something is still mounted there, which is then left for cleanup.
#
unmount()
{
    local mp=$1 i rc

    UMOUNT_ERROR=
    for ((i = 0; i < 5; i++)); do
        mountpoint -q "$mp" || return 0
        UMOUNT_ERROR=$(timeout -s KILL $UMOUNT_TIMEOUT umount "$mp" 2>&1)
        rc=$?
        [ $rc -eq 137 ] && UMOUNT_ERROR="umount did not complete within ${UMOUNT_TIMEOUT}s"
        [ $rc -ne 0 ] && sleep 1
    done
    ! mountpoint -q "$mp"
}

CLEANUP_FAILED=

cleanup()
{
    local mp

    touch "$STOP"
    [ -n "$WORKER_PIDS" ] && wait $WORKER_PIDS 2>/dev/null

    for mp in "$MPROOT"/worker* "$PROBE"; do
        [ -d "$mp" ] || continue
        if ! unmount "$mp"; then
            echo "[ERROR] Not able to unmount $mp: $UMOUNT_ERROR"
            CLEANUP_FAILED=1
        fi
    done

    #
    # Stopped while the last mount of the endpoint goes away. The watchdog
    # otherwise may tear down the endpoint's TLS tunnel while the kernel is
    # still sending its final requests through it, which makes umount wait
    # for an RPC timeout.
    #
    if mountpoint -q "$ANCHOR"; then
        systemctl stop $WATCHDOG
        if ! unmount "$ANCHOR"; then
            echo "[ERROR] Not able to unmount $ANCHOR: $UMOUNT_ERROR"
            CLEANUP_FAILED=1
        fi
    fi
    #
    # Mounts made before the test, and any this test could not unmount, must
    # not be left without the watchdog.
    #
    if systemctl cat $WATCHDOG.service >/dev/null 2>&1 && ! start_watchdog; then
        echo "[ERROR] Not able to start $WATCHDOG again."
        CLEANUP_FAILED=1
    fi

    for mp in "$MPROOT"/worker* "$PROBE" "$ANCHOR"; do
        mountpoint -q "$mp" 2>/dev/null || rmdir "$mp" 2>/dev/null
    done
    rm -rf "$RESULTS" "$STOP"
    rmdir "$MPROOT" 2>/dev/null

    if [ -n "$INSTALLED_BY_TEST" ] && ! remove_release; then
        CLEANUP_FAILED=1
    fi

    # A test that left the machine in a bad state must not pass.
    [ -n "$CLEANUP_FAILED" ] && exit 1
}
trap cleanup EXIT

[ -n "$RELEASE_NUMBER" ] && install_release

if [ ! -x /sbin/mount.aznfs ] || ! systemctl cat $WATCHDOG.service >/dev/null 2>&1; then
    echo "AZNFS is not installed, cannot run the test."
    exit 1
fi

MONITOR_INTERVAL_SECS=$(sed -n 's/^MONITOR_INTERVAL_SECS=//p' /opt/microsoft/aznfs/common.sh)
MONITOR_INTERVAL_SECS=${MONITOR_INTERVAL_SECS:-5}

#
# Mounts and unmounts the share on its own mount point until $STOP appears or
# the time is up, recording "<rc> <mount helper output>" for every mount. A
# mount point that cannot be unmounted is recorded in umount<id> and ends the
# worker, mounting on it again would stack mounts.
#
worker()
{
    local id=$1 end=$2 mp="$MPROOT/worker$1" out rc
    mkdir -p "$mp"

    while [ ! -e "$STOP" ] && [ "$(date +%s)" -lt "$end" ]; do
        out=$(timeout -s KILL $MOUNT_TIMEOUT mount -t aznfs "$SHARE" "$mp" -o "$OPTIONS" 2>&1)
        rc=$?
        record_mount "$RESULTS/worker$id" $rc "$out"
        if ! unmount "$mp"; then
            echo "$mp: $UMOUNT_ERROR" | tr '\n' ' ' >> "$RESULTS/umount$id"
            echo >> "$RESULTS/umount$id"
            break
        fi
        sleep "0.$((RANDOM % 5))"
    done
}

#
# Mounts the share on $PROBE and unmounts it again, recording "<rc> <mount
# helper output>" in $RESULTS/probe. Fails if the mount fails or reports a
# mountmap update error, which it can do and still succeed. If $PROBE cannot be
# unmounted, that is recorded in $RESULTS/umount_probe.
#
probe_mount()
{
    local out rc

    out=$(timeout -s KILL $MOUNT_TIMEOUT mount -t aznfs "$SHARE" "$PROBE" -o "$OPTIONS" 2>&1)
    rc=$?
    record_mount "$RESULTS/probe" $rc "$out"
    if ! unmount "$PROBE"; then
        echo "$PROBE: $UMOUNT_ERROR" | tr '\n' ' ' >> "$RESULTS/umount_probe"
        echo >> "$RESULTS/umount_probe"
    fi
    [ $rc -eq 0 ] && ! grep -qE "$MOUNTMAP_ERRORS" <<< "$out"
}

echo "=== Parallel NFSv4 mounts of $SHARE while $WATCHDOG is restarted (${DURATION}s, $WORKERS workers)"

start_watchdog

#
# Kept mounted for the whole run, so the endpoint's TLS tunnel stays up and the
# workers' mounts exercise the same mountmap updates the mounts at boot do. Its
# output is checked for mountmap errors along with the other mounts'.
#
out=$(timeout -s KILL $MOUNT_TIMEOUT mount -t aznfs "$SHARE" "$ANCHOR" -o "$OPTIONS" 2>&1)
rc=$?
record_mount "$RESULTS/anchor" $rc "$out"
if [ $rc -ne 0 ]; then
    echo "$out"
    echo "Not able to mount $SHARE, cannot run the test."
    exit 1
fi

end=$(( $(date +%s) + DURATION ))
for ((i = 1; i <= WORKERS; i++)); do
    worker $i $end &
    WORKER_PIDS="$WORKER_PIDS $!"
done

restarts=0
stop_starts=0
restart_failures=0
probe_failures=0
while [ "$(date +%s)" -lt "$end" ]; do
    sleep "$(random_secs 25 50)"
    old_pid=$(watchdog_pid)
    if [ $((RANDOM % 4)) -eq 0 ]; then
        systemctl stop $WATCHDOG
        sleep "$(random_secs 5 25)"
        start_watchdog
        stop_starts=$((stop_starts + 1))
    else
        systemctl restart $WATCHDOG
        restarts=$((restarts + 1))
    fi

    # The watchdog must come back up, and a mount made right after must succeed.
    if ! watchdog_restarted "$old_pid"; then
        restart_failures=$((restart_failures + 1))
        continue
    fi
    probe_mount || probe_failures=$((probe_failures + 1))

    # Mounting on it again would stack mounts.
    [ -e "$RESULTS/umount_probe" ] && break
done

wait $WORKER_PIDS
WORKER_PIDS=

cat "$RESULTS"/anchor "$RESULTS"/worker* "$RESULTS"/probe > "$RESULTS/all" 2>/dev/null
cat "$RESULTS"/umount* > "$RESULTS/umount" 2>/dev/null
total=$(grep -c . "$RESULTS/all")
umount_failures=$(grep -c . "$RESULTS/umount")
mountmap_errors=$(grep -cE "$MOUNTMAP_ERRORS" "$RESULTS/all")
hung=$(grep -c '^137 ' "$RESULTS/all")
refused=$(grep -v '^0 ' "$RESULTS/all" | grep -vE "$MOUNTMAP_ERRORS" | grep -c "$WATCHDOG_DOWN")
other=$(grep -v '^0 ' "$RESULTS/all" | grep -vE "$MOUNTMAP_ERRORS|$WATCHDOG_DOWN" | grep -vc '^137 ')
ok=$(grep '^0 ' "$RESULTS/all" | grep -vcE "$MOUNTMAP_ERRORS")

echo "  $total mounts: $ok succeeded, $refused refused while $WATCHDOG was stopped (expected)," \
     "$mountmap_errors with mountmap update errors, $hung hung, $other failed otherwise;" \
     "$restarts watchdog restarts, $stop_starts stop/starts"

if [ $mountmap_errors -eq 0 ]; then
    pass "no mountmap update failed during $((restarts + stop_starts)) watchdog restarts"
else
    fail "$mountmap_errors mount(s) hit a mountmap update failure"
    grep -E "$MOUNTMAP_ERRORS" "$RESULTS/all" | head -5 | cut -c1-300 | sed 's/^/    /'
fi

if [ $hung -eq 0 ] && [ $other -eq 0 ]; then
    pass "no mount hung or failed for any other reason"
else
    fail "$hung mount(s) hung, $other failed for another reason"
    grep -v '^0 ' "$RESULTS/all" | grep -vE "$MOUNTMAP_ERRORS|$WATCHDOG_DOWN" | head -5 | cut -c1-300 | sed 's/^/    /'
fi

if [ $umount_failures -eq 0 ]; then
    pass "every mount was unmounted again"
else
    fail "$umount_failures mount point(s) could not be unmounted, mounting on them stopped early"
    head -5 "$RESULTS/umount" | cut -c1-300 | sed 's/^/    /'
fi

if [ $restart_failures -eq 0 ]; then
    pass "$WATCHDOG came back up and reached its main loop after each of its $((restarts + stop_starts)) restarts"
else
    fail "$WATCHDOG did not come back up and reach its main loop after $restart_failures of its $((restarts + stop_starts)) restarts"
fi

probes=$(grep -c . "$RESULTS/probe" 2>/dev/null)
if [ $probe_failures -eq 0 ] && [ "${probes:-0}" -gt 0 ]; then
    pass "a mount made right after each restart succeeded ($probes mounts)"
else
    fail "$probe_failures of ${probes:-0} mounts made right after a restart failed"
    grep -E "^[^0]|$MOUNTMAP_ERRORS" "$RESULTS/probe" 2>/dev/null | head -5 | cut -c1-300 | sed 's/^/    /'
fi

#
# Guards against a run that tells nothing, f.e. the watchdog never coming back
# up so that every mount was refused.
#
if [ $ok -ge $WORKERS ] && [ $((restarts + stop_starts)) -ge 5 ]; then
    pass "$ok mounts succeeded across the watchdog restarts"
else
    fail "run not representative: $ok mounts succeeded, $((restarts + stop_starts)) restarts"
fi

if mountpoint -q "$ANCHOR" && grep -q . "$MOUNTMAPv4" &&
   [[ "$(lsattr -d "$MOUNTMAPv4" 2>/dev/null | awk '{print $1}')" == *i* ]]; then
    pass "mount kept up during the run is still mounted, $MOUNTMAPv4 is not empty and is immutable"
else
    fail "mount kept up during the run, or $MOUNTMAPv4, not in the expected state"
fi

echo
echo "Passed: $PASS, Failed: $FAIL"
if [ $FAIL -ne 0 ]; then
    printf '  %s\n' "${FAILED_TESTS[@]}"
    exit 1
fi
exit 0

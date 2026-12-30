#!/bin/bash

# --------------------------------------------------------------------------------------------
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License. See License.txt in the project root for license information.
# --------------------------------------------------------------------------------------------

# The package hooks invoke this file directly. The public command and systemd
# invoke it through a symlink so kernel changes don't require a reinstall.

LIBEXEC=/usr/libexec/nfs-foresight
GATE=$LIBEXEC/foresight-gate.sh
BIN_DEFAULT=$LIBEXEC/nfs-foresight
BIN_LEGACY=$LIBEXEC/nfs-foresight-legacy

SBIN=/usr/sbin/nfs-foresight
SERVICE=nfs-foresight.service
UNIT=/lib/systemd/system/$SERVICE
UNIT_MARK="# Installed by the aznfs package"
CONF_DIR=/etc/nfs-foresight
CONF=$CONF_DIR/foresight.conf
ENABLED=$CONF_DIR/enabled
DATA=/opt/microsoft/aznfs/data
APPLIED=$DATA/nfs-foresight.applied
RESTORE=$DATA/nfs-foresight.restore
LOCK=/run/aznfs-foresight.lock

log() { echo "nfs-foresight: $*" >&2; }

select_binary() {
	local kernel
	kernel=$(uname -r)
	[ -r /sys/kernel/btf/vmlinux ] || return 1
	# The default probe requires the nfs_getattr argument order introduced in 5.12.
	if [[ $kernel == 4.18.* && -x $BIN_LEGACY ]]; then
		echo "$BIN_LEGACY"
	elif [ -x "$BIN_DEFAULT" ] && printf '5.12\n%s\n' "$kernel" | sort -VC; then
		echo "$BIN_DEFAULT"
	else
		return 1
	fi
}

if [ "${0##*/}" = nfs-foresight ]; then
	bin=$(select_binary) || {
		log "no compatible executable for kernel $(uname -r); check kernel BTF and installed binaries"
		exit 78
	}
	exec "$bin" "$@"
fi

exists() { [ -e "$1" ] || [ -L "$1" ]; }

can_manage() {
	if exists "/etc/systemd/system/$SERVICE" || exists "/run/systemd/system/$SERVICE"; then
		return 1
	fi
	if exists "$SBIN" && [ "$(readlink "$SBIN")" != "$GATE" ]; then
		return 1
	fi
	exists "$UNIT" || return 0
	[ -f "$UNIT" ] && [ ! -L "$UNIT" ] && grep -qxF "$UNIT_MARK" "$UNIT"
}

# The daemon watches the directory for changes. Publish complete values only.
write_value() {
	local tmp
	tmp=$(mktemp "$1.XXXXXX") || return 1
	if printf '%s\n' "$2" > "$tmp" && chmod 0644 "$tmp" && mv -fT "$tmp" "$1"; then
		return 0
	fi
	rm -f "$tmp"
	return 1
}

request_mode() {
	local failed=0 pid
	if [ "$1" = STOPPED ]; then
		# Still attempt shutdown if disabling prewarming or boot startup fails.
		write_value "$ENABLED" 0 || failed=1
		systemctl disable "$SERVICE" || failed=1
		systemctl stop "$SERVICE" || failed=1
		return "$failed"
	fi
	# Do not activate a running observer if boot enablement fails. Conversely,
	# an observer request should turn off prewarming even if enablement fails.
	if [ "$1" = ACTIVE ]; then
		systemctl enable "$SERVICE" && write_value "$ENABLED" 1 || return 1
	else
		write_value "$ENABLED" 0 && systemctl enable "$SERVICE" || return 1
	fi
	if ! select_binary >/dev/null; then
		echo "enabled for a compatible boot; unsupported kernel or missing BTF"
		return 0
	fi
	systemctl start "$SERVICE" || return 1
	pid=$(systemctl show -p MainPID --value "$SERVICE") || return 1
	[[ $pid =~ ^[1-9][0-9]*$ ]] || { echo "no running daemon after start"; return 1; }
	# Type=simple reports active before initialization. Without an in-scope
	# mount there is no live policy, so allow one poll interval for early exits.
	if ! timeout 2 "$SBIN" --status | grep -q '^live: ready=1 '; then
		sleep 5 || return 1
	fi
	if ! systemctl is-active --quiet "$SERVICE" ||
	   [ "$(systemctl show -p MainPID --value "$SERVICE")" != "$pid" ]; then
		echo "daemon exited or restarted during startup"
		return 1
	fi
}

configured_mode() {
	[ -f "$DATA/config" ] || return 0
	LC_ALL=C awk '/^[[:space:]]*nfs-foresight_mode[[:space:]]*=/ {
		sub(/^[^=]*=[[:space:]]*/, "")
		sub(/[[:space:]]*(#.*)?$/, "")
		mode = toupper($0)
	} END { print mode }' "$DATA/config"
}

apply_config() {
	local mode saved='' output action actions=()
	mode=$(configured_mode) || return 1
	if [ -f "$APPLIED" ]; then
		saved=$(<"$APPLIED") || return 1
	fi
	# An already consumed STOPPED can have been overridden manually.
	if [[ $1 == install && ( $mode != STOPPED || $mode == "$saved" ) ]]; then
		systemctl try-restart "$SERVICE" || echo "WARNING: service refresh failed"
		[ ! -f "$RESTORE" ] || read -ra actions < "$RESTORE"
		for action in "${actions[@]}"; do
			systemctl "$action" "$SERVICE" || echo "WARNING: could not $action the service again"
		done
	fi
	[ "$1" != install ] || rm -f "$RESTORE"
	[ -n "$mode" ] || return 0
	case $mode in
	ACTIVE|OBSERVER|STOPPED) ;;
	*) echo "nfs-foresight_mode: expected ACTIVE, OBSERVER or STOPPED"; return 1 ;;
	esac
	[ "$mode" != "$saved" ] || return 0
	if ! can_manage || [ ! -f "$UNIT" ] || [ "$(readlink "$SBIN")" != "$GATE" ] ||
	   [[ ! -x $BIN_DEFAULT && ! -x $BIN_LEGACY ]]; then
		echo "no AZNFS-managed Foresight service available for $mode"
		return 1
	fi
	# Invalidate the old acknowledgement before any side effects. A request to
	# switch back must still run if this transition is interrupted halfway.
	if [ "$saved" != "pending $mode" ]; then
		write_value "$APPLIED" "pending $mode" || return 1
	fi
	if ! output=$(request_mode "$mode" 2>&1); then
		echo "could not apply nfs-foresight_mode=$mode: $output"
		return 1
	fi
	write_value "$APPLIED" "$mode" || return 1
	echo "applied nfs-foresight_mode=$mode${output:+: $output}"
}

# Remember the last warning in the boot-local lock file, not in the operator's config.
apply_once() {
	local message
	if message=$(apply_config "$1" 2>&1); then
		[ ! -s "$LOCK" ] || : > "$LOCK"
		[ -z "$message" ] || log "$message"
		return 0
	fi
	if [ "$1" = install ]; then
		# This goes to the package manager's output. Let the watchdog log it too.
		log "WARNING: ${message:-mode change failed}; will retry"
	elif [ ! -s "$LOCK" ] || [ "$(<"$LOCK")" != "$message" ]; then
		log "WARNING: ${message:-mode change failed}; will retry"
		printf '%s\n' "$message" > "$LOCK"
	fi
	return 1
}

remove_runtime() {
	local state=''
	if [ -f "$UNIT" ]; then
		# After a downgrade, a later install puts the service back as it was.
		! systemctl is-enabled --quiet "$SERVICE" || state=enable
		! systemctl is-active --quiet "$SERVICE" || state+=" start"
		systemctl stop "$SERVICE" || return 1
		echo "$state" > "$RESTORE"
		systemctl disable "$SERVICE" || return 1
		rm -f "$UNIT" || return 1
		systemctl daemon-reload || return 1
	fi
	if [ -L "$SBIN" ]; then rm -f "$SBIN"; fi
}

do_install() {
	if [ ! -x "$BIN_DEFAULT" ] && [ ! -x "$BIN_LEGACY" ]; then
		remove_runtime
		return
	fi

	mkdir -p "$CONF_DIR" || return 1
	[ -f "$CONF" ] || install -m 0644 "$LIBEXEC/foresight.conf" "$CONF" || return 1
	[ -f "$ENABLED" ] || printf '0\n' > "$ENABLED" || return 1

	install -m 0644 "$LIBEXEC/$SERVICE" "$UNIT" || return 1
	printf '\n%s\n' "$UNIT_MARK" >> "$UNIT" || return 1
	ln -sfn "$GATE" "$SBIN" || return 1
	systemctl daemon-reload || return 1
	apply_once install || return 0
}

manage() {
	if [ "$1" = apply ]; then
		# A package operation or a previous poll is still running.
		flock -n -E 75 9 || { [ "$?" -eq 75 ]; return; }
		apply_once apply
		return
	fi
	flock -w 60 9 || return 1
	if ! can_manage; then
		log "leaving an existing Foresight installation or systemd override alone"
		return 0
	fi
	if [ "$1" = remove ]; then
		remove_runtime
	else
		do_install
	fi
}

case "${1:-}" in
	apply)   manage apply 9>>"$LOCK" ;;
	install) manage install 9>>"$LOCK" || log "WARNING: installation or refresh failed" ;;
	remove)  manage remove 9>>"$LOCK" || { log "ERROR: removal failed"; exit 1; } ;;
	*) log "usage: $0 {install|apply|remove}"; exit 1 ;;
esac

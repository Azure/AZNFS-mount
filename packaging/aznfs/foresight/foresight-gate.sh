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
	local target=''
	if exists "/etc/systemd/system/$SERVICE" || exists "/run/systemd/system/$SERVICE"; then
		return 1
	fi
	if exists "$SBIN"; then
		target=$(readlink "$SBIN") || return 1
		case $target in
		"$GATE"|"$BIN_DEFAULT"|"$BIN_LEGACY") ;;
		*) return 1 ;;
		esac
	fi
	exists "$UNIT" || return 0
	[ -f "$UNIT" ] && [ ! -L "$UNIT" ] || return 1
	grep -qxF "$UNIT_MARK" "$UNIT" && return 0
	# Migrate only an old direct binary link paired with the unchanged AZNFS unit.
	[[ $target == "$BIN_DEFAULT" || $target == "$BIN_LEGACY" ]] && cmp -s "$UNIT" "$LIBEXEC/$SERVICE"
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
	local flag=0 failed=0
	if [ "$1" = STOPPED ]; then
		# Still attempt shutdown if disabling prewarming or boot startup fails.
		write_value "$ENABLED" 0 || failed=1
		systemctl disable "$SERVICE" || failed=1
		systemctl stop "$SERVICE" || failed=1
		return "$failed"
	fi
	[ "$1" != ACTIVE ] || flag=1
	write_value "$ENABLED" "$flag" && systemctl enable "$SERVICE" || return 1
	if ! select_binary >/dev/null; then
		echo "enabled for a compatible boot; unsupported kernel or missing BTF"
		return 0
	fi
	systemctl start "$SERVICE" && systemctl is-active --quiet "$SERVICE"
}

apply_config() {
	local mode saved='' output
	[ -f "$DATA/config" ] || return 0
	mode=$(LC_ALL=C awk '/^[[:space:]]*nfs-foresight_mode[[:space:]]*=/ {
		sub(/^[^=]*=[[:space:]]*/, "")
		sub(/[[:space:]]*(#.*)?$/, "")
		mode = toupper($0)
	} END { print mode }' "$DATA/config") || return 1
	[ -n "$mode" ] || return 0
	case $mode in
	ACTIVE|OBSERVER|STOPPED) ;;
	*) echo "nfs-foresight_mode: expected ACTIVE, OBSERVER or STOPPED"; return 1 ;;
	esac
	if [ -f "$APPLIED" ]; then
		saved=$(<"$APPLIED") || return 1
	fi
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
	if message=$(apply_config 2>&1); then
		[ ! -s "$LOCK" ] || : > "$LOCK"
		[ -z "$message" ] || log "$message"
		return 0
	fi
	if [ ! -s "$LOCK" ] || [ "$(<"$LOCK")" != "$message" ]; then
		log "WARNING: ${message:-mode change failed}; will retry"
		printf '%s\n' "$message" > "$LOCK"
	fi
	return 1
}

remove_runtime() {
	if [ -f "$UNIT" ]; then
		systemctl stop "$SERVICE" || return 1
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
	# Refresh a running daemon without starting a stopped one or changing boot policy.
	systemctl try-restart "$SERVICE"
}

manage() {
	if [ "$1" = apply ]; then
		# A package operation or a previous poll is still running.
		flock -n -E 75 9 || { [ "$?" -eq 75 ]; return; }
		apply_once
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
		do_install || return 1
		apply_once || return 0
	fi
}

case "${1:-}" in
	apply)   manage apply 9>>"$LOCK" ;;
	install) manage install 9>>"$LOCK" || log "WARNING: installation or refresh failed" ;;
	remove)  manage remove 9>>"$LOCK" || { log "ERROR: removal failed"; exit 1; } ;;
	*) log "usage: $0 {install|apply|remove}"; exit 1 ;;
esac

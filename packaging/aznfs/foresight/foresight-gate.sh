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

log() { echo "nfs-foresight: $*" >&2; }

if [ "${0##*/}" = nfs-foresight ]; then
	kernel=$(uname -r)
	if [ -r /sys/kernel/btf/vmlinux ]; then
		# The default probe requires the nfs_getattr argument order introduced in 5.12.
		if [[ $kernel == 4.18.* && -x $BIN_LEGACY ]]; then
			exec "$BIN_LEGACY" "$@"
		elif [ -x "$BIN_DEFAULT" ] && printf '5.12\n%s\n' "$kernel" | sort -VC; then
			exec "$BIN_DEFAULT" "$@"
		fi
	fi
	log "no compatible executable for kernel $kernel; check kernel BTF and installed binaries"
	exit 78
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

if ! can_manage; then
	log "leaving an existing Foresight installation or systemd override alone"
	exit 0
fi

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

case "${1:-}" in
	install) do_install || log "WARNING: installation or refresh failed" ;;
	remove)  remove_runtime || { log "ERROR: removal failed"; exit 1; } ;;
	*) log "usage: $0 {install|remove}" ;;
esac

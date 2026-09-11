#!/bin/bash

# --------------------------------------------------------------------------------------------
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License. See License.txt in the project root for license information.
# --------------------------------------------------------------------------------------------

#
# nfs-foresight package gate, run by deb postinst/prerm and rpm %posttrans/%preun.
#
# One aznfs package serves hosts from kernel 4.18 (RHEL 8) to current kernels, so the
# binary is chosen on the host at install time: link it to /usr/sbin/nfs-foresight and
# install the unit and default config, but never enable or start the service (operators
# run `systemctl start nfs-foresight`). With no usable binary, any previous install is
# removed and /etc/nfs-foresight is kept. It must never fail the package transaction.
#

LIBEXEC=/usr/libexec/nfs-foresight
BIN_DEFAULT=$LIBEXEC/nfs-foresight
BIN_LEGACY=$LIBEXEC/nfs-foresight-legacy

SBIN=/usr/sbin/nfs-foresight
UNIT=/lib/systemd/system/nfs-foresight.service
CONF_DIR=/etc/nfs-foresight
CONF=$CONF_DIR/foresight.conf
ENABLED=$CONF_DIR/enabled

log() { echo "nfs-foresight: $*"; }

# Only manage our own link; a standalone nfs-foresight install is left alone.
ours() { case $(readlink "$SBIN") in "$LIBEXEC"/*) ;; *) return 1 ;; esac; }

#
# Echo the variant for THIS host: "default", "legacy" or nothing. CO-RE needs readable
# kernel BTF; RHEL 8's 4.18 uses the legacy build, kernels >= 5.11 the default build.
#
select_variant() {
	[ -r /sys/kernel/btf/vmlinux ] || return
	case $(uname -r) in
	4.18.*) [ -x "$BIN_LEGACY" ] && echo legacy ;;
	*) printf '5.11\n%s\n' "$(uname -r)" | sort -VC && [ -x "$BIN_DEFAULT" ] && echo default ;;
	esac
}

remove_runtime() {
	ours || return 0
	systemctl stop nfs-foresight.service >/dev/null 2>&1
	systemctl disable nfs-foresight.service >/dev/null 2>&1
	rm -f "$SBIN" "$UNIT"
	systemctl daemon-reload >/dev/null 2>&1
}

do_install() {
	local variant bin=$BIN_DEFAULT

	if [ -e "$SBIN" ] && ! ours; then
		log "WARNING: $SBIN is not from aznfs (standalone install?); leaving it alone"
		return
	fi
	variant=$(select_variant)
	if [ -z "$variant" ]; then
		log "no compatible build for this host (kernel $(uname -r)); not installed"
		remove_runtime		# drop a previous install (older package or kernel)
		return
	fi
	[ "$variant" = legacy ] && bin=$BIN_LEGACY

	# A symlink, so upgrades and kernel changes just re-point it.
	ln -sfn "$bin" "$SBIN" && install -m 0644 "$LIBEXEC/nfs-foresight.service" "$UNIT" ||
		{ log "WARNING: cannot install $SBIN or $UNIT; not installed"; return 0; }

	# Keep the operator's config. enabled: 0 = observer (default), 1 = active (prewarm).
	mkdir -p "$CONF_DIR"
	[ -f "$CONF" ] || install -m 0644 "$LIBEXEC/foresight.conf" "$CONF"
	[ -f "$ENABLED" ] || printf '0\n' > "$ENABLED"

	systemctl daemon-reload >/dev/null 2>&1
	# Move a running daemon onto the new binary; a stopped one stays stopped.
	systemctl try-restart nfs-foresight.service >/dev/null 2>&1
	log "installed ($variant build), off by default -- 'systemctl start nfs-foresight' for observer; 'echo 1 > $ENABLED' for active"
}

case "${1:-}" in
	install) do_install ;;
	remove)  remove_runtime ;;
	*) log "usage: $0 {install|remove}" ;;
esac

# Never fail the enclosing package transaction.
exit 0

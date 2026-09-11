#!/bin/bash

# --------------------------------------------------------------------------------------------
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License. See License.txt in the project root for license information.
# --------------------------------------------------------------------------------------------

#
# Optional nfs-foresight payload, sourced by package.sh and generate_package.sh
# (which set $arch; SOURCE_DIR and RELEASE_NUMBER come from the environment).
# A failed build only skips foresight; it never fails the aznfs build.
#
FORESIGHT_SRC=${SOURCE_DIR}/nfs-foresight/extern/nfs-foresight
FORESIGHT_STAGED=0

build_foresight()
{
	local bpfarch=x86

	# $arch comes from the sourcing script.
	# shellcheck disable=SC2154
	if [ "$arch" == aarch64 ]; then
		bpfarch=arm64
	fi
	# Fully static: one binary serves every distro, whatever its glibc.
	if git -C "$SOURCE_DIR" submodule update --init --recursive nfs-foresight/extern/nfs-foresight &&
		make -C "$FORESIGHT_SRC" clean foresight legacy ARCH="$bpfarch" VERSION="$RELEASE_NUMBER" \
		LIBBPF_A="$(clang -print-file-name=libbpf.a)" \
		LIBBPF_LDLIBS="-static -lelf -lz -lzstd"; then
		FORESIGHT_STAGED=1
	else
		echo "nfs-foresight: WARNING: fetch/build failed; skipping payload (aznfs unaffected)"
	fi
}

# $1: package root, $2: package family (deb when omitted).
stage_foresight()
{
	local dst=$1/usr/libexec/nfs-foresight family=${2:-deb} src=$FORESIGHT_SRC

	rm -rf "$dst"
	mkdir -p "$dst"
	install -m 0755 "$SOURCE_DIR/packaging/aznfs/foresight/foresight-gate.sh" "$dst/"
	if [ "$FORESIGHT_STAGED" != 1 ] || [ "$family" == stunnel ]; then
		return 0
	fi
	install -m 0755 "$src/foresight" "$dst/nfs-foresight"
	install -m 0644 "$src/systemd/nfs-foresight.service" "$src/config/foresight.conf" "$dst/"
	# Only RHEL 8-class (4.18) hosts need the legacy build; they use the rpm family.
	if [ "$family" == rpm ]; then
		install -m 0755 "$src/foresight-legacy" "$dst/nfs-foresight-legacy"
	fi
}

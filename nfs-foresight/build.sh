#!/bin/bash

# --------------------------------------------------------------------------------------------
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License. See License.txt in the project root for license information.
# --------------------------------------------------------------------------------------------

#
# Shared nfs-foresight packaging, sourced by package.sh and generate_package.sh
# (which set $arch; SOURCE_DIR and RELEASE_NUMBER come from the environment).
# Release jobs set REQUIRE_FORESIGHT=1. Local builds remain best effort.
#
FORESIGHT_SRC=${SOURCE_DIR}/nfs-foresight/extern/nfs-foresight
FORESIGHT_STAGED=0

build_foresight()
{
	# The daemon only supports x86-64. ARM64 packages still ship the cleanup gate.
	# shellcheck disable=SC2154
	if [ "$arch" == aarch64 ]; then
		return 0
	fi

	# Ubuntu's bpftool wrapper may not match the runner's kernel.
	local bpftool=bpftool
	if ! bpftool version >/dev/null 2>&1; then
		# An older bpftool cannot read a newer kernel's BTF, so take the newest.
		local newest
		newest=$(printf '%s\n' /usr/lib/linux-tools/*/bpftool | sort -V | tail -n1)
		if [ -x "$newest" ]; then
			bpftool=$newest
		fi
	fi

	# Fully static: one binary serves every distro, whatever its glibc.
	local ldlibs="-static -lelf -lz -lzstd"
	if [ "${BUILD_MACHINE:-}" == azurelinux ]; then
		# It has no static libbpf or libzstd. Link dynamically, like aznfsclient.
		ldlibs="-lelf -lz"
	fi

	# Older libbpf builds a daemon that cannot read the BTF of kernels built with ENUM64.
	if pkg-config --print-errors --atleast-version=1.0 libbpf &&
		git -C "$SOURCE_DIR" submodule update --init --recursive nfs-foresight/extern/nfs-foresight &&
		make -C "$FORESIGHT_SRC" clean foresight legacy ARCH=x86 VERSION="$RELEASE_NUMBER" BPFTOOL="$bpftool" \
		LIBBPF_A="$(clang -print-file-name=libbpf.a)" \
		LIBBPF_LDLIBS="$ldlibs"; then
		FORESIGHT_STAGED=1
	elif [ "${REQUIRE_FORESIGHT:-0}" == 1 ]; then
		echo "nfs-foresight: ERROR: required release payload could not be fetched or built" >&2
		return 1
	else
		echo "nfs-foresight: WARNING: fetch/build failed; skipping payload (aznfs unaffected)" >&2
	fi
}

# Check the finished archive, not just the staging directory.
verify_foresight_package()
{
	local package=$1 family=$2 files file dir=/usr/libexec/nfs-foresight
	if [ "${REQUIRE_FORESIGHT:-0}" != 1 ] || [ "$arch" == aarch64 ] || [ "$family" == stunnel ]; then
		return 0
	fi

	if [ "$family" == deb ]; then
		files=$(set -o pipefail; dpkg-deb --fsys-tarfile "$package" | tar -tf -) || return 1
		dir=.$dir
	else
		files=$(rpm -qpl "$package") || return 1
	fi

	local required=(foresight-gate.sh nfs-foresight nfs-foresight.service foresight.conf)
	if [ "$family" == rpm ]; then
		required+=(nfs-foresight-legacy)
	fi
	for file in "${required[@]}"; do
		if ! grep -Fxq "$dir/$file" <<< "$files"; then
			echo "nfs-foresight: ERROR: $package is missing $dir/$file" >&2
			return 1
		fi
	done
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

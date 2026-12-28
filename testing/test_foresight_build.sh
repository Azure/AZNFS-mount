#!/bin/bash
# Exercise release policy without fetching submodules or compiling the daemon.
set -euo pipefail
SOURCE_DIR=$(cd "$(dirname "$0")/.." && pwd)
RELEASE_NUMBER=0.0.1
arch=x86_64
# shellcheck source=nfs-foresight/build.sh
source "$SOURCE_DIR/nfs-foresight/build.sh"

expect_failure() {
    if "$@"; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
}

pkg-config() { return "${old_libbpf:-0}"; }
git() { return 1; }
unset REQUIRE_FORESIGHT
build_foresight
[[ $FORESIGHT_STAGED == 0 ]]
REQUIRE_FORESIGHT=1
expect_failure build_foresight
git() { return 0; }
clang() { echo libbpf.a; }
make() { return 1; }
expect_failure build_foresight
arch=aarch64 build_foresight
[[ $FORESIGHT_STAGED == 0 ]]
echo 'PASS: local fallback, required fetch/build failures and ARM64 exclusion'

root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
FORESIGHT_SRC=$root/src
mkdir -p "$FORESIGHT_SRC"/{config,systemd}
touch "$FORESIGHT_SRC"/{foresight,foresight-legacy,config/foresight.conf,systemd/nfs-foresight.service}
make() { return 0; }
old_libbpf=1 expect_failure build_foresight
build_foresight
stage_foresight "$root/package" rpm
payload=$root/package/usr/libexec/nfs-foresight
rpm() { (cd "$root/package" && find usr -type f | sed 's|^|/|'); }
verify_foresight_package test.rpm rpm
rm "$payload/nfs-foresight-legacy"
expect_failure verify_foresight_package test.rpm rpm
verify_foresight_package test.rpm suse
verify_foresight_package test.rpm azurelinux
stage_foresight "$root/package" stunnel
[[ ! -e $payload/nfs-foresight ]]
verify_foresight_package test.rpm stunnel
expect_failure verify_foresight_package test.rpm suse
arch=aarch64 verify_foresight_package test.rpm rpm
echo 'PASS: generic RPM requires both variants; SUSE and Azure Linux require default only'

dpkg-deb() { tar -cf - -C "$root/package" .; }
stage_foresight "$root/package" deb
verify_foresight_package test.deb deb
rm "$payload/nfs-foresight"
expect_failure verify_foresight_package test.deb deb
echo 'PASS: DEB requires the default daemon'

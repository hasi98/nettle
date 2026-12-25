#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Packs target/release into target/package/nettle-linux-ARCH.tar.gz, for systems without .deb files.
# Run `cargo build --release` first.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022

arch=$(uname -m); [ "$arch" != aarch64 ] || arch=arm64
name=nettle-linux-$arch
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/$name" target/package
install -m755 target/release/nettled target/release/nettle scripts/install.sh "$work/$name/"
install -m644 packaging/nettled.service packaging/nettle-notify.service packaging/io.github.hasi98.nettle.policy README.md CHANGELOG.md ../LICENSE "$work/$name/"
install -m644 packaging/deb/copyright "$work/$name/NOTICES"
tar -C "$work" --owner=0 --group=0 -czf "target/package/$name.tar.gz" "$name"
echo "target/package/$name.tar.gz"

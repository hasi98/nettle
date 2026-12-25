#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Packs target/release into target/package/nettle-monitor_VERSION_ARCH.deb, for Debian and Ubuntu.
# Run `cargo build --release` first. Needs dpkg-deb and binutils.
# The package is not called `nettle`, because that is a cryptography library in Debian.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022
fail() { echo "build-deb: $*" >&2; exit 1; }

programs=(target/release/nettled target/release/nettle)
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)
[ -n "$version" ] || fail "no version in Cargo.toml"
for program in "${programs[@]}"; do
    built=$("$program" --version) || fail "$program does not run; build it first"
    [ "$built" = "${program##*/} $version" ] || fail "$program is \"$built\" instead of $version; build it again"
done
case $(readelf -h "${programs[0]}" | sed -n 's/^ *Machine: *//p') in
    *X86-64) arch=amd64 ;;
    AArch64) arch=arm64 ;;
    *) fail "only amd64 and arm64 are supported" ;;
esac

# What the programs really need. The C library is the only one whose version matters: every
# release that has a new enough one also has new enough versions of the others.
glibc=$(objdump -T "${programs[@]}" | grep -o 'GLIBC_[0-9][0-9.]*' | sort -Vu | tail -1)
[ -n "$glibc" ] || fail "cannot find the needed C library version"
depends="libc6 (>= ${glibc#GLIBC_}), passwd"
for library in $(objdump -p "${programs[@]}" | awk '$1 == "NEEDED" { print $2 }' | sort -u); do
    case $library in
        libc.so.6 | libm.so.6 | libdl.so.2 | libpthread.so.0 | librt.so.1 | ld-linux-*) ;; # In libc6.
        libgcc_s.so.1) depends+=", libgcc-s1" ;;
        libelf.so.1) depends+=", libelf1t64 | libelf1" ;; # Renamed in Ubuntu 24.04 and Debian 13.
        libz.so.1) depends+=", zlib1g" ;;
        *) fail "unknown library $library: add its Debian package to this script" ;;
    esac
done

root=$(mktemp -d); trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
doc=$root/usr/share/doc/nettle-monitor
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/systemd/system" "$root/usr/lib/systemd/user" "$root/usr/share/polkit-1/actions" "$doc"
install -m755 "${programs[@]}" "$root/usr/bin/"
install -m644 packaging/nettled.service "$root/usr/lib/systemd/system/"
install -m644 packaging/nettle-notify.service "$root/usr/lib/systemd/user/"
install -m644 packaging/io.github.hasi98.nettle.policy "$root/usr/share/polkit-1/actions/"
install -m644 README.md packaging/deb/copyright "$doc/"
gzip -9n < CHANGELOG.md > "$doc/changelog.gz"

# Units that a tar.gz install or a manual install left in /etc. postinst removes exactly these.
old_units=$(sha256sum packaging/nettled.service packaging/old/*.service | cut -d' ' -f1 | xargs)
sed "s/@OLD_UNITS@/$old_units/" packaging/deb/postinst > "$root/DEBIAN/postinst"
cp packaging/deb/prerm packaging/deb/postrm "$root/DEBIAN/"
chmod 755 "$root"/DEBIAN/{postinst,prerm,postrm}
(cd "$root" && find usr -type f -print0 | sort -z | xargs -0 md5sum) > "$root/DEBIAN/md5sums"
cat > "$root/DEBIAN/control" <<CONTROL
Package: nettle-monitor
Version: $version
Architecture: $arch
Maintainer: Nettle developers <https://github.com/hasi98/nettle/issues>
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: $depends
Suggests: libnotify-bin
Section: net
Priority: optional
Homepage: https://github.com/hasi98/nettle
Description: See and control network traffic per app, service and user
 Shows which program, service, container or user is using the network, with whom
 it talks and how much data it moved, live and for the past year. It can block an
 app, limit its speed, warn about new apps and unusual traffic, watch a data plan,
 list the devices on the local network, and feed Prometheus.
 .
 The background service nettled counts traffic inside the kernel with eBPF and
 needs Linux 5.15 or newer. The nettle command shows the results.
CONTROL

mkdir -p target/package
rm -f target/package/nettle-monitor_*.deb
deb=target/package/nettle-monitor_${version}_$arch.deb
# xz, because older versions of dpkg cannot read Ubuntu's default compression.
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" > /dev/null
echo "$deb needs $depends"

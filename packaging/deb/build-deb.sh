#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
version=1.0.0
arch=${DEB_ARCH:-amd64}
out="$root/dist"
stage="$out/buttersauce-vault_${version}_${arch}"

cd "$root"
cargo build --workspace --release --offline

rm -rf "$stage"
mkdir -p \
    "$stage/DEBIAN" \
    "$stage/usr/bin" \
    "$stage/usr/lib/systemd/system" \
    "$stage/usr/lib/sysusers.d" \
    "$stage/usr/lib/tmpfiles.d" \
    "$stage/etc/apparmor.d" \
    "$stage/usr/share/doc/buttersauce-vault"

install -m 0755 "$root/target/release/bsv" "$stage/usr/bin/bsv"
install -m 0755 "$root/target/release/buttersauce-vaultd" "$stage/usr/bin/buttersauce-vaultd"
strip --strip-unneeded "$stage/usr/bin/bsv" "$stage/usr/bin/buttersauce-vaultd"
install -m 0644 "$root/packaging/systemd/buttersauce-vaultd.service" \
    "$stage/usr/lib/systemd/system/buttersauce-vaultd.service"
install -m 0644 "$root/packaging/sysusers.d/buttersauce-vault.conf" \
    "$stage/usr/lib/sysusers.d/buttersauce-vault.conf"
install -m 0644 "$root/packaging/tmpfiles.d/buttersauce-vault.conf" \
    "$stage/usr/lib/tmpfiles.d/buttersauce-vault.conf"
install -m 0644 "$root/packaging/apparmor/buttersauce-vault-bwrap" \
    "$stage/etc/apparmor.d/buttersauce-vault-bwrap"
install -m 0644 "$root/README.md" "$stage/usr/share/doc/buttersauce-vault/README.md"
install -m 0644 "$root/packaging/deb/copyright" "$stage/usr/share/doc/buttersauce-vault/copyright"
gzip -n -9 -c "$root/packaging/deb/changelog" > "$stage/usr/share/doc/buttersauce-vault/changelog.gz"
chmod 0644 "$stage/usr/share/doc/buttersauce-vault/changelog.gz"
install -m 0644 "$root/packaging/apparmor/README.md" \
    "$stage/usr/share/doc/buttersauce-vault/APPARMOR.md"
printf '%s\n' '/etc/apparmor.d/buttersauce-vault-bwrap' > "$stage/DEBIAN/conffiles"
chmod 0644 "$stage/DEBIAN/conffiles"
install -m 0755 "$root/packaging/deb/postinst" "$stage/DEBIAN/postinst"
install -m 0755 "$root/packaging/deb/prerm" "$stage/DEBIAN/prerm"
install -m 0755 "$root/packaging/deb/postrm" "$stage/DEBIAN/postrm"
sed "s/^Architecture: .*/Architecture: $arch/" "$root/packaging/deb/control" > "$stage/DEBIAN/control"
find "$stage" -type d -exec chmod 0755 {} +

mkdir -p "$out"
dpkg-deb -Zxz --build --root-owner-group "$stage" "$out/buttersauce-vault_${version}_${arch}.deb"
echo "built $out/buttersauce-vault_${version}_${arch}.deb"

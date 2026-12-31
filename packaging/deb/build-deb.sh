#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
version=1.0.1
arch=${DEB_ARCH:-amd64}
test_key=5c3f3218bf7f1b8bf1d6b5b590fe82af2af728e64cb77491e6f67c774aa46b31
pubkey_file="$root/packaging/deb/issuer-pubkey.hex"

if [ "${BSV_DEB_TEST_BUILD:-}" = "1" ]; then
    test_build=1
else
    test_build=0
fi

if [ -n "${BSV_DIST_DIR:-}" ]; then
    out=$BSV_DIST_DIR
elif [ "$test_build" -eq 1 ]; then
    out="$root/dist/test"
else
    out="$root/dist"
fi
stage="$out/buttersauce-vault_${version}_${arch}"

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    case "$CARGO_TARGET_DIR" in
        /*) target_dir=$CARGO_TARGET_DIR ;;
        *) target_dir="$root/$CARGO_TARGET_DIR" ;;
    esac
else
    target_dir="$root/target"
fi

issuer_pubkey=${BSV_LICENSE_ISSUER_PUBKEY:-}
pinned_pubkey=
if [ -f "$pubkey_file" ]; then
    pinned_pubkey=$(tr -d ' \t\r\n' < "$pubkey_file" | tr 'ABCDEF' 'abcdef')
elif [ "$test_build" -eq 0 ] || [ -z "$issuer_pubkey" ]; then
    echo "missing production issuer public key file: $pubkey_file" >&2
    exit 1
fi
if [ -z "$issuer_pubkey" ]; then
    issuer_pubkey=$pinned_pubkey
fi

if ! printf '%s\n' "$issuer_pubkey" | grep -Eq '^[0123456789abcdefABCDEF]{64}$'; then
    echo "BSV_LICENSE_ISSUER_PUBKEY must be 64 hexadecimal characters" >&2
    exit 1
fi

issuer_pubkey_lc=$(printf '%s' "$issuer_pubkey" | tr 'ABCDEF' 'abcdef')
if [ "$test_build" -eq 0 ] && [ "$issuer_pubkey_lc" = "$test_key" ]; then
    echo "refusing to build an official package with the known test issuer key" >&2
    exit 1
fi
if [ "$test_build" -eq 0 ] && [ "$issuer_pubkey_lc" != "$pinned_pubkey" ]; then
    echo "refusing to build an official package: BSV_LICENSE_ISSUER_PUBKEY differs from packaging/deb/issuer-pubkey.hex" >&2
    echo "update that file to rotate the key, or set BSV_DEB_TEST_BUILD=1 for a test package" >&2
    exit 1
fi

if [ ! -f "$root/docs/APPROVALS.md" ]; then
    echo "docs/APPROVALS.md is required to build the package" >&2
    exit 1
fi

cd "$root"
export BSV_LICENSE_ISSUER_PUBKEY=$issuer_pubkey
remap_home=${HOME:-/nonexistent}
RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=${remap_home}=/usr/src/home --remap-path-prefix=${root}=/usr/src/buttersauce-vault"
export RUSTFLAGS

cargo build --workspace --release --offline --locked

for binary in bsv buttersauce-vaultd bsv-approver; do
    if [ ! -x "$target_dir/release/$binary" ]; then
        echo "missing release binary: $target_dir/release/$binary" >&2
        exit 1
    fi
done

if ! grep -aFq -- "$issuer_pubkey" "$target_dir/release/buttersauce-vaultd"; then
    echo "built daemon does not contain BSV_LICENSE_ISSUER_PUBKEY" >&2
    exit 1
fi

rm -rf "$stage"
mkdir -p \
    "$stage/DEBIAN" \
    "$stage/usr/bin" \
    "$stage/usr/lib/systemd/system" \
    "$stage/usr/lib/sysusers.d" \
    "$stage/usr/lib/tmpfiles.d" \
    "$stage/usr/share/buttersauce-vault" \
    "$stage/usr/share/doc/buttersauce-vault"

install -m 0755 "$target_dir/release/bsv" "$stage/usr/bin/bsv"
install -m 0755 "$target_dir/release/buttersauce-vaultd" "$stage/usr/bin/buttersauce-vaultd"
install -m 0755 "$target_dir/release/bsv-approver" "$stage/usr/bin/bsv-approver"
strip --strip-unneeded \
    "$stage/usr/bin/bsv" \
    "$stage/usr/bin/buttersauce-vaultd" \
    "$stage/usr/bin/bsv-approver"

if ! grep -aFq -- "$issuer_pubkey" "$stage/usr/bin/buttersauce-vaultd"; then
    echo "stripped daemon does not contain BSV_LICENSE_ISSUER_PUBKEY" >&2
    exit 1
fi

install -m 0644 "$root/packaging/systemd/buttersauce-vaultd.service" \
    "$stage/usr/lib/systemd/system/buttersauce-vaultd.service"
install -m 0644 "$root/packaging/sysusers.d/buttersauce-vault.conf" \
    "$stage/usr/lib/sysusers.d/buttersauce-vault.conf"
install -m 0644 "$root/packaging/tmpfiles.d/buttersauce-vault.conf" \
    "$stage/usr/lib/tmpfiles.d/buttersauce-vault.conf"
install -m 0644 "$root/packaging/apparmor/buttersauce-vault-bwrap" \
    "$stage/usr/share/buttersauce-vault/buttersauce-vault-bwrap"
install -m 0644 "$root/README.md" "$stage/usr/share/doc/buttersauce-vault/README.md"
install -m 0644 "$root/docs/APPROVALS.md" "$stage/usr/share/doc/buttersauce-vault/APPROVALS.md"
install -m 0644 "$root/packaging/deb/copyright" "$stage/usr/share/doc/buttersauce-vault/copyright"
gzip -n -9 -c "$root/packaging/deb/changelog" > "$stage/usr/share/doc/buttersauce-vault/changelog.gz"
chmod 0644 "$stage/usr/share/doc/buttersauce-vault/changelog.gz"
install -m 0644 "$root/packaging/apparmor/README.md" \
    "$stage/usr/share/doc/buttersauce-vault/APPARMOR.md"

notices_txt="$stage/usr/share/doc/buttersauce-vault/THIRD-PARTY-NOTICES"
python3 "$root/packaging/deb/third-party-notices.py" \
    --manifest-path "$root/Cargo.toml" \
    --repo-root "$root" \
    --output "$notices_txt"
gzip -n -9 "$notices_txt"
chmod 0644 "$stage/usr/share/doc/buttersauce-vault/THIRD-PARTY-NOTICES.gz"

install -m 0755 "$root/packaging/deb/postinst" "$stage/DEBIAN/postinst"
install -m 0755 "$root/packaging/deb/prerm" "$stage/DEBIAN/prerm"
install -m 0755 "$root/packaging/deb/postrm" "$stage/DEBIAN/postrm"
sed "s/^Architecture: .*/Architecture: $arch/" "$root/packaging/deb/control" > "$stage/DEBIAN/control"
find "$stage" -type d -exec chmod 0755 {} +

mkdir -p "$out"
dpkg-deb -Zxz --build --root-owner-group "$stage" "$out/buttersauce-vault_${version}_${arch}.deb"
echo "built $out/buttersauce-vault_${version}_${arch}.deb"

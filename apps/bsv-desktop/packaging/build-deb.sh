#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
version=1.0.1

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

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    case "$CARGO_TARGET_DIR" in
        /*) target_dir=$CARGO_TARGET_DIR ;;
        *) target_dir="$root/apps/bsv-desktop/src-tauri/$CARGO_TARGET_DIR" ;;
    esac
else
    target_dir="$root/apps/bsv-desktop/src-tauri/target"
fi

artifact="$out/buttersauce-vault-desktop_${version}_amd64.deb"
binary="$target_dir/release/buttersauce-vault-desktop"

[ "$(dpkg --print-architecture)" = amd64 ] || { echo "amd64 build host required" >&2; exit 1; }
mkdir -p "$out"
[ ! -e "$artifact" ] || { echo "Refusing to overwrite $artifact" >&2; exit 1; }
remap_home=${HOME:-/nonexistent}
# Without custom-protocol Tauri builds in development mode and embeds the source path.
RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=${remap_home}=/usr/src/home --remap-path-prefix=${root}=/usr/src/buttersauce-vault" \
    cargo build --manifest-path "$root/apps/bsv-desktop/src-tauri/Cargo.toml" --release --offline --locked \
    --features tauri/custom-protocol
[ -x "$binary" ] || { echo "missing release binary: $binary" >&2; exit 1; }
stage=$(mktemp -d "$out/.desktop-stage.XXXXXX")
package="$stage/debian/buttersauce-vault-desktop"
cleanup() {
    rm -rf -- "$stage"
}
trap cleanup EXIT
mkdir -p "$package/DEBIAN" "$package/usr/bin" \
    "$package/usr/share/applications" \
    "$package/usr/share/doc/buttersauce-vault-desktop" \
    "$package/usr/share/icons/hicolor/128x128/apps"
chmod 0755 "$package" "$package/usr" "$package/usr/bin" "$package/usr/share" \
    "$package/usr/share/applications" \
    "$package/usr/share/doc" "$package/usr/share/doc/buttersauce-vault-desktop" \
    "$package/usr/share/icons" \
    "$package/usr/share/icons/hicolor" "$package/usr/share/icons/hicolor/128x128" \
    "$package/usr/share/icons/hicolor/128x128/apps"
install -m 0644 "$root/apps/bsv-desktop/packaging/source-control" "$stage/debian/control"
install -m 0755 "$binary" "$package/usr/bin/buttersauce-vault-desktop"
strip --strip-unneeded --remove-section=.comment --remove-section=.note "$package/usr/bin/buttersauce-vault-desktop"
install -m 0644 "$root/apps/bsv-desktop/packaging/buttersauce-vault-desktop.desktop" \
    "$package/usr/share/applications/buttersauce-vault-desktop.desktop"
install -m 0644 "$root/packaging/deb/copyright" \
    "$package/usr/share/doc/buttersauce-vault-desktop/copyright"
sed 's/^buttersauce-vault /buttersauce-vault-desktop /' "$root/packaging/deb/changelog" \
    | gzip -n -9 -c > "$package/usr/share/doc/buttersauce-vault-desktop/changelog.gz"
chmod 0644 "$package/usr/share/doc/buttersauce-vault-desktop/changelog.gz"
install -m 0644 "$root/apps/bsv-desktop/src-tauri/icons/icon.png" \
    "$package/usr/share/icons/hicolor/128x128/apps/buttersauce-vault-desktop.png"

notices_txt="$package/usr/share/doc/buttersauce-vault-desktop/THIRD-PARTY-NOTICES"
python3 "$root/packaging/deb/third-party-notices.py" \
    --manifest-path "$root/apps/bsv-desktop/src-tauri/Cargo.toml" \
    --repo-root "$root" \
    --desktop \
    --output "$notices_txt"
gzip -n -9 "$notices_txt"
chmod 0644 "$package/usr/share/doc/buttersauce-vault-desktop/THIRD-PARTY-NOTICES.gz"

shlibs=$(cd "$stage" && dpkg-shlibdeps -O debian/buttersauce-vault-desktop/usr/bin/buttersauce-vault-desktop)
shlibs=${shlibs#shlibs:Depends=}
[ -n "$shlibs" ] || { echo "Could not determine desktop runtime dependencies" >&2; exit 1; }
sed "s/@SHLIBS@/$shlibs/" "$root/apps/bsv-desktop/packaging/control" > "$package/DEBIAN/control"
(cd "$package" && find usr -type f -exec md5sum {} + > DEBIAN/md5sums)
chmod 0644 "$package/DEBIAN/md5sums"
dpkg-deb -Zxz --build --root-owner-group "$package" "$artifact"
echo "built $artifact"

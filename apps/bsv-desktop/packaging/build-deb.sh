#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
out="$root/dist"
artifact="$out/buttersauce-vault-desktop_1.0.0_amd64.deb"
binary="$root/apps/bsv-desktop/src-tauri/target/release/buttersauce-vault-desktop"

[ "$(dpkg --print-architecture)" = amd64 ] || { echo "amd64 build host required" >&2; exit 1; }
[ -x "$binary" ] || { echo "Build the desktop release binary first" >&2; exit 1; }
mkdir -p "$out"
[ ! -e "$artifact" ] || { echo "Refusing to overwrite $artifact" >&2; exit 1; }
stage=$(mktemp -d "$out/.desktop-stage.XXXXXX")
package="$stage/debian/buttersauce-vault-desktop"
cleanup() {
    rm -f -- "$stage/debian/control" "$package/DEBIAN/control" \
        "$package/usr/bin/buttersauce-vault-desktop" \
        "$package/usr/share/applications/buttersauce-vault-desktop.desktop" \
        "$package/usr/share/doc/buttersauce-vault-desktop/copyright" \
        "$package/usr/share/doc/buttersauce-vault-desktop/changelog.gz" \
        "$package/usr/share/icons/hicolor/128x128/apps/buttersauce-vault-desktop.png"
    rmdir "$package/DEBIAN" "$package/usr/bin" \
        "$package/usr/share/applications" \
        "$package/usr/share/doc/buttersauce-vault-desktop" "$package/usr/share/doc" \
        "$package/usr/share/icons/hicolor/128x128/apps" \
        "$package/usr/share/icons/hicolor/128x128" "$package/usr/share/icons/hicolor" \
        "$package/usr/share/icons" "$package/usr/share" "$package/usr" \
        "$package" "$stage/debian" "$stage"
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
strip --strip-unneeded "$package/usr/bin/buttersauce-vault-desktop"
install -m 0644 "$root/apps/bsv-desktop/packaging/buttersauce-vault-desktop.desktop" \
    "$package/usr/share/applications/buttersauce-vault-desktop.desktop"
install -m 0644 "$root/packaging/deb/copyright" \
    "$package/usr/share/doc/buttersauce-vault-desktop/copyright"
sed 's/^buttersauce-vault /buttersauce-vault-desktop /' "$root/packaging/deb/changelog" \
    | gzip -n -9 -c > "$package/usr/share/doc/buttersauce-vault-desktop/changelog.gz"
chmod 0644 "$package/usr/share/doc/buttersauce-vault-desktop/changelog.gz"
install -m 0644 "$root/apps/bsv-desktop/src-tauri/icons/icon.png" \
    "$package/usr/share/icons/hicolor/128x128/apps/buttersauce-vault-desktop.png"
shlibs=$(cd "$stage" && dpkg-shlibdeps -O debian/buttersauce-vault-desktop/usr/bin/buttersauce-vault-desktop)
shlibs=${shlibs#shlibs:Depends=}
[ -n "$shlibs" ] || { echo "Could not determine desktop runtime dependencies" >&2; exit 1; }
sed "s/@SHLIBS@/$shlibs/" "$root/apps/bsv-desktop/packaging/control" > "$package/DEBIAN/control"
dpkg-deb -Zxz --build --root-owner-group "$package" "$artifact"
echo "built $artifact"

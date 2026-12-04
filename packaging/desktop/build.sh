#!/bin/bash
# Desktop wallet release builds: z0-wallet-gui for Linux, Windows and macOS.
#
#   packaging/desktop/build.sh linux     # x86_64-unknown-linux-gnu tarball (on Linux)
#   packaging/desktop/build.sh windows   # x86_64-pc-windows-gnu zip (on Linux, needs mingw-w64)
#   packaging/desktop/build.sh macos     # universal .app in a zip (on macOS, needs Xcode tools)
#
# Output goes to dist/. The wallet talks to a z0d over RPC (Settings), so the same build works on
# any chain the node runs: a re-initialised chain only needs the node, not a new wallet.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
version=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"]=="z0-wallet-gui"))')
dist="$root/dist"
tdir="${CARGO_TARGET_DIR:-$root/target}"
notices="$root/ui/fonts"
mkdir -p "$dist"
build() { cargo build --release --locked -p z0-wallet-gui --bin z0-wallet-gui --target "$1"; }

case "${1:-}" in
linux)
    t=x86_64-unknown-linux-gnu
    build $t
    d="$dist/z0-wallet-$version-$t"
    rm -rf "$d"; mkdir -p "$d/bin" "$d/share/applications" "$d/share/icons/hicolor/256x256/apps" "$d/share/icons/hicolor/512x512/apps" "$d/share/icons/hicolor/scalable/apps"
    install -m 755 "$tdir/$t/release/z0-wallet-gui" "$d/bin/"
    install -m 644 "$here/z0-wallet.desktop" "$d/share/applications/"
    install -m 644 "$here/z0-wallet-256.png" "$d/share/icons/hicolor/256x256/apps/z0-wallet.png"
    install -m 644 "$here/z0-wallet-512.png" "$d/share/icons/hicolor/512x512/apps/z0-wallet.png"
    install -m 644 "$here/z0-wallet.svg" "$d/share/icons/hicolor/scalable/apps/z0-wallet.svg"
    install -m 644 "$here/THIRD-PARTY.txt" "$notices/OFL.txt" -t "$d/" 2>/dev/null || { cp "$here/THIRD-PARTY.txt" "$d/"; cp "$notices/OFL.txt" "$d/"; }
    (cd "$d" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)
    tar -C "$dist" -czf "$d.tar.gz" "$(basename "$d")"
    echo "$d.tar.gz";;
windows)
    t=x86_64-pc-windows-gnu
    build $t
    d="$dist/z0-wallet-$version-$t"
    rm -rf "$d"; mkdir -p "$d"
    cp "$tdir/$t/release/z0-wallet-gui.exe" "$d/z0 Wallet.exe"
    cp "$here/z0-wallet.ico" "$here/THIRD-PARTY.txt" "$notices/OFL.txt" "$d/"
    (cd "$d" && sha256sum "z0 Wallet.exe" z0-wallet.ico THIRD-PARTY.txt OFL.txt > SHA256SUMS)
    (cd "$dist" && rm -f "$(basename "$d").zip" && python3 -c 'import shutil,sys; shutil.make_archive(sys.argv[1], "zip", ".", sys.argv[1])' "$(basename "$d")")
    echo "$d.zip";;
macos)
    for t in aarch64-apple-darwin x86_64-apple-darwin; do build $t; done
    app="$dist/z0 Wallet.app"
    rm -rf "$app"; mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
    lipo -create -output "$app/Contents/MacOS/z0-wallet-gui" \
        "$tdir/aarch64-apple-darwin/release/z0-wallet-gui" "$tdir/x86_64-apple-darwin/release/z0-wallet-gui"
    sed "s/@VERSION@/$version/g" "$here/Info.plist" > "$app/Contents/Info.plist"
    cp "$here/z0-wallet.icns" "$here/THIRD-PARTY.txt" "$notices/OFL.txt" "$app/Contents/Resources/"
    # Ad-hoc signature (Apple Silicon refuses unsigned code). A Developer ID signature and
    # notarization replace it for public releases.
    codesign --force --deep --sign - "$app"
    (cd "$dist" && ditto -c -k --keepParent "z0 Wallet.app" "z0-wallet-$version-macos-universal.zip")
    echo "$dist/z0-wallet-$version-macos-universal.zip";;
*)
    echo "usage: $0 linux|windows|macos" >&2; exit 2;;
esac

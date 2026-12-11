#!/bin/bash
# Desktop wallet release builds: z0-wallet-gui for Linux, Windows and macOS.
#
#   packaging/desktop/build.sh linux     # x86_64-unknown-linux-gnu tarball (on Linux)
#   packaging/desktop/build.sh windows   # x86_64-pc-windows-gnu zip (on Linux, needs mingw-w64)
#   packaging/desktop/build.sh macos     # universal .app in a zip (on macOS, needs Xcode tools)
#
# Output goes to dist/. The archives are complete wallets: besides the GUI they
# hold the built-in node z0d (features z0-node/pqzk, as packaging/release/build.sh builds it),
# the payment prover pa2-prover (payment-air pqzk build) with its AVX2 build pa2-prover-avx2 (the
# wallet uses it on CPUs with AVX2) and its CUDA build pa2-prover-cuda, the stake prover sa2-prover (stake-air pqzk build) with
# sa2-prover-avx2, and the network bundle the wallet finds next to its executable:
#
#   network/payment-suites/pa2-main/   the PA2-MAIN key package (cache/: its proving keys)
#   network/stake-suites/sa2-main/     the SA2-MAIN key package (cache/: its proving keys)
#   network/payment-suites/pa2-test/   the PA2-TEST key package (with --pa2-test-keys)
#   network/stake-suites/sa2-test/     the SA2-TEST key package (with --sa2-test-keys)
#   network/genesis.json               once the chain is launched
#   network/test/genesis.json          the test network's
#
# Windows keeps everything beside "z0 Wallet.exe"; Linux has bin/ and share/z0-wallet/network/;
# the macOS app has the programs in Contents/MacOS and the bundle in Contents/Resources/network.
# The wallet runs on the test network when started with --test.
#
# On a CPU with AVX2, pa2-prover (either build) hands its proofs to pa2-prover-cuda when that
# build finds a usable NVIDIA GPU, and proves on the CPU otherwise (no card, no driver,
# --device cpu). The Linux CUDA build is made here when nvcc is on PATH; the Windows one needs
# MSVC, so it is built on Windows with payment-air/gpu/pqzk/build-windows.cmd and given with
# --pa2-cuda. CUDA_ARCH lists the GPU generations it runs on (default 75,86,89,120: RTX 20, 30,
# 40 and 50 series).
#
# Options (or the environment variables in brackets):
#   --pa2-keys <dir>        PA2-MAIN key package [Z0_PA2_KEYS]
#   --sa2-keys <dir>        SA2-MAIN key package [Z0_SA2_KEYS]
#   --pa2-test-keys <dir>   PA2-TEST key package [Z0_PA2_TEST_KEYS] (optional)
#   --sa2-test-keys <dir>   SA2-TEST key package [Z0_SA2_TEST_KEYS] (optional)
#   --pa2-cache <dir>       proving keys of the payment shapes, made by pa2-cache.sh [Z0_PA2_CACHE]
#   --sa2-cache <dir>       proving keys of the stake programs, made by sa2-cache.sh [Z0_SA2_CACHE]
#   --prep "<shapes>"       payment shapes whose verifier tree (prep_<shape>.bin, 47-113 MB each)
#                           ships too [Z0_PREP] (default "1x2 2x2"; "" for none)
#   --no-cache              ship no proving keys [Z0_NO_CACHE=1]: a wallet then makes each one on
#                           first use (minutes per shape); without it both caches are required
#   --network <dir>         a network bundle holding genesis.json [Z0_NETWORK] (optional)
#   --test-network <dir>    the same for the test network [Z0_TEST_NETWORK] (optional)
#   --target-dir <dir>      cargo target directory for all three workspaces [CARGO_TARGET_DIR]
#   --one-day               main with the one-day reward maturity (feature one-day) [Z0_ONE_DAY=1]
#   --pa2-cuda <file>       a prebuilt pa2-prover-cuda for the target [Z0_PA2_CUDA]
#   --no-gpu                ship without pa2-prover-cuda [Z0_NO_GPU=1]
# The sibling sources payment-air, stake-air and zk-backend-m5 sit next to project.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
sib=$(cd "$root/.." && pwd)
cd "$root"

os="${1:-}"
[ $# -gt 0 ] && shift
pa2_keys="${Z0_PA2_KEYS:?set Z0_PA2_KEYS to the PA2-MAIN key package directory}"
sa2_keys="${Z0_SA2_KEYS:?set Z0_SA2_KEYS to the SA2-MAIN key package directory}"
pa2_test_keys="${Z0_PA2_TEST_KEYS:-}"
sa2_test_keys="${Z0_SA2_TEST_KEYS:-}"
pa2_cache="${Z0_PA2_CACHE:-}"
sa2_cache="${Z0_SA2_CACHE:-}"
network="${Z0_NETWORK:-}"
test_network="${Z0_TEST_NETWORK:-}"
tdir="${CARGO_TARGET_DIR:-$root/target}"
one_day="${Z0_ONE_DAY:-0}"
pa2_cuda="${Z0_PA2_CUDA:-}"
no_gpu="${Z0_NO_GPU:-0}"
prep="${Z0_PREP-1x2 2x2}"
no_cache="${Z0_NO_CACHE:-0}"
while [ $# -gt 0 ]; do
    case "$1" in
        --pa2-keys) pa2_keys="$2"; shift 2 ;;
        --sa2-keys) sa2_keys="$2"; shift 2 ;;
        --pa2-test-keys) pa2_test_keys="$2"; shift 2 ;;
        --sa2-test-keys) sa2_test_keys="$2"; shift 2 ;;
        --pa2-cache) pa2_cache="$2"; shift 2 ;;
        --sa2-cache) sa2_cache="$2"; shift 2 ;;
        --network) network="$2"; shift 2 ;;
        --test-network) test_network="$2"; shift 2 ;;
        --target-dir) tdir="$2"; shift 2 ;;
        --one-day) one_day=1; shift ;;
        --pa2-cuda) pa2_cuda="$2"; shift 2 ;;
        --no-gpu) no_gpu=1; shift ;;
        --prep) prep="$2"; shift 2 ;;
        --no-cache) no_cache=1; shift ;;
        *) echo "build.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
export CARGO_TARGET_DIR="$tdir"

# Build-host paths stay out of the binaries. The last matching prefix wins, widest first.
remap="$HOME=/build ${RUSTUP_HOME:-$HOME/.rustup}=/rustup ${CARGO_HOME:-$HOME/.cargo}=/cargo $sib=/z0"
for s in "$sib"/*; do
    real="$(realpath "$s")"
    [ "$real" = "$s" ] || remap="$remap $real=/z0/${s#$sib/}"
done
remap="$remap $tdir=/target"
rf= cf=
for m in $remap; do rf="$rf --remap-path-prefix=$m" cf="$cf -ffile-prefix-map=$m"; done
export RUSTFLAGS="${RUSTFLAGS:-}$rf" CFLAGS="${CFLAGS:-}$cf" CXXFLAGS="${CXXFLAGS:-}$cf"
if [ "$no_gpu" != 1 ] && [ "$os" != macos ]; then
    if [ -n "$pa2_cuda" ]; then
        [ -f "$pa2_cuda" ] || { echo "build.sh: --pa2-cuda $pa2_cuda: no such file" >&2; exit 2; }
    elif [ "$os" != linux ] || ! command -v nvcc >/dev/null; then
        echo "build.sh: no CUDA build of pa2-prover for $os: give --pa2-cuda FILE (or --no-gpu)" >&2; exit 2
    fi
fi
# Every proving key the manifest of key package $2 asks for (and the verifier trees $4) in $1.
check_cache() {
    local want f
    [ -d "$1" ] || { echo "build.sh: no --$3-cache (make it with $3-cache.sh, or give --no-cache)" >&2; exit 2; }
    if [ "$3" = pa2 ]; then
        want=$(awk '$NF ~ /^vk_[0-9]+x2\.bin$/ {print $1 "x" $2}' "$2/manifest.txt")
    else
        want=$(awk '$NF ~ /^vk_[a-z0-9]+\.bin$/ {print $1}' "$2/manifest.txt")
    fi
    for f in $want; do
        [ -s "$1/pk2_$f.bin" ] && [ -s "$1/pk2_$f.sha3" ] || { echo "build.sh: $1 has no proving key for $f" >&2; exit 2; }
    done
    for f in $4; do
        [ -s "$1/prep_$f.bin" ] || { echo "build.sh: $1 has no prep_$f.bin" >&2; exit 2; }
    done
}
if [ "$no_cache" != 1 ]; then
    check_cache "$pa2_cache" "$pa2_keys" pa2 "$prep"
    check_cache "$sa2_cache" "$sa2_keys" sa2 ""
fi
if [ -n "$pa2_test_keys$sa2_test_keys" ] && { [ -z "$pa2_test_keys" ] || [ -z "$sa2_test_keys" ]; }; then
    echo "build.sh: give both test key packages or neither" >&2; exit 2
fi

version=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"]=="z0-wallet-gui"))')
dist="$root/dist"
notices="$root/crates/z0-wallet-gui/ui/fonts"
mkdir -p "$dist"
gfeat=() zfeat=pqzk
if [ "$one_day" = 1 ]; then
    version="$version-one-day" gfeat=(--features one-day) zfeat=pqzk,one-day
fi
build() { cargo build --release --locked -p z0-wallet-gui ${gfeat[@]+"${gfeat[@]}"} --bin z0-wallet-gui --target "$1"; }

# z0d and the two provers for target $1.
build_tools() {
    cargo build --release --locked -p z0-node --features "$zfeat" --bin z0d --target "$1"
    (cd "$sib/payment-air/pqzk" && cargo build --release --locked -p payment-air --bin pa2-prover --target "$1")
    (cd "$sib/stake-air/pqzk" && cargo build --release --locked -p stake-air --bin sa2-prover --target "$1")
    case "$1" in x86_64-*) ;; *) return ;; esac
    # Same source with AVX2 field arithmetic, in its own target directory: about twice as fast.
    (cd "$sib/payment-air/pqzk" && RUSTFLAGS="$RUSTFLAGS -C target-feature=+avx2" CARGO_TARGET_DIR="$tdir/avx2" cargo build --release --locked -p payment-air --bin pa2-prover --target "$1")
    (cd "$sib/stake-air/pqzk" && RUSTFLAGS="$RUSTFLAGS -C target-feature=+avx2" CARGO_TARGET_DIR="$tdir/avx2" cargo build --release --locked -p stake-air --bin sa2-prover --target "$1")
    if [ "$no_gpu" = 1 ] || [ -n "$pa2_cuda" ] || [ "$os" = macos ]; then return; fi
    (cd "$sib/payment-air/gpu/pqzk" && CUDA_ARCH="${CUDA_ARCH:-75,86,89,120}" RUSTFLAGS="$RUSTFLAGS -C target-feature=+avx2" CARGO_TARGET_DIR="$tdir/avx2" cargo build --release --locked --bin pa2-prover-cuda --target "$1")
    pa2_cuda="$tdir/avx2/$1/release/pa2-prover-cuda"
}

# Copy the CUDA build of pa2-prover into $1 after checking it is an executable for the target
# (magic $2: ELF or MZ).
stage_cuda() {
    [ "$no_gpu" = 1 ] && return
    [[ "$(head -c 4 "$pa2_cuda" | od -An -c | tr -d ' ')" == "$2"* ]] || { echo "build.sh: $pa2_cuda is not a $3 executable" >&2; exit 2; }
    install -m 755 "$pa2_cuda" "$1"
}

# Proving keys $1 into every key package under $2 ($3: pa2 or sa2), and the verifier trees of
# the shapes $4 into the main one (they hold its keys only).
ship_cache() {
    [ "$no_cache" = 1 ] && return
    local k s
    for k in "$2"/*/; do
        mkdir -p "$k/cache"
        cp "$1"/pk2_*.bin "$1"/pk2_*.sha3 "$k/cache/"
    done
    for s in ${4:-}; do
        cp "$1/prep_$s.bin" "$2/$3-main/cache/"
    done
}

# The network bundle in $1.
stage_network() {
    for k in "$pa2_keys" "$sa2_keys" $pa2_test_keys $sa2_test_keys; do
        [ -f "$k/manifest.txt" ] || { echo "build.sh: no manifest.txt in key package $k" >&2; exit 2; }
    done
    mkdir -p "$1/payment-suites" "$1/stake-suites"
    cp -rL "$pa2_keys" "$1/payment-suites/pa2-main"
    cp -rL "$sa2_keys" "$1/stake-suites/sa2-main"
    if [ -n "$pa2_test_keys" ]; then
        cp -rL "$pa2_test_keys" "$1/payment-suites/pa2-test"
        cp -rL "$sa2_test_keys" "$1/stake-suites/sa2-test"
    fi
    ship_cache "$pa2_cache" "$1"/payment-suites pa2 "$prep"
    ship_cache "$sa2_cache" "$1"/stake-suites sa2
    if [ -n "$network" ]; then
        [ -s "$network/genesis.json" ] || { echo "build.sh: $network has no genesis.json" >&2; exit 2; }
        cp "$network/genesis.json" "$1/"
    fi
    if [ -n "$test_network" ]; then
        [ -s "$test_network/genesis.json" ] || { echo "build.sh: $test_network has no genesis.json" >&2; exit 2; }
        mkdir -p "$1/test"
        cp "$test_network/genesis.json" "$1/test/"
    fi
    for m in "$1"/*-suites/*/manifest.txt; do
        check_keys "$(dirname "$m")"
        echo "manifest ${m#$1/} sha3-512 $(python3 -c 'import hashlib,sys; print(hashlib.sha3_512(open(sys.argv[1],"rb").read()).hexdigest())' "$m")"
    done
}

# Every key file the manifest in $1 names is there with its SHA3-512.
check_keys() {
    python3 - "$1" <<'EOF'
import hashlib, os, sys
d = sys.argv[1]
n = 0
for line in open(os.path.join(d, "manifest.txt")):
    t = line.split()
    if not t or not t[-1].endswith(".bin"):
        continue
    want = next((x for x in t if len(x) == 128), None)
    p = os.path.join(d, t[-1])
    if not os.path.isfile(p):
        sys.exit(f"build.sh: {p} named in manifest.txt is missing")
    if want and hashlib.sha3_512(open(p, "rb").read()).hexdigest() != want.lower():
        sys.exit(f"build.sh: {p} does not match manifest.txt")
    n += 1
if n == 0:
    sys.exit(f"build.sh: {d}/manifest.txt names no key file")
EOF
}

# The archive $1 holds the key packages under the prefix $2.
check_archive() {
    python3 - "$1" "$2" "${pa2_test_keys:+test}" <<'EOF'
import sys, tarfile, zipfile
path, prefix, test = sys.argv[1], sys.argv[2], sys.argv[3]
names = zipfile.ZipFile(path).namelist() if path.endswith(".zip") else tarfile.open(path).getnames()
packages = ["payment-suites/pa2-main", "stake-suites/sa2-main"]
if test:
    packages += ["payment-suites/pa2-test", "stake-suites/sa2-test"]
for k in packages:
    files = [n for n in names if n.startswith(f"{prefix}/{k}/") and n.endswith(".bin")]
    if f"{prefix}/{k}/manifest.txt" not in names or not files:
        sys.exit(f"build.sh: {path} lacks the key package {prefix}/{k}")
EOF
}

sums() { (cd "$1" && find . -type f ! -name SHA256SUMS -printf '%P\n' | sort | xargs -d '\n' sha256sum > SHA256SUMS); }

case "$os" in
linux)
    t=x86_64-unknown-linux-gnu
    build $t
    build_tools $t
    r="$tdir/$t/release"
    d="$dist/z0-wallet-$version-$t"
    rm -rf "$d"; mkdir -p "$d/bin" "$d/share/applications" "$d/share/icons/hicolor/256x256/apps" "$d/share/icons/hicolor/512x512/apps" "$d/share/icons/hicolor/scalable/apps"
    install -m 755 "$r/z0-wallet-gui" "$r/z0d" "$r/pa2-prover" "$r/sa2-prover" "$d/bin/"
    install -m 755 "$tdir/avx2/$t/release/pa2-prover" "$d/bin/pa2-prover-avx2"
    install -m 755 "$tdir/avx2/$t/release/sa2-prover" "$d/bin/sa2-prover-avx2"
    stage_cuda "$d/bin/pa2-prover-cuda" '177ELF' Linux
    stage_network "$d/share/z0-wallet/network"
    install -m 644 "$here/z0-wallet.desktop" "$d/share/applications/"
    install -m 644 "$here/z0-wallet-256.png" "$d/share/icons/hicolor/256x256/apps/z0-wallet.png"
    install -m 644 "$here/z0-wallet-512.png" "$d/share/icons/hicolor/512x512/apps/z0-wallet.png"
    install -m 644 "$here/z0-wallet.svg" "$d/share/icons/hicolor/scalable/apps/z0-wallet.svg"
    install -m 644 "$here/THIRD-PARTY.txt" "$notices/OFL.txt" -t "$d/" 2>/dev/null || { cp "$here/THIRD-PARTY.txt" "$d/"; cp "$notices/OFL.txt" "$d/"; }
    sums "$d"
    tar -C "$dist" -czf "$d.tar.gz" "$(basename "$d")"
    check_archive "$d.tar.gz" "$(basename "$d")/share/z0-wallet/network"
    echo "$d.tar.gz";;
windows)
    t=x86_64-pc-windows-gnu
    build $t
    build_tools $t
    r="$tdir/$t/release"
    d="$dist/z0-wallet-$version-$t"
    rm -rf "$d"; mkdir -p "$d"
    cp "$r/z0-wallet-gui.exe" "$d/z0 Wallet.exe"
    cp "$r/z0d.exe" "$r/pa2-prover.exe" "$r/sa2-prover.exe" "$d/"
    cp "$tdir/avx2/$t/release/pa2-prover.exe" "$d/pa2-prover-avx2.exe"
    cp "$tdir/avx2/$t/release/sa2-prover.exe" "$d/sa2-prover-avx2.exe"
    # The import libraries name their symbols after the build directory.
    x86_64-w64-mingw32-strip "$d"/*.exe
    stage_cuda "$d/pa2-prover-cuda.exe" 'MZ' Windows
    stage_network "$d/network"
    if [ -n "$pa2_test_keys" ]; then
        printf '@start "" "%%~dp0z0 Wallet.exe" --test\r\n' > "$d/z0 Wallet (test network).cmd"
    fi
    cp "$here/z0-wallet.ico" "$here/THIRD-PARTY.txt" "$notices/OFL.txt" "$d/"
    sums "$d"
    (cd "$dist" && rm -f "$(basename "$d").zip" && python3 -c 'import shutil,sys; shutil.make_archive(sys.argv[1], "zip", ".", sys.argv[1])' "$(basename "$d")")
    check_archive "$d.zip" "$(basename "$d")/network"
    echo "$d.zip";;
macos)
    # A universal app: Apple silicon and Intel slices of the GUI, z0d and the provers, the
    # AVX2 provers for Intel Macs, the network bundle in Contents/Resources/network.
    app="$dist/z0 Wallet.app"
    rm -rf "$app"; mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
    for t in aarch64-apple-darwin x86_64-apple-darwin; do build $t; build_tools $t; done
    for b in z0-wallet-gui z0d pa2-prover sa2-prover; do
        lipo -create -output "$app/Contents/MacOS/$b" "$tdir/aarch64-apple-darwin/release/$b" "$tdir/x86_64-apple-darwin/release/$b"
    done
    for b in pa2-prover sa2-prover; do
        install -m 755 "$tdir/avx2/x86_64-apple-darwin/release/$b" "$app/Contents/MacOS/$b-avx2"
    done
    # Debug maps on macOS name the object files by absolute build path: none ship.
    strip -S -x "$app"/Contents/MacOS/*
    stage_network "$app/Contents/Resources/network"
    sed "s/@VERSION@/$version/g" "$here/Info.plist" > "$app/Contents/Info.plist"
    cp "$here/z0-wallet.icns" "$here/THIRD-PARTY.txt" "$notices/OFL.txt" "$app/Contents/Resources/"
    # Ad-hoc signature (Apple silicon refuses unsigned code).
    codesign --force --deep --sign - "$app"
    codesign --verify --deep --strict "$app"
    z="z0-wallet-$version-macos-universal"
    (cd "$dist" && rm -rf "$z" "$z.zip" && mkdir "$z" && ditto "z0 Wallet.app" "$z/z0 Wallet.app" && ditto -c -k --keepParent "$z" "$z.zip" && rm -rf "$z")
    check_archive "$dist/$z.zip" "$z/z0 Wallet.app/Contents/Resources/network"
    echo "$dist/$z.zip";;
*)
    echo "usage: $0 linux|windows|macos [--pa2-keys DIR] [--sa2-keys DIR] [--pa2-test-keys DIR] [--sa2-test-keys DIR] [--pa2-cache DIR] [--sa2-cache DIR] [--network DIR] [--test-network DIR] [--target-dir DIR] [--one-day] [--pa2-cuda FILE | --no-gpu] [--prep SHAPES] [--no-cache]" >&2; exit 2;;
esac

#!/bin/bash
# Desktop wallet release builds: z0-wallet-gui for Linux, Windows and macOS.
#
#   packaging/desktop/build.sh linux     # x86_64-unknown-linux-gnu tarball (on Linux)
#   packaging/desktop/build.sh windows   # x86_64-pc-windows-gnu zip (on Linux, needs mingw-w64)
#   packaging/desktop/build.sh macos     # universal .app in a zip (on macOS, needs Xcode tools)
#
# Output goes to dist/, with SHA256SUMS over the wallet archives there. Archives are
# reproducible: names sorted, owner 0, file times SOURCE_DATE_EPOCH (default: the commit time),
# modes u=rwX,go=rX. The archives are complete wallets: besides the GUI they
# hold the built-in node z0d (features z0-node/pqzk, as packaging/release/build.sh builds it),
# the payment prover pa2-prover (payment-air pqzk build) with its AVX2 and AVX-512 builds
# pa2-prover-avx2 and pa2-prover-avx512 (the wallet runs the fastest one the CPU has) and its CUDA
# build pa2-prover-cuda, the stake prover sa2-prover (stake-air pqzk build) with sa2-prover-avx2
# and sa2-prover-avx512, and the network bundle the wallet finds next to its executable:
#
#   network/payment-suites/pa2-main/   the PA2-MAIN key package (cache/: its proving keys)
#   network/stake-suites/sa2-main/     the SA2-MAIN key package (cache/: its proving keys)
#   network/payment-suites/pa2-test/   the PA2-TEST key package (with --pa2-test-keys)
#   network/stake-suites/sa2-test/     the SA2-TEST key package (with --sa2-test-keys)
#   network/payment-suites/pa2-main-d2g/  the key package of the fork suite (with --pa2-fork-keys)
#   network/payment-suites/pa2-test-d2g/  the same for the test network (with --pa2-fork-test-keys)
#   network/payment-suites/pa2-main-d2g8/ the key package of the next fork's suite (with --pa2-batch-keys)
#   network/payment-suites/pa2-test-d2g8/ the same for the test network (with --pa2-batch-test-keys)
#   network/payment-suites/pa2-main-d2w/ the key package of the 2027 upgrade's suite (with --pa2-rows-keys)
#   network/payment-suites/pa2-test-d2w/ the same for the test network (with --pa2-rows-test-keys)
#   network/genesis.json               once the chain is launched
#   network/headers.start              checked header states to start from (z0-wallet header-start)
#   network/test/genesis.json          the test network's
#
# Windows keeps everything beside "z0 Wallet.exe"; Linux has bin/ and share/z0-wallet/network/;
# the macOS app has the programs in Contents/MacOS and the bundle in Contents/Resources/network.
# The wallet runs on the test network when started with --test.
#
# On a CPU with AVX2, pa2-prover (either build) hands its proofs to pa2-prover-cuda when that
# build finds a usable NVIDIA GPU, and proves on the CPU otherwise (no card, no driver,
# --device cpu). The Linux CUDA build is made here when nvcc is on PATH; the Windows one needs
# MSVC, so it is built on Windows with circuits/payment-air/gpu/pqzk/build-windows.cmd and given with
# --pa2-cuda. CUDA_ARCH lists the GPU generations it runs on (default 75,86,89,120: RTX 20, 30,
# 40 and 50 series).
#
# Options (or the environment variables in brackets):
#   --pa2-keys <dir>        PA2-MAIN key package [Z0_PA2_KEYS]
#   --sa2-keys <dir>        SA2-MAIN key package [Z0_SA2_KEYS]
#   --pa2-test-keys <dir>   PA2-TEST key package [Z0_PA2_TEST_KEYS] (optional)
#   --sa2-test-keys <dir>   SA2-TEST key package [Z0_SA2_TEST_KEYS] (optional)
#   --pa2-fork-keys <dir>   key package of the payment suite fork, main [Z0_PA2_FORK_KEYS] (optional)
#   --pa2-fork-test-keys <dir>  the same for the test network [Z0_PA2_FORK_TEST_KEYS] (optional)
#   --pa2-fork-cache <dir>  proving keys of the fork suite, made by pa2-cache.sh with Z0_PA2_KIND=pa2-d2g-pqzk [Z0_PA2_FORK_CACHE]
#   --pa2-batch-keys <dir>  key package of the next payment suite fork (suite 4), main [Z0_PA2_BATCH_KEYS] (optional)
#   --pa2-batch-test-keys <dir>  the same for the test network [Z0_PA2_BATCH_TEST_KEYS] (optional)
#                           Suite 4 has suite 3's circuit: the fork cache, made from the suite 4
#                           package, serves both.
#   --pa2-rows-keys <dir>   key package of the 2027 upgrade's payment suite (suite 5), main [Z0_PA2_ROWS_KEYS] (optional)
#   --pa2-rows-test-keys <dir>  the same for the test network [Z0_PA2_ROWS_TEST_KEYS] (optional)
#   --pa2-rows-cache <dir>  proving keys of suite 5, made by pa2-cache.sh with Z0_PA2_KIND=pa2-d2w-pqzk [Z0_PA2_ROWS_CACHE]
#   --pa2-cache <dir>       proving keys of the payment shapes, made by pa2-cache.sh [Z0_PA2_CACHE]
#   --sa2-cache <dir>       proving keys of the stake programs, made by sa2-cache.sh [Z0_SA2_CACHE]
#   --prep "<shapes>"       payment shapes whose verifier tree (prep_<shape>.bin, 47-113 MB each)
#                           ships too, e.g. "1x2 2x2" [Z0_PREP] (default none: made on first use)
#   --no-cache              ship no proving keys [Z0_NO_CACHE=1]: a wallet then makes each one on
#                           first use (minutes per shape); without it both caches are required
#   --network <dir>         a network bundle holding genesis.json [Z0_NETWORK] (optional)
#   --test-network <dir>    the same for the test network [Z0_TEST_NETWORK] (optional)
#   --target-dir <dir>      cargo target directory for all three workspaces [CARGO_TARGET_DIR]
#   --pa2-cuda <file>       a prebuilt pa2-prover-cuda for the target [Z0_PA2_CUDA]
#   --no-gpu                ship without pa2-prover-cuda [Z0_NO_GPU=1]
# The circuits build from circuits/ and the proof engine from stark-backend/.
#
# Release gate: before building, cargo must resolve z0d with pqzk and the Keccak GKR suite and
# pa2-prover with keccak-gkr, and neither them nor the GUI with one-day, test-hooks or the
# native stake test features. After building, the SHA3-512 of every key package manifest that
# ships must be one the shipped z0d has compiled in (PA2-MAIN-D2G and PA2-TEST-D2G included),
# and on Linux `z0d capabilities` must name the pqzk build. Any mismatch stops the build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd -P)
cd "$root"

os="${1:-}"
[ $# -gt 0 ] && shift
pa2_keys="${Z0_PA2_KEYS:?set Z0_PA2_KEYS to the PA2-MAIN key package directory}"
sa2_keys="${Z0_SA2_KEYS:?set Z0_SA2_KEYS to the SA2-MAIN key package directory}"
pa2_test_keys="${Z0_PA2_TEST_KEYS:-}"
sa2_test_keys="${Z0_SA2_TEST_KEYS:-}"
pa2_fork_keys="${Z0_PA2_FORK_KEYS:-}"
pa2_fork_test_keys="${Z0_PA2_FORK_TEST_KEYS:-}"
pa2_fork_cache="${Z0_PA2_FORK_CACHE:-}"
pa2_batch_keys="${Z0_PA2_BATCH_KEYS:-}"
pa2_batch_test_keys="${Z0_PA2_BATCH_TEST_KEYS:-}"
pa2_rows_keys="${Z0_PA2_ROWS_KEYS:-}"
pa2_rows_test_keys="${Z0_PA2_ROWS_TEST_KEYS:-}"
pa2_rows_cache="${Z0_PA2_ROWS_CACHE:-}"
pa2_cache="${Z0_PA2_CACHE:-}"
sa2_cache="${Z0_SA2_CACHE:-}"
network="${Z0_NETWORK:-}"
test_network="${Z0_TEST_NETWORK:-}"
tdir="${CARGO_TARGET_DIR:-$root/target}"
pa2_cuda="${Z0_PA2_CUDA:-}"
no_gpu="${Z0_NO_GPU:-0}"
prep="${Z0_PREP-}"
no_cache="${Z0_NO_CACHE:-0}"
while [ $# -gt 0 ]; do
    case "$1" in
        --pa2-keys) pa2_keys="$2"; shift 2 ;;
        --sa2-keys) sa2_keys="$2"; shift 2 ;;
        --pa2-test-keys) pa2_test_keys="$2"; shift 2 ;;
        --sa2-test-keys) sa2_test_keys="$2"; shift 2 ;;
        --pa2-fork-keys) pa2_fork_keys="$2"; shift 2 ;;
        --pa2-fork-test-keys) pa2_fork_test_keys="$2"; shift 2 ;;
        --pa2-fork-cache) pa2_fork_cache="$2"; shift 2 ;;
        --pa2-batch-keys) pa2_batch_keys="$2"; shift 2 ;;
        --pa2-batch-test-keys) pa2_batch_test_keys="$2"; shift 2 ;;
        --pa2-rows-keys) pa2_rows_keys="$2"; shift 2 ;;
        --pa2-rows-test-keys) pa2_rows_test_keys="$2"; shift 2 ;;
        --pa2-rows-cache) pa2_rows_cache="$2"; shift 2 ;;
        --pa2-cache) pa2_cache="$2"; shift 2 ;;
        --sa2-cache) sa2_cache="$2"; shift 2 ;;
        --network) network="$2"; shift 2 ;;
        --test-network) test_network="$2"; shift 2 ;;
        --target-dir) tdir="$2"; shift 2 ;;
        --pa2-cuda) pa2_cuda="$2"; shift 2 ;;
        --no-gpu) no_gpu=1; shift ;;
        --prep) prep="$2"; shift 2 ;;
        --no-cache) no_cache=1; shift ;;
        *) echo "build.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done
export CARGO_TARGET_DIR="$tdir"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || true)}"
[ -n "$SOURCE_DATE_EPOCH" ] || { echo "build.sh: set SOURCE_DATE_EPOCH (this tree is no git checkout)" >&2; exit 2; }
export SOURCE_DATE_EPOCH

# Build-host paths stay out of the binaries. The last matching prefix wins, widest first.
remap="$HOME=/build ${RUSTUP_HOME:-$HOME/.rustup}=/rustup ${CARGO_HOME:-$HOME/.cargo}=/cargo $root=/z0/project $tdir=/target"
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
zfeat=pqzk
build() { cargo build --release --locked -p z0-wallet-gui --bin z0-wallet-gui --target "$1"; }

# The features cargo resolves for the shipped programs on target $1 (see the release gate).
check_features() {
    local tree
    tree=$(cargo tree --locked -e no-dev --target "$1" -p z0-node --features "$zfeat" --prefix none -f '{p}|{f}')
    want_feature "$tree" z0-node pqzk z0d
    want_feature "$tree" payment-air-zk keccak-gkr z0d
    refuse_features "$tree" z0d
    tree=$(cargo tree --locked -e no-dev --target "$1" -p z0-wallet-gui --prefix none -f '{p}|{f}')
    refuse_features "$tree" z0-wallet-gui
    tree=$(cd "$root/circuits/payment-air/pqzk" && cargo tree --locked -e no-dev --target "$1" -p payment-air --prefix none -f '{p}|{f}')
    want_feature "$tree" payment-air keccak-gkr pa2-prover
    refuse_features "$tree" pa2-prover
    tree=$(cd "$root/circuits/stake-air/pqzk" && cargo tree --locked -e no-dev --target "$1" -p stake-air --prefix none -f '{p}|{f}')
    refuse_features "$tree" sa2-prover
}
want_feature() {
    grep -Eq "^$2 v[^|]*\|(.*,)?$3(,| |\$)" <<<"$1" || { echo "build.sh: $4 would be built without feature $3 of $2" >&2; exit 1; }
}
refuse_features() {
    local bad
    bad=$(grep -E '\|(.*,)?(one-day|test-hooks|dev-stake-native|test-stake-native)(,| |$)' <<<"$1" | sort -u || true)
    [ -z "$bad" ] || { echo "build.sh: $2 would be built with test features:" >&2; echo "$bad" >&2; exit 1; }
}

# The key packages in network bundle $1 are the ones z0d $2 pins: the SHA3-512 of every shipped
# manifest is compiled into it.
check_pins() {
    local m h
    for m in "$1"/*-suites/*/manifest.txt; do
        h=$(python3 -c 'import hashlib,sys; print(hashlib.sha3_512(open(sys.argv[1],"rb").read()).hexdigest())' "$m")
        LC_ALL=C grep -aqF "$h" "$2" || { echo "build.sh: ${m#$1/} (sha3-512 $h) is not a key package $(basename "$2") pins" >&2; exit 1; }
    done
    case "$2" in *.exe)
        if LC_ALL=C grep -aqF 'built without the `pqzk` feature' "$2"; then
            echo "build.sh: $2 does not check main-network proofs" >&2; exit 1
        fi;;
    esac
}

# What the z0d $1 says of itself, on a host that runs it: the pqzk build, nothing else.
check_capabilities() {
    local caps
    caps=$("$1" capabilities) || { echo "build.sh: $1 does not answer capabilities" >&2; exit 1; }
    case "$caps" in
        *'"features":["pqzk"]'*'"main_proof_checking":true'*) echo "z0d $caps" ;;
        *) echo "build.sh: $1 is not the main-network build: $caps" >&2; exit 1 ;;
    esac
}

# Same modes for everyone in stage directory $1 (no file only its builder can read).
normalize_modes() { chmod -R u=rwX,go=rX "$1"; }

# zip $2.zip in $1 from the directory $1/$2, entries sorted, times SOURCE_DATE_EPOCH.
zip_dir() {
    rm -f "$1/$2.zip"
    python3 - "$1" "$2" "$SOURCE_DATE_EPOCH" <<'PY'
import os, sys, time, zipfile
out, name, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
stamp = time.gmtime(max(epoch, 315532800))[:6]
with zipfile.ZipFile(os.path.join(out, name + ".zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for top, dirs, files in os.walk(os.path.join(out, name)):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(top, f)
            info = zipfile.ZipInfo(os.path.relpath(p, out), stamp)
            info.external_attr = (os.stat(p).st_mode & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as fh:
                z.writestr(info, fh.read())
PY
}

# SHA256SUMS over the wallet archives in dist/.
archive_sums() {
    (cd "$dist" && find . -maxdepth 1 -type f \( -name 'z0-wallet-*.tar.gz' -o -name 'z0-wallet-*.zip' \) -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$dist/SHA256SUMS"
    cat "$dist/SHA256SUMS"
}

# z0d and the two provers for target $1.
build_tools() {
    cargo build --release --locked -p z0-node --features "$zfeat" --bin z0d --target "$1"
    (cd "$root/circuits/payment-air/pqzk" && cargo build --release --locked -p payment-air --bin pa2-prover --target "$1")
    (cd "$root/circuits/stake-air/pqzk" && cargo build --release --locked -p stake-air --bin sa2-prover --target "$1")
    case "$1" in x86_64-*) ;; *) return ;; esac
    # Same source with AVX2 field arithmetic, in its own target directory: about twice as fast.
    (cd "$root/circuits/payment-air/pqzk" && RUSTFLAGS="$RUSTFLAGS -C target-feature=+avx2" CARGO_TARGET_DIR="$tdir/avx2" cargo build --release --locked -p payment-air --bin pa2-prover --target "$1")
    (cd "$root/circuits/stake-air/pqzk" && RUSTFLAGS="$RUSTFLAGS -C target-feature=+avx2" CARGO_TARGET_DIR="$tdir/avx2" cargo build --release --locked -p stake-air --bin sa2-prover --target "$1")
    # And for x86-64-v4 (AVX-512) on the CPUs that have it, not on Intel Macs.
    if [ "$os" != macos ]; then
        (cd "$root/circuits/payment-air/pqzk" && RUSTFLAGS="$RUSTFLAGS -C target-cpu=x86-64-v4" CARGO_TARGET_DIR="$tdir/avx512" cargo build --release --locked -p payment-air --bin pa2-prover --target "$1")
        (cd "$root/circuits/stake-air/pqzk" && RUSTFLAGS="$RUSTFLAGS -C target-cpu=x86-64-v4" CARGO_TARGET_DIR="$tdir/avx512" cargo build --release --locked -p stake-air --bin sa2-prover --target "$1")
    fi
    if [ "$no_gpu" = 1 ] || [ -n "$pa2_cuda" ] || [ "$os" = macos ]; then return; fi
    (cd "$root/circuits/payment-air/gpu/pqzk" && CUDA_ARCH="${CUDA_ARCH:-75,86,89,120}" RUSTFLAGS="$RUSTFLAGS -C target-feature=+avx2" CARGO_TARGET_DIR="$tdir/avx2" cargo build --release --locked --bin pa2-prover-cuda --target "$1")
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
        # the proving keys of the fork suite differ and are made on first use
        case "$k" in *-d2g/|*-d2g8/|*-d2w/) continue ;; esac
        mkdir -p "$k/cache"
        cp "$1"/pk2_*.bin "$1"/pk2_*.sha3 "$k/cache/"
    done
    for s in ${4:-}; do
        cp "$1/prep_$s.bin" "$2/$3-main/cache/"
    done
}

# The network bundle in $1.
stage_network() {
    for k in "$pa2_keys" "$sa2_keys" $pa2_test_keys $sa2_test_keys $pa2_fork_keys $pa2_fork_test_keys $pa2_batch_keys $pa2_batch_test_keys $pa2_rows_keys $pa2_rows_test_keys; do
        [ -f "$k/manifest.txt" ] || { echo "build.sh: no manifest.txt in key package $k" >&2; exit 2; }
    done
    mkdir -p "$1/payment-suites" "$1/stake-suites"
    cp -rL "$pa2_keys" "$1/payment-suites/pa2-main"
    cp -rL "$sa2_keys" "$1/stake-suites/sa2-main"
    if [ -n "$pa2_test_keys" ]; then
        cp -rL "$pa2_test_keys" "$1/payment-suites/pa2-test"
        cp -rL "$sa2_test_keys" "$1/stake-suites/sa2-test"
    fi
    if [ -n "$pa2_fork_keys" ]; then
        cp -rL "$pa2_fork_keys" "$1/payment-suites/pa2-main-d2g"
    fi
    if [ -n "$pa2_fork_test_keys" ]; then
        cp -rL "$pa2_fork_test_keys" "$1/payment-suites/pa2-test-d2g"
    fi
    if [ -n "$pa2_batch_keys" ]; then
        cp -rL "$pa2_batch_keys" "$1/payment-suites/pa2-main-d2g8"
    fi
    if [ -n "$pa2_batch_test_keys" ]; then
        cp -rL "$pa2_batch_test_keys" "$1/payment-suites/pa2-test-d2g8"
    fi
    if [ -n "$pa2_rows_keys" ]; then
        cp -rL "$pa2_rows_keys" "$1/payment-suites/pa2-main-d2w"
    fi
    if [ -n "$pa2_rows_test_keys" ]; then
        cp -rL "$pa2_rows_test_keys" "$1/payment-suites/pa2-test-d2w"
    fi
    if [ -n "$pa2_rows_cache" ] && [ "$no_cache" != 1 ]; then
        for k in "$1"/payment-suites/*-d2w; do
            [ -d "$k" ] || continue
            mkdir -p "$k/cache"
            cp "$pa2_rows_cache"/pk2_*.bin "$pa2_rows_cache"/pk2_*.sha3 "$k/cache/"
        done
        for s in $prep; do
            [ -d "$1/payment-suites/pa2-main-d2w" ] && [ -s "$pa2_rows_cache/prep_$s.bin" ] && cp "$pa2_rows_cache/prep_$s.bin" "$1/payment-suites/pa2-main-d2w/cache/"
        done
    fi
    if [ -n "$pa2_fork_cache" ] && [ "$no_cache" != 1 ]; then
        for k in "$1"/payment-suites/*-d2g "$1"/payment-suites/*-d2g8; do
            [ -d "$k" ] || continue
            mkdir -p "$k/cache"
            cp "$pa2_fork_cache"/pk2_*.bin "$pa2_fork_cache"/pk2_*.sha3 "$k/cache/"
        done
        for s in $prep; do
            for k in pa2-main-d2g pa2-main-d2g8; do
                [ -d "$1/payment-suites/$k" ] && [ -s "$pa2_fork_cache/prep_$s.bin" ] && cp "$pa2_fork_cache/prep_$s.bin" "$1/payment-suites/$k/cache/"
            done
        done
    fi
    ship_cache "$pa2_cache" "$1"/payment-suites pa2 "$prep"
    ship_cache "$sa2_cache" "$1"/stake-suites sa2
    if [ -n "$network" ]; then
        [ -s "$network/genesis.json" ] || { echo "build.sh: $network has no genesis.json" >&2; exit 2; }
        cp "$network/genesis.json" "$1/"
        if [ -f "$network/headers.start" ]; then cp "$network/headers.start" "$1/"; fi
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
    python3 - "$1" "$2" "${pa2_test_keys:+test}" "${pa2_fork_keys:+fork}" "${pa2_batch_keys:+batch}" "${pa2_rows_keys:+rows}" <<'EOF'
import sys, tarfile, zipfile
path, prefix, test, fork, batch, rows = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
names = zipfile.ZipFile(path).namelist() if path.endswith(".zip") else tarfile.open(path).getnames()
packages = ["payment-suites/pa2-main", "stake-suites/sa2-main"]
if test:
    packages += ["payment-suites/pa2-test", "stake-suites/sa2-test"]
if fork:
    packages += ["payment-suites/pa2-main-d2g"]
if batch:
    packages += ["payment-suites/pa2-main-d2g8"]
if rows:
    packages += ["payment-suites/pa2-main-d2w"]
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
    check_features $t
    build $t
    build_tools $t
    r="$tdir/$t/release"
    d="$dist/z0-wallet-$version-$t"
    rm -rf "$d"; mkdir -p "$d/bin" "$d/share/applications" "$d/share/icons/hicolor/256x256/apps" "$d/share/icons/hicolor/512x512/apps" "$d/share/icons/hicolor/scalable/apps"
    install -m 755 "$r/z0-wallet-gui" "$r/z0d" "$r/pa2-prover" "$r/sa2-prover" "$d/bin/"
    install -m 755 "$tdir/avx2/$t/release/pa2-prover" "$d/bin/pa2-prover-avx2"
    install -m 755 "$tdir/avx2/$t/release/sa2-prover" "$d/bin/sa2-prover-avx2"
    install -m 755 "$tdir/avx512/$t/release/pa2-prover" "$d/bin/pa2-prover-avx512"
    install -m 755 "$tdir/avx512/$t/release/sa2-prover" "$d/bin/sa2-prover-avx512"
    stage_cuda "$d/bin/pa2-prover-cuda" '177ELF' Linux
    strip --strip-all "$d"/bin/*
    stage_network "$d/share/z0-wallet/network"
    check_pins "$d/share/z0-wallet/network" "$d/bin/z0d"
    check_capabilities "$d/bin/z0d"
    install -m 644 "$here/z0-wallet.desktop" "$d/share/applications/"
    install -m 644 "$here/z0-wallet-256.png" "$d/share/icons/hicolor/256x256/apps/z0-wallet.png"
    install -m 644 "$here/z0-wallet-512.png" "$d/share/icons/hicolor/512x512/apps/z0-wallet.png"
    install -m 644 "$here/z0-wallet.svg" "$d/share/icons/hicolor/scalable/apps/z0-wallet.svg"
    install -m 644 "$here/THIRD-PARTY.txt" "$notices/OFL.txt" -t "$d/" 2>/dev/null || { cp "$here/THIRD-PARTY.txt" "$d/"; cp "$notices/OFL.txt" "$d/"; }
    normalize_modes "$d"
    sums "$d"
    tar -C "$dist" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
        -cf - "$(basename "$d")" | gzip -9n > "$d.tar.gz"
    check_archive "$d.tar.gz" "$(basename "$d")/share/z0-wallet/network"
    archive_sums
    echo "$d.tar.gz";;
windows)
    t=x86_64-pc-windows-gnu
    check_features $t
    build $t
    build_tools $t
    r="$tdir/$t/release"
    d="$dist/z0-wallet-$version-$t"
    rm -rf "$d"; mkdir -p "$d"
    cp "$r/z0-wallet-gui.exe" "$d/z0 Wallet.exe"
    cp "$r/z0d.exe" "$r/pa2-prover.exe" "$r/sa2-prover.exe" "$d/"
    cp "$tdir/avx2/$t/release/pa2-prover.exe" "$d/pa2-prover-avx2.exe"
    cp "$tdir/avx2/$t/release/sa2-prover.exe" "$d/sa2-prover-avx2.exe"
    cp "$tdir/avx512/$t/release/pa2-prover.exe" "$d/pa2-prover-avx512.exe"
    cp "$tdir/avx512/$t/release/sa2-prover.exe" "$d/sa2-prover-avx512.exe"
    # The import libraries name their symbols after the build directory.
    x86_64-w64-mingw32-strip "$d"/*.exe
    stage_cuda "$d/pa2-prover-cuda.exe" 'MZ' Windows
    stage_network "$d/network"
    check_pins "$d/network" "$d/z0d.exe"
    if [ -n "$pa2_test_keys" ]; then
        printf '@start "" "%%~dp0z0 Wallet.exe" --test\r\n' > "$d/z0 Wallet (test network).cmd"
    fi
    cp "$here/z0-wallet.ico" "$here/THIRD-PARTY.txt" "$notices/OFL.txt" "$d/"
    normalize_modes "$d"
    sums "$d"
    zip_dir "$dist" "$(basename "$d")"
    check_archive "$d.zip" "$(basename "$d")/network"
    archive_sums
    echo "$d.zip";;
macos)
    # A universal app: Apple silicon and Intel slices of the GUI, z0d and the provers, the
    # AVX2 provers for Intel Macs, the network bundle in Contents/Resources/network.
    app="$dist/z0 Wallet.app"
    rm -rf "$app"; mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
    for t in aarch64-apple-darwin x86_64-apple-darwin; do check_features $t; build $t; build_tools $t; done
    for b in z0-wallet-gui z0d pa2-prover sa2-prover; do
        lipo -create -output "$app/Contents/MacOS/$b" "$tdir/aarch64-apple-darwin/release/$b" "$tdir/x86_64-apple-darwin/release/$b"
    done
    for b in pa2-prover sa2-prover; do
        install -m 755 "$tdir/avx2/x86_64-apple-darwin/release/$b" "$app/Contents/MacOS/$b-avx2"
    done
    # Debug maps on macOS name the object files by absolute build path: none ship.
    strip -S -x "$app"/Contents/MacOS/*
    stage_network "$app/Contents/Resources/network"
    check_pins "$app/Contents/Resources/network" "$app/Contents/MacOS/z0d"
    case "$(uname -m)" in arm64|x86_64) check_capabilities "$app/Contents/MacOS/z0d" ;; esac
    sed "s/@VERSION@/$version/g" "$here/Info.plist" > "$app/Contents/Info.plist"
    cp "$here/z0-wallet.icns" "$here/THIRD-PARTY.txt" "$notices/OFL.txt" "$app/Contents/Resources/"
    normalize_modes "$app"
    # Ad-hoc signature (Apple silicon refuses unsigned code).
    codesign --force --deep --sign - "$app"
    codesign --verify --deep --strict "$app"
    z="z0-wallet-$version-macos-universal"
    (cd "$dist" && rm -rf "$z" "$z.zip" && mkdir "$z" && ditto "z0 Wallet.app" "$z/z0 Wallet.app" && ditto -c -k --keepParent "$z" "$z.zip" && rm -rf "$z")
    check_archive "$dist/$z.zip" "$z/z0 Wallet.app/Contents/Resources/network"
    archive_sums
    echo "$dist/$z.zip";;
*)
    echo "usage: $0 linux|windows|macos [--pa2-keys DIR] [--sa2-keys DIR] [--pa2-test-keys DIR] [--sa2-test-keys DIR] [--pa2-fork-keys DIR] [--pa2-fork-test-keys DIR] [--pa2-fork-cache DIR] [--pa2-batch-keys DIR] [--pa2-batch-test-keys DIR] [--pa2-rows-keys DIR] [--pa2-rows-test-keys DIR] [--pa2-rows-cache DIR] [--pa2-cache DIR] [--sa2-cache DIR] [--network DIR] [--test-network DIR] [--target-dir DIR] [--pa2-cuda FILE | --no-gpu] [--prep SHAPES] [--no-cache]" >&2; exit 2;;
esac

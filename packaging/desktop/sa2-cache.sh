#!/bin/bash
# Proving keys of every stake program of an SA2 key package, for the desktop wallet to ship
# (build.sh --sa2-cache). A wallet without them generates each program's key on first use:
# several minutes per program on a desktop CPU, before the first stake, unstake or withdrawal.
#
#   packaging/desktop/sa2-cache.sh <sa2-prover> <key package> <out dir> [programs]
#
# Each program is proven once from a stake-air fixture (bench/fixtures/note3), which makes the
# prover generate the key, check it against the manifest and cache it in <out>. The key depends
# on the manifest's parameters, not on the fixture. Programs default to those the manifest lists.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
prover=$(realpath "${1:?sa2-prover}")
keys=$(cd "${2:?key package}" && pwd)
out=$(mkdir -p "${3:?out dir}" && cd "$3" && pwd)
shift 3
manifest=$(python3 -c 'import hashlib,sys; print(hashlib.sha3_512(open(sys.argv[1],"rb").read()).hexdigest())' "$keys/manifest.txt")
binding=$(awk '$1 == "binding" {print $2}' "$keys/manifest.txt")
programs=("$@")
[ ${#programs[@]} -gt 0 ] || mapfile -t programs < <(awk '$NF ~ /^vk_[a-z0-9]+\.bin$/ {print $1}' "$keys/manifest.txt")
fixtures="$root/circuits/stake-air/bench/fixtures/note3"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for p in "${programs[@]}"; do
    f="$fixtures/$p.bin"
    [ -n "$binding" ] && [ -f "$fixtures/$binding-$p.bin" ] && f="$fixtures/$binding-$p.bin"
    start=$(date +%s)
    "$prover" prove --keys "$keys" --manifest "$manifest" --cache "$out" --input "$f" --out "$work/$p.proof" | tail -1 || true
    [ -s "$out/pk2_$p.bin" ] && [ -s "$out/pk2_$p.sha3" ] || { echo "sa2-cache.sh: no proving key for $p" >&2; exit 1; }
    echo "$p $(( $(date +%s) - start )) s $(stat -c %s "$out/pk2_$p.bin") bytes"
done

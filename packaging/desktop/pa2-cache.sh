#!/bin/bash
# Proving keys of every payment shape of a PA2 key package, for the desktop wallet to ship
# (build.sh --pa2-cache). A wallet without them generates each shape's key on its first payment
# of that shape: two to four minutes per shape on a desktop CPU.
#
#   [Z0_PA2_KIND=pa2-d2g-pqzk] packaging/desktop/pa2-cache.sh <pa2-prover> <key package> <out dir> [shapes]
#
# Each shape is proven once from a fixture input (payment-air examples/make_input, built here),
# which makes the prover generate the key, check it against the manifest and cache it in <out>.
# Keygen is deterministic and the files depend on the verifying keys only, so the same set serves
# every package with the same keys (main and test) and every prover build of the same params_id;
# the wallet's prover checks each file against the pinned manifest before use. Shapes default to
# those the manifest lists. About 14 GB of memory for the largest shape.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
prover=$(realpath "${1:?pa2-prover}")
keys=$(cd "${2:?key package}" && pwd)
out=$(mkdir -p "${3:?out dir}" && cd "$3" && pwd)
shift 3
manifest=$(python3 -c 'import hashlib,sys; print(hashlib.sha3_512(open(sys.argv[1],"rb").read()).hexdigest())' "$keys/manifest.txt")
maturity=$(awk '$1 == "maturity" {print $2}' "$keys/manifest.txt")
note=$(awk '$1 == "note" {print $2}' "$keys/manifest.txt")
# the fixture's reward input is at least 10,080 blocks old, which any maturity up to that accepts
[ "${maturity:-0}" -ge 10080 ] || maturity=10080
shapes=("$@")
[ ${#shapes[@]} -gt 0 ] || mapfile -t shapes < <(awk '$NF ~ /^vk_[0-9]+x2\.bin$/ {print $1 "x" $2}' "$keys/manifest.txt")
(cd "$root/circuits/payment-air/pqzk" && cargo build --release --locked --offline --example make_input)
make_input="${CARGO_TARGET_DIR:-$root/circuits/payment-air/pqzk/target}/release/examples/make_input"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for s in "${shapes[@]}"; do
    "$make_input" d2 "$s" "$work/in_$s.bin" "$maturity" "${note:-2}"
    start=$(date +%s)
    "$prover" prove --kind "${Z0_PA2_KIND:-pa2-d2-pqzk}" --keys "$keys" --manifest "$manifest" --cache "$out" --input "$work/in_$s.bin" --out "$work/proof_$s.bin" | tail -1
    [ -s "$out/pk2_$s.bin" ] && [ -s "$out/pk2_$s.sha3" ] || { echo "pa2-cache.sh: no proving key for $s" >&2; exit 1; }
    echo "$s $(( $(date +%s) - start )) s $(stat -c %s "$out/pk2_$s.bin") bytes"
done

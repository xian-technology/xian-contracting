#!/usr/bin/env bash
# Compare the native consensus engine and the shipped wallet module on one funded ledger.
set -euo pipefail

pkg="$(cd "$(dirname "$0")/../packages/xian-matrict" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
case "$(uname -s)" in
  Darwin) library=libxian_matrict.dylib ;;
  *) library=libxian_matrict.so ;;
esac

cargo test --locked --manifest-path "$pkg/Cargo.toml"
"$pkg/scripts/build-native.sh" "$work"
python3.14 "$pkg/native/tests/abi.py" "$work/$library" "$work/native.bin" "$work/spend.bin"
python3.14 "$pkg/native/tests/prover.py" "$work/xian-matrict-prove" "$work/spend.bin" "$work/native.bin"
node "$pkg/native/tests/wasm.mjs" "$pkg/wasm/xian_matrict_n50.wasm" "$work/native.bin" "$work/wasm.bin"
cmp "$work/native.bin" "$work/wasm.bin"

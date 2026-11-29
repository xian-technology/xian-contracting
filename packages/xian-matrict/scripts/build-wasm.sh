#!/bin/sh
# A WASI sysroot supplies libm's correctly rounded binary64 fma and memory functions.
# There are no WASI imports in the final standalone artifact.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
dest=${1:-"$root/wasm/xian_matrict_n50.wasm"}
: "${WASI_SYSROOT:?set WASI_SYSROOT to the official wasi-sdk-34 sysroot}"
cc=${WASM_CC:-clang}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$cc" --target=wasm32-wasip1 --sysroot="$WASI_SYSROOT" -std=c11 -O3 -DXMT_WALLET_WASM -fwrapv \
    -ffp-contract=off -fno-strict-aliasing -Wno-psabi -nostartfiles -fvisibility=hidden \
    -include "$root/native/namespace.h" -I"$root/native" -I"$root/native/ref" -I"$root/native/portable" \
    "$root"/native/*.c "$root"/native/ref/*.c "$root"/native/portable/*.c \
    -nodefaultlibs -lc -lm -Wl,--no-entry -Wl,--strip-all -Wl,--gc-sections \
    -Wl,-z,stack-size=2097152 -Wl,--initial-memory=25165824 -Wl,--max-memory=25165824 \
    -Wl,--export=xmt_call -Wl,--export=xmt_input -Wl,--export=xmt_output \
    -Wl,--export=xmt_clear -Wl,--export-memory -o "$tmp/engine.wasm"
mkdir -p "$(dirname "$dest")"
cp "$tmp/engine.wasm" "$dest"

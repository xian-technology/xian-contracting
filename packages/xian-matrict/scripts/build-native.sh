#!/bin/sh
# Usage: CC=cc sh scripts/build-native.sh /absolute/output
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
dest=${1:?output directory required}
mkdir -p "$dest"
dest=$(CDPATH= cd -- "$dest" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cc=${CC:-cc}
for src in "$root"/native/*.c "$root"/native/ref/*.c "$root"/native/portable/*.c; do
    obj="$tmp/$(basename "$src" .c).o"
    "$cc" -std=c11 -O3 -fPIC -fwrapv -fno-strict-aliasing -ffp-contract=off -Wno-psabi \
        -include "$root/native/namespace.h" -I"$root/native" -I"$root/native/ref" -I"$root/native/portable" \
        ${XMT_CFLAGS:-} -c "$src" -o "$obj"
done
ar rcs "$tmp/libxian_matrict.a" "$tmp"/*.o
case $(uname -s) in Darwin) ext=dylib; link=-dynamiclib; identity="-Wl,-install_name,@rpath/libxian_matrict.dylib";; *) ext=so; link=-shared; identity="-Wl,-soname,libxian_matrict.so";; esac
"$cc" "$link" "$identity" "$tmp"/*.o -lm ${XMT_CFLAGS:-} -o "$tmp/libxian_matrict.$ext"
cp "$tmp/libxian_matrict.a" "$tmp/libxian_matrict.$ext" "$dest/"
"$cc" -std=c11 -O3 -I"$root/native" "$root/native/tools/prove.c" \
    "$tmp/libxian_matrict.a" -lm ${XMT_CFLAGS:-} -o "$dest/xian-matrict-prove"

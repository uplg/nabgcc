#!/bin/sh
# lapin's boot bytecode, fw/src/boot.bc, from the C firmware's source
# (mtl/boot/boot.0.0.0.13.mtl), with what lapin changes in it:
#
#   - BUILD is lapin's name (BUILD in fw/src/host.rs, eight characters),
#     where the C build stamps its commit: the server's "b=", the foot of
#     the setup page and the firmware's identity card then say which
#     firmware runs. Until this, lapin carried r3's bytecode as it was
#     and answered "b87975e1", as r3.
#   - the setup page's choice says "WPA2 / WPA3" where the C firmware's
#     says "WPA2": lapin joins with WPA3 a network that offers it, with
#     the key typed there. In its list of networks, one that offers
#     WPA3 says "WPA3": lapin tells it in the scan's rate set
#     (RATES_WPA3, core/src/wifi.rs), the scan's code staying "WPA2".
#   - boot.patch, since lapin 0.2: the setup page takes the keys the
#     rabbit trusts (the server's pin, the program key) and forgets
#     them (docs/lapin-natives.md), and the factory test (the button
#     held eight seconds in setup mode, with the recording and WAV
#     helpers only it used) is gone: lapin's selftest image does those
#     checks, and the room went to TLS. Its four pages are written
#     short (labels around their fields, no ids, unquoted attributes,
#     one small style): the same fields, names and routes, 0.6 KB less
#     in the image. Seven functions nothing calls are gone too.
#
# The compiler learns lapin's natives from natives.patch (their names,
# numbers and types; mtl/mtl_linux itself is left as it is). Nothing
# else moves: with r3's BUILD, no change of words and the same patched
# compiler, r3's bytecode comes back byte for byte (./boot.sh --check).
# Needs Docker (the Metal compiler is a 32-bit Linux program); run it
# after changing the bytecode's source or BUILD, and commit boot.bc.
set -eu
cd "$(dirname "$0")/.."

build=$(sed -n 's/^pub const BUILD: &\[u8; 8\] = b"\(.*\)";$/\1/p' lapin/fw/src/host.rs)
[ "${#build}" -eq 8 ] || { echo "no BUILD of eight characters in fw/src/host.rs" >&2; exit 1; }

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
src=mtl/boot/boot.0.0.0.13.mtl

if [ "${1:-}" = --check ]; then
    sed -e 's/^const BUILD="[^"]*";;/const BUILD="b87975e1";;/' "$src" > "$out/boot.mtl"
else
    sed -e "s/^const BUILD=\"[^\"]*\";;/const BUILD=\"$build\";;/" \
        -e 's|^      WPA2 encryption</td>|      WPA2 / WPA3 encryption</td>|' \
        -e 's|"\\"/> WPA2</label>|"\\"/> WPA2 / WPA3</label>|' \
        -e 's|(webcrypt encryption \& 0xf0)|(if rateset\&0x8000 then "WPA3" else webcrypt encryption \& 0xf0)|' \
        "$src" > "$out/boot.mtl"
    # Each change must have found its line.
    grep -q "^const BUILD=\"$build\";;" "$out/boot.mtl"
    [ "$(grep -c 'WPA2 / WPA3 encryption</td>' "$out/boot.mtl")" -eq 1 ]
    [ "$(grep -c '> WPA2 / WPA3</label>' "$out/boot.mtl")" -eq 1 ]
    [ "$(grep -c 'if rateset&0x8000 then "WPA3" else webcrypt' "$out/boot.mtl")" -eq 1 ]
    patch -s "$out/boot.mtl" < lapin/boot.patch
fi

docker run --rm --platform linux/amd64 \
    -v "$PWD/mtl/mtl_linux":/mtl:ro -v "$PWD/lapin/natives.patch":/natives.patch:ro \
    -v "$out":/out debian:trixie sh -c '
    apt-get update -qq >/dev/null 2>&1 &&
    apt-get install -y -qq --no-install-recommends g++-multilib make patch >/dev/null 2>&1 &&
    cp -r /mtl /tmp/mtl && patch -s -d /tmp/mtl -p1 < /natives.patch &&
    make -C /tmp/mtl clean comp >/dev/null 2>&1 &&
    cd /out && /tmp/mtl/mtl_compiler boot.mtl boot.bc >/dev/null'

if [ "${1:-}" = --check ]; then
    git show wpa23-gtk-r3:lapin/fw/src/boot.bc 2>/dev/null > "$out/r3.bc" ||
        git show 1445b45:lapin/fw/src/boot.bc > "$out/r3.bc"
    cmp "$out/boot.bc" "$out/r3.bc" && echo "r3's boot bytecode, byte for byte"
else
    cp "$out/boot.bc" lapin/fw/src/boot.bc
    echo "fw/src/boot.bc: $(wc -c < lapin/fw/src/boot.bc | tr -d ' ') bytes, BUILD $build"
fi

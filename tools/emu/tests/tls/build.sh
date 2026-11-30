#!/bin/sh
# probe.bc from probe.mtl, with the Metal compiler that knows lapin's
# natives (lapin/natives.patch), as lapin/boot.sh builds the boot. Needs
# Docker; commit probe.bc.
set -eu
cd "$(dirname "$0")"
root=$(cd ../../../.. && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cp probe.mtl "$out/"
docker run --rm --platform linux/amd64 \
    -v "$root/mtl/mtl_linux":/mtl:ro -v "$root/lapin/natives.patch":/natives.patch:ro \
    -v "$out":/out debian:trixie sh -c '
    apt-get update -qq >/dev/null 2>&1 &&
    apt-get install -y -qq --no-install-recommends g++-multilib make patch >/dev/null 2>&1 &&
    cp -r /mtl /tmp/mtl && patch -s -d /tmp/mtl -p1 < /natives.patch &&
    make -C /tmp/mtl clean comp >/dev/null 2>&1 &&
    cd /out && /tmp/mtl/mtl_compiler probe.mtl probe.bc > probe.log 2>&1 || { tail -5 probe.log; exit 1; }'
cp "$out/probe.bc" probe.bc
echo "probe.bc: $(wc -c < probe.bc | tr -d ' ') bytes"

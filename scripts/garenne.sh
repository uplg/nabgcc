#!/usr/bin/env bash
# Garenne, the rabbit's application bytecode, as the tests that want it
# get it in the CI and in scripts/ci-local.sh: the build published with
# a clapier release (github.com/synthe-se/clapier, built and tested by
# its own CI with the Metal compiler), fetched once, checked, and kept
# in the user's cache. Prints the file's path, for NABEMU_GARENNE.
set -euo pipefail
version=v0.4.0
sum=d42ad8a2ebbf553feb9dbbcc0ec5eb359e776a7e52fe22a56bf1a1ded272ed81
dir="${XDG_CACHE_HOME:-$HOME/.cache}/nabemu"
file="$dir/garenne-$version.bin"
if ! echo "$sum  $file" | shasum -a 256 -c --status 2>/dev/null; then
    mkdir -p "$dir"
    curl -sSLf --proto '=https' -o "$file.part" \
        "https://github.com/synthe-se/clapier/releases/download/$version/garenne-$version.bin"
    echo "$sum  $file.part" | shasum -a 256 -c --status || {
        echo "garenne $version: not the build expected" >&2
        exit 1
    }
    mv "$file.part" "$file"
fi
echo "$file"

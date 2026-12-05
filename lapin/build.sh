#!/usr/bin/env bash
# Build the rabbit's firmware (an ELF for the emulator and a raw image).
#
#   ./build.sh                the images, around the frozen rescue core
#   ./build.sh --refreeze     first make the rescue core built from these
#                             sources the frozen one (rescue/core.bin and
#                             rescue/core.sym, to commit), then the images
#   ./build.sh --core-update  also target/lapin-core-update.bin, the one
#                             image a rabbit takes a new rescue core from
#
# The rescue core is frozen (src/boot.rs): every image carries the core
# committed in rescue/core.bin, not the one the sources build, so that a
# change in the code the core shares with the application never makes an
# ordinary update rewrite the first sectors, where a power cut is fatal.
# Refreezing is a deliberate act: the rabbits already out keep their core
# until they are sent an image built --core-update, whose trailer says
# "LAPU" where every other says "LAPR".
set -euo pipefail
refreeze=false
core_update=false
for arg in "$@"; do
    case "$arg" in
    --refreeze) refreeze=true ;;
    --core-update) core_update=true ;;
    *)
        echo "usage: $0 [--refreeze] [--core-update]" >&2
        exit 2
        ;;
    esac
done
cd "$(dirname "$0")/fw"
cargo build --release
out=../target/thumbv4t-none-eabi/release
arm-none-eabi-size "$out/rescue" "$out/lapin" "$out/bench" "$out/selftest" 2>/dev/null || ls -l "$out"

# The code that runs from RAM while the flash is busy must reach nothing
# in the flash: every branch in the initialised data stays in RAM, and
# the only jump through a register is the return (`bx lr`, or Thumb's
# `pop {rN}` then `bx rN`).
if ! command -v arm-none-eabi-objdump >/dev/null; then
    echo "arm-none-eabi-objdump is missing: the code in RAM cannot be checked" >&2
    exit 1
fi
for elf in rescue lapin; do
    bad=$(arm-none-eabi-objdump -d -j .data "$out/$elf" | awk '
        /^[0-9a-f]+ <.*>:$/ { next }
        $3 ~ /^(b|bl|blx|b[a-z][a-z])(\.n|\.w)?$/ && $4 !~ /^(1[0-9a-f]{7})$/ { print }
        $3 ~ /^bx/ && $4 != "lr" && prev != "pop {" $4 "}" { print }
        $3 == "ldr" && $4 ~ /^pc,/ { print }
        $3 == "mov" && $4 ~ /^pc,/ { print }
        { prev = $3 " " $4 }')
    if [ -n "$bad" ]; then
        echo "$elf: code in RAM reaches outside it:" >&2
        echo "$bad" >&2
        exit 1
    fi
done

# The rescue core these sources build, padded to its 20 KB and ending on
# its trailer ("LAPR", the CRC-32 of the bytes before it): what
# --refreeze takes.
arm-none-eabi-objcopy -O binary "$out/rescue" ../target/rescue.bin
python3 - ../target/rescue.bin ../target/rescue-core.bin <<'PY'
import struct, sys, zlib
rescue = open(sys.argv[1], 'rb').read()
size = 20 * 1024
if len(rescue) > size - 8:
    sys.exit(f"the rescue core takes {len(rescue)} bytes, more than its {size - 8}")
core = rescue + b'\xff' * (size - 8 - len(rescue))
core += struct.pack('<II', 0x5250414C, zlib.crc32(core) & 0xFFFFFFFF)
open(sys.argv[2], 'wb').write(core)
PY
rescue_len=$(($(wc -c < ../target/rescue.bin)))
if $refreeze; then
    cp ../target/rescue-core.bin ../rescue/core.bin
    # Where its functions lie, for a console's addresses on a rabbit.
    arm-none-eabi-nm -n -C --defined-only "$out/rescue" > ../rescue/core.sym
    echo "rescue core refrozen: rescue/core.bin and rescue/core.sym, to commit"
fi

# The frozen core, checked: its length, its trailer and CRC, and vectors
# that are not the C firmware's (src/boot.rs, is_c_image).
python3 - ../rescue/core.bin <<'PY'
import struct, sys, zlib
core = open(sys.argv[1], 'rb').read()
size = 20 * 1024
if len(core) != size:
    sys.exit(f"{sys.argv[1]}: {len(core)} bytes, not {size}")
magic, crc = struct.unpack_from('<II', core, size - 8)
if magic != 0x5250414C or crc != zlib.crc32(core[:size - 8]) & 0xFFFFFFFF:
    sys.exit(f"{sys.argv[1]}: its trailer does not check")
c_vectors = struct.pack('<8I', *[0xE59FF018] * 5, 0xE1A00000, 0xE59FF014, 0xE59FF014)
if core.startswith(c_vectors):
    sys.exit(f"{sys.argv[1]}: opens on the C firmware's vectors")
PY
if ! cmp -s ../rescue/core.bin ../target/rescue-core.bin; then
    echo "note: the rescue core these sources build differs from the frozen one;"
    echo "      the images carry the frozen one (./build.sh --refreeze to change it)"
fi

# The images a rabbit takes (src/boot.rs): the frozen rescue core in its
# 20 KB, then the application with its header's length and CRC filled
# in. lapin-full.bin is what gets flashed, or sent over the air: an
# update that brings the same rescue core rewrites the application alone.
# A signed image carries a trailer of 72 bytes (its sequence number, r,
# s and "LFWR": ../docs/lapin-natives.md), and flashFirmware, like
# garenne, takes nothing past the settings sector at 0x1F000 with it:
# an image may take 124 KB less those 72 bytes.
ceiling=$((124 * 1024 - 72))
for app in lapin bench selftest; do
    arm-none-eabi-objcopy -O binary "$out/$app" "../target/$app.bin"
    python3 - "../rescue/core.bin" "../target/$app.bin" "../target/$app-full.bin" "$ceiling" <<'PY'
import struct, sys, zlib
core = open(sys.argv[1], 'rb').read()
app = bytearray(open(sys.argv[2], 'rb').read())
ceiling = int(sys.argv[4])
if struct.unpack_from('<I', app, 0)[0] != 0x4150414C:
    sys.exit(f"{sys.argv[2]}: no application header")
if len(core) + len(app) > ceiling:
    sys.exit(f"{sys.argv[2]}: {len(core) + len(app)} bytes with the rescue core, over the "
             f"{ceiling} that leave a signed image's 72-byte trailer below the settings at 0x1F000")
struct.pack_into('<I', app, 4, len(app))
struct.pack_into('<I', app, 8, zlib.crc32(bytes(app[12:])) & 0xFFFFFFFF)
open(sys.argv[2], 'wb').write(app)
open(sys.argv[3], 'wb').write(core + app)
PY
done
rm -f ../target/lapin-core-update.bin
if $core_update; then
    # The same image, its trailer's magic "LAPU": a rabbit whose core
    # differs writes this one whole, from sector 0 (a power cut in the
    # first 20 KB of that write kills it). Never sent by accident: an
    # ordinary update with another core is refused.
    python3 - ../target/lapin-full.bin ../target/lapin-core-update.bin <<'PY'
import struct, sys
image = bytearray(open(sys.argv[1], 'rb').read())
struct.pack_into('<I', image, 20 * 1024 - 8, 0x5550414C)
open(sys.argv[2], 'wb').write(image)
PY
fi
for image in ../target/*-full.bin ../target/lapin-core-update.bin; do
    [ -f "$image" ] && echo "$(wc -c < "$image") $image"
done

# The first flash, from the C firmware (r3), takes lapin-full.bin too:
# r3 is handed the rescue core alone and the core writes the rest
# (src/boot.rs, image_in_ram).
full=$(($(wc -c < ../target/lapin-full.bin)))
echo "lapin-full.bin: $full bytes of the $ceiling a signed image leaves below the settings, $((ceiling - full)) free"
echo "rescue core: $rescue_len bytes of its $((20 * 1024 - 8)) (as built from these sources)"

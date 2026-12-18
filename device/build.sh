#!/usr/bin/env bash
# DWRoot device-side build script (runs on Linux build host, e.g. yqh610devserver)
# Usage: ./build.sh [KMI ...]   default KMI: android15-6.6
set -euo pipefail
cd "$(dirname "$0")"

CC=aarch64-linux-gnu-gcc
STRIP=aarch64-linux-gnu-strip
KMIS=("$@")
[ ${#KMIS[@]} -eq 0 ] && KMIS=(android15-6.6)
DDK_RELEASE=20260828

echo "=== 1. splicehelper (freestanding static) ==="
$CC splicehelper.c syscalls.S -o splicehelper \
    -nostdlib -static -ffreestanding -fno-stack-protector -fomit-frame-pointer
$STRIP splicehelper

echo "=== 2. dfroot.ko via ddk container ==="
mkdir -p ko
for kmi in "${KMIS[@]}"; do
    echo "--- building dfroot.ko for $kmi ---"
    docker run --rm --pid=host --network=none \
        -v "$PWD:/proj" -e KMI="$kmi" \
        "ghcr.io/ylarod/ddk-min:${kmi}-${DDK_RELEASE}" \
        bash -c 'set -e; cd /proj/lkm; make -j$(nproc) OBJCOPY=llvm-objcopy; \
                 cp dfroot.ko /proj/ko/dfroot-$KMI.ko; make clean'
done

echo "=== 3. placeholder .ko for KMIs not built ==="
for k in android12-5.10 android13-5.10 android13-5.15 android14-5.15 \
         android14-6.1 android15-6.6 android16-6.12 android17-6.18; do
    [ -f "ko/dfroot-$k.ko" ] || : > "ko/dfroot-$k.ko"
done

echo "=== 4. dwroot exploit binary ==="
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. \
    exp_dw.c libcxx.S elf_parser.c -o dwroot \
    -Wl,-z,max-page-size=16384

echo "=== 5. bootstrap ==="
$CC -O2 -static bootstrap.c -o bootstrap -Wl,-z,max-page-size=16384

echo "=== 6. kpmctl userspace client ==="
$CC -O2 -static kpmprobe.c -o kpmctl

echo "=== done ==="
ls -la dwroot bootstrap splicehelper ko/
file dwroot bootstrap

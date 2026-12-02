#!/usr/bin/env bash
# build.sh -- cross-compile ARMv7 uClibc artifacts and build the Rust workspace.
#
# Offline sovereignty (C4):
#   1. Run once online to vendor all Cargo crates:   ./build.sh --vendor
#   2. Thereafter every build runs 100% air-gapped:  ./build.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

DO_VENDOR=0
while [ $# -gt 0 ]; do
  case "$1" in
    --vendor) DO_VENDOR=1; shift 1;;
    *) echo "[build] unknown arg: $1" >&2; exit 2;;
  esac
done

if [ "$DO_VENDOR" -eq 1 ]; then
  echo "[*] vendoring Rust dependencies for air-gapped builds (C4)"
  mkdir -p "$HERE/.cargo"
  ( cd "$HERE" && cargo vendor vendor ) > "$HERE/.cargo/config.toml"
  echo "[*] wrote $HERE/.cargo/config.toml + vendor/ (offline builds ready)"
  exit 0
fi

ROOTFS="${ROOTFS:-}"
TC="$HERE/third_party/armv7-eabihf--uclibc--stable"
CC="$TC/bin/arm-linux-gcc"
AFL="$HERE/third_party/AFLplusplus"

# ARMv7-A (Thumb-2 interworking default); links ONLY against uClibc libc.so.0
# (no -ldl needed since liboracle.c uses raw syscalls instead of dlsym).
CFLAGS="-march=armv7-a -O2"

[ -x "$CC" ] || { echo "[!] cross gcc missing: $CC (vendor Buildroot ARMv7 uClibc toolchain under third_party/)"; exit 1; }

echo "[*] cc = $("$CC" -dumpversion) ($CC)"

# (1) Oracle + co-fuzzing seam + self-desock shim -> liboracle.so
# Link directly against the target rootfs's libc.so.0 when available so the
# ELF DT_NEEDED matches the firmware's uClibc loader (/lib/ld-uClibc.so.0)
# instead of pulling in the toolchain's newer ld-uClibc.so.1.
if [ -n "$ROOTFS" ] && [ -f "$ROOTFS/lib/libc.so.0" ]; then
  echo "[*] building liboracle.so (linked against $ROOTFS/lib/libc.so.0)"
  "$CC" -shared -fPIC $CFLAGS -nodefaultlibs \
        -o "$HERE/liboracle.so" "$HERE/oracle/liboracle.c" \
        "$ROOTFS/lib/libc.so.0" -lgcc
else
  echo "[*] building liboracle.so (toolchain uClibc)"
  "$CC" -shared -fPIC $CFLAGS \
        -o "$HERE/liboracle.so" "$HERE/oracle/liboracle.c"
fi
readelf -d "$HERE/liboracle.so" | grep -E 'NEEDED|SONAME' | sed 's/^/      /' || true

# (2) Layer-A safety-net target -> dummy_parser (ARMv7 uClibc, 5 seeded bugs incl. C1 config-gated)
echo "[*] building test_target/dummy_parser"
"$CC" $CFLAGS -o "$HERE/test_target/dummy_parser" "$HERE/test_target/dummy_parser.c"
file "$HERE/test_target/dummy_parser" | sed 's/^/      /' || true

# (3) Install liboracle.so into rootfs/lib if ROOTFS is provided and writable
if [ -n "$ROOTFS" ] && [ -d "$ROOTFS/lib" ]; then
  cp -f "$HERE/liboracle.so" "$ROOTFS/lib/" \
    && echo "[*] installed liboracle.so into $ROOTFS/lib" \
    || echo "[!] could not copy into $ROOTFS/lib"
fi

# (4) Build Rust workspace (fzxfuzz + fzxtools); automatically use --offline when vendored
CARGO_FLAGS="--release"
if [ -d "$HERE/vendor" ] && [ -f "$HERE/.cargo/config.toml" ]; then
  CARGO_FLAGS="--release --offline --frozen"
  echo "[*] building rust workspace (OFFLINE vendored mode)"
else
  echo "[*] building rust workspace (tip: run './build.sh --vendor' once for air-gapped C4 builds)"
fi
( cd "$HERE" && cargo build $CARGO_FLAGS )

# (5) Verify engine readiness
if [ -x "$AFL/afl-qemu-trace" ] && [ -x "$HERE/target/release/fzxfuzz" ] && [ -x "$HERE/target/release/fzxtools" ]; then
  echo "[*] engine ready: fzxfuzz (LibAFL) + fzxtools -> afl-qemu-trace (arm)"
else
  echo "[!] engine not fully built:"
  echo "    afl-qemu-trace: $([ -x "$AFL/afl-qemu-trace" ] && echo ok || echo MISSING)"
  echo "    fzxfuzz:        $([ -x "$HERE/target/release/fzxfuzz" ] && echo ok || echo MISSING)"
  echo "    fzxtools:       $([ -x "$HERE/target/release/fzxtools" ] && echo ok || echo MISSING)"
fi
echo "[*] build.sh done"

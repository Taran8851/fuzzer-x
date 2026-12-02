#!/usr/bin/env bash
# build.sh -- cross-compile the ARM artifacts and locate the engine.
# Offline after first run: toolchain + AFL++ are vendored under third_party/.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

: "${ROOTFS:=/home/alpha/Downloads/firm_router/firm-x/squashfs-root}"
TC="$HERE/third_party/armv7-eabihf--uclibc--stable"
CC="$TC/bin/arm-linux-gcc"
AFL="$HERE/third_party/AFLplusplus"

# ARMv7-A to match the target CPU (Thumb-2 interworking is the gcc default).
# uClibc SONAME from this toolchain is libc.so.0, matching the rootfs loader.
CFLAGS="-march=armv7-a -O2"

[ -x "$CC" ] || { echo "[!] cross gcc missing: $CC (run the toolchain fetch)"; exit 1; }

echo "[*] cc = $("$CC" -dumpversion) ($CC)"

# (1) Oracle/bring-up shim -> liboracle.so
echo "[*] building liboracle.so"
"$CC" -shared -fPIC $CFLAGS \
      -o "$HERE/liboracle.so" "$HERE/oracle/liboracle.c" -ldl
readelf -d "$HERE/liboracle.so" | grep -E 'NEEDED|SONAME' | sed 's/^/      /'

# (2) Layer-A safety-net target -> dummy_parser (ARM uClibc)
echo "[*] building test_target/dummy_parser"
"$CC" $CFLAGS -o "$HERE/test_target/dummy_parser" "$HERE/test_target/dummy_parser.c"
file "$HERE/test_target/dummy_parser" | sed 's/^/      /'

# (3) Make the shim reachable inside the rootfs for LD_PRELOAD by soname.
cp -f "$HERE/liboracle.so" "$ROOTFS/lib/" 2>/dev/null \
  && echo "[*] installed liboracle.so into rootfs/lib" \
  || echo "[!] could not copy into $ROOTFS/lib (will preload by abs path)"

# (4) Build the Rust workspace: fzxfuzz (LibAFL engine) + fzxtools (seeds/
#     triage/metrics). rust-toolchain.toml pins the compiler (see that file).
echo "[*] building rust workspace (fzxfuzz + fzxtools)"
export PATH="$HOME/.cargo/bin:$PATH"
( cd "$HERE" && cargo build --release )

# (5) afl-qemu-trace is still the ARM user-mode qemu the forkserver drives.
if [ -x "$AFL/afl-qemu-trace" ] && [ -x "$HERE/target/release/fzxfuzz" ]; then
  echo "[*] engine ready: fzxfuzz (LibAFL) -> afl-qemu-trace (arm)"
else
  echo "[!] engine not fully built:"
  echo "    afl-qemu-trace: $([ -x "$AFL/afl-qemu-trace" ] && echo ok || echo MISSING)"
  echo "    fzxfuzz:        $([ -x "$HERE/target/release/fzxfuzz" ] && echo ok || echo MISSING)"
fi
echo "[*] build.sh done"

#!/usr/bin/env bash
# setup_deps.sh -- ONE-TIME online bootstrap for a fresh Ubuntu/Debian machine.
# Installs Rust (1.89.0), Bootlin ARMv7 uClibc toolchain, AFL++ (qemuafl ARM),
# and vendors all Rust crates so every subsequent build/run works 100% OFFLINE (C4).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

echo "=== [1/5] Checking OS build packages (requires sudo once) ==="
if ! command -v gcc >/dev/null 2>&1 || ! command -v make >/dev/null 2>&1 || ! command -v ninja >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y \
    build-essential git curl wget xz-utils pkg-config \
    ninja-build meson libglib2.0-dev libpixman-1-dev \
    bison flex python3 python3-venv python3-setuptools \
    qemu-user squashfs-tools
else
  echo "[*] gcc/make/ninja already present"
fi

echo "=== [2/5] Installing Rust toolchain (1.89.0 per rust-toolchain.toml) ==="
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.89.0 --profile minimal
  export PATH="$HOME/.cargo/bin:$PATH"
else
  rustup toolchain install 1.89.0 --profile minimal
fi
rustc --version
cargo --version

echo "=== [3/5] Fetching Bootlin ARMv7 uClibc cross-toolchain into third_party/ ==="
mkdir -p "$HERE/third_party"
TC_DIR="$HERE/third_party/armv7-eabihf--uclibc--stable"
if [ ! -x "$TC_DIR/bin/arm-linux-gcc" ]; then
  TARBALL="armv7-eabihf--uclibc--stable-2026.08-1.tar.xz"
  URL="https://toolchains.bootlin.com/downloads/releases/toolchains/armv7-eabihf/tarballs/$TARBALL"
  TMP_TB="$HERE/third_party/$TARBALL"
  echo "[*] downloading $URL"
  curl -fL "$URL" -o "$TMP_TB"
  rm -rf "$TC_DIR"
  mkdir -p "$TC_DIR"
  tar -xf "$TMP_TB" -C "$TC_DIR" --strip-components=1
  rm -f "$TMP_TB"
  echo "[*] installed ARMv7 uClibc toolchain -> $TC_DIR"
else
  echo "[*] ARMv7 uClibc toolchain already present at $TC_DIR"
fi

echo "=== [4/5] Building AFL++ & ARM qemuafl (afl-qemu-trace) in third_party/AFLplusplus ==="
AFL_DIR="$HERE/third_party/AFLplusplus"
if [ ! -x "$AFL_DIR/afl-fuzz" ] || [ ! -x "$AFL_DIR/afl-qemu-trace" ]; then
  if [ ! -d "$AFL_DIR/.git" ]; then
    git clone --depth 1 https://github.com/AFLplusplus/AFLplusplus.git "$AFL_DIR"
  fi
  (
    cd "$AFL_DIR"
    make -j"$(nproc)" afl-fuzz afl-showmap afl-tmin
    cd qemu_mode
    CPU_TARGET=arm ./build_qemu_support.sh
  )
else
  echo "[*] AFL++ and afl-qemu-trace already present at $AFL_DIR"
fi

echo "=== [5/5] Vendoring Cargo crates for air-gapped C4 builds ==="
./build.sh --vendor

echo
echo "=== Bootstrap complete! Next steps (now 100% offline): ==="
echo "  export PATH=\"\$HOME/.cargo/bin:\$PATH\""
echo "  ./run.sh --time 30 --with-afl                            # Layer-A dummy_parser test"
echo "  ./run.sh --rootfs /path/to/squashfs-root --target httpd --time 300 --with-afl"

#!/usr/bin/env bash
# Builds wsh for each Rust target named into <dir>/wsh-<os>-<arch>[.exe],
# with OpenSSL linked in. A Mac builds the darwin target; Linux builds
# linux-musl (amd64 needs musl-tools, arm64 cargo-zigbuild) and windows-gnu
# (needs mingw-w64 and nasm).
# For the console's download page: build-wsh.sh dist/downloads <target>..., then
#   docker buildx build --build-context downloads=dist ...
set -euo pipefail

dir="${1:?usage: build-wsh.sh <dir> <target>...}"
shift
[ $# -gt 0 ] || { echo "usage: build-wsh.sh <dir> <target>..." >&2; exit 1; }
mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"
cd "$(dirname "$0")/.."

export CC_x86_64_unknown_linux_musl=musl-gcc
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc

for target in "$@"; do
  build=build
  case "$target" in
    aarch64-apple-darwin) name=wsh-darwin-arm64 ;;
    x86_64-unknown-linux-musl) name=wsh-linux-amd64 ;;
    # No distribution packages a musl cross-compiler; zig is one.
    aarch64-unknown-linux-musl) name=wsh-linux-arm64 build=zigbuild ;;
    x86_64-pc-windows-gnu) name=wsh-windows-amd64.exe ;;
    *) echo "no wsh build for $target" >&2; exit 1 ;;
  esac
  rustup target add "$target"
  cargo "$build" --release -p wsh --features static-openssl --target "$target" --config profile.release.strip=true
  built="target/$target/release/wsh"
  [ -f "$built.exe" ] && built="$built.exe"
  cp "$built" "$dir/$name"
done
ls -l "$dir"

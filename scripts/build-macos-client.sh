#!/usr/bin/env bash
# Cross-build the `tally` client for Apple silicon on Linux, for testing on a Mac without a
# Rust toolchain there. Needs clang-18, ld64.lld-18 and llvm-ar-18, and Apple's macOS SDK
# copied from a Mac (Command Line Tools), for example:
#   ssh you@mac 'tar -C /Library/Developer/CommandLineTools/SDKs -czf - MacOSX26.2.sdk' | tar -C ~/sdk -xzf -
# Usage: scripts/build-macos-client.sh ~/sdk/MacOSX26.2.sdk
# Output: target/macos/aarch64-apple-darwin/release/tally (ad-hoc signed by lld; not notarized).
set -euo pipefail
sdk="$(cd "${1:?usage: $0 /path/to/MacOSX.sdk}" && pwd)"
[ -d "$sdk/System/Library/Frameworks/Security.framework" ] || { echo "Not a macOS SDK: $sdk" >&2; exit 1; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tools="$root/target/macos/toolchain"
mkdir -p "$tools"
flags="--target=arm64-apple-macos13.0 -isysroot $sdk -mmacosx-version-min=13.0"
printf '#!/usr/bin/env bash\nexec clang-18 %s "$@"\n' "$flags" > "$tools/cc"
# The name must not end in `ld`: rustc picks the linker flavor from it.
printf '#!/usr/bin/env bash\nexec clang-18 %s -fuse-ld=lld "$@"\n' "$flags" > "$tools/clang-link"
chmod +x "$tools/cc" "$tools/clang-link"
rustup target add aarch64-apple-darwin
cd "$root"
SDKROOT="$sdk" MACOSX_DEPLOYMENT_TARGET=13.0 \
  CC_aarch64_apple_darwin="$tools/cc" CXX_aarch64_apple_darwin="$tools/cc" \
  AR_aarch64_apple_darwin=llvm-ar-18 \
  CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$tools/clang-link" \
  CARGO_TARGET_DIR="$root/target/macos" \
  cargo build --locked --release -p tally-terminal --target aarch64-apple-darwin
echo "Built $root/target/macos/aarch64-apple-darwin/release/tally"

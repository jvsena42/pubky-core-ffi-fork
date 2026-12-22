#!/usr/bin/env bash

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

readonly BASE_DIR="./bindings/android"
readonly JNILIBS_DIR="$BASE_DIR/jniLibs"
readonly SYMBOLS_DIR="$BASE_DIR/symbols"
readonly NDK_VERSION_FILE="$SCRIPT_DIR/.ndk-version"
readonly CARGO_NDK_VERSION="3.5.4"

echo "Starting Android build process..."

if [[ -z "${ANDROID_SDK_ROOT:-}" ]]; then
    if [[ -n "${ANDROID_HOME:-}" ]]; then
        export ANDROID_SDK_ROOT="$ANDROID_HOME"
    else
        echo "Error: ANDROID_SDK_ROOT or ANDROID_HOME must point to the Android SDK." >&2
        exit 1
    fi
fi

if [[ ! -f "$NDK_VERSION_FILE" ]]; then
    echo "Error: pinned NDK version file not found: $NDK_VERSION_FILE" >&2
    exit 1
fi

ANDROID_NDK_VERSION="${ANDROID_NDK_VERSION:-$(tr -d '[:space:]' < "$NDK_VERSION_FILE")}"
readonly ANDROID_NDK_VERSION
readonly NDK_MAJOR_VERSION="${ANDROID_NDK_VERSION%%.*}"

if [[ ! "$NDK_MAJOR_VERSION" =~ ^[0-9]+$ ]] || (( NDK_MAJOR_VERSION < 28 )); then
    echo "Error: Android NDK r28 or newer is required for 16 KB ELF alignment; got '$ANDROID_NDK_VERSION'." >&2
    exit 1
fi

readonly PINNED_NDK="$ANDROID_SDK_ROOT/ndk/$ANDROID_NDK_VERSION"
if [[ ! -d "$PINNED_NDK" ]]; then
    echo "Error: Android NDK $ANDROID_NDK_VERSION is not installed at $PINNED_NDK." >&2
    echo "Install it with: sdkmanager \"ndk;$ANDROID_NDK_VERSION\"" >&2
    exit 1
fi

# cargo-ndk honors these variables. Setting both prevents a developer's older
# default NDK (notably r27 and below) from producing 4 KB-aligned binaries.
export ANDROID_NDK_HOME="$PINNED_NDK"
export NDK_HOME="$PINNED_NDK"

if ! cargo ndk --version 2>/dev/null | grep -Fq "cargo-ndk $CARGO_NDK_VERSION"; then
    echo "Installing cargo-ndk $CARGO_NDK_VERSION..."
    cargo install cargo-ndk --version "$CARGO_NDK_VERSION" --locked
fi

echo "Using Android NDK $ANDROID_NDK_VERSION at $ANDROID_NDK_HOME"

echo "Removing previous Android bindings..."
rm -rf "$BASE_DIR"
mkdir -p "$JNILIBS_DIR"

echo "Building host library for UniFFI binding generation..."
cargo build --release

echo "Adding Android Rust targets..."
rustup target add \
    aarch64-linux-android \
    armv7-linux-androideabi \
    i686-linux-android \
    x86_64-linux-android

echo "Building Rust libraries for all shipped Android ABIs..."
# Keep a content-derived GNU build ID for native crash symbol matching.
# Line tables for the symbol files below; the shipped libraries are stripped. Set here and not in
# Cargo.toml, because the iOS static libraries are never stripped and would grow with it.
CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
CARGO_PROFILE_RELEASE_STRIP=none \
RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-arg=-Wl,--build-id=sha1" \
cargo ndk \
    -o "$JNILIBS_DIR" \
    --manifest-path ./Cargo.toml \
    -t armeabi-v7a \
    -t arm64-v8a \
    -t x86 \
    -t x86_64 \
    build --release

# Strip debug symbols. cargo-ndk 3.x strips release output by default and 4.x does not, so do it
# explicitly rather than depend on a build-tool default that has already changed once.
NDK_BIN="$(dirname "$(ls "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-objcopy 2>/dev/null | head -1)")"
readonly NDK_BIN

# The debug half of each library, in the layout Play Console takes as native debug symbols:
# `<abi>/libpubkycore.so.dbg`. Taken from Cargo's output, because cargo-ndk may already have
# stripped the copy in jniLibs.
echo "Extracting debug symbols..."
for row in armeabi-v7a:armv7-linux-androideabi arm64-v8a:aarch64-linux-android \
    x86:i686-linux-android x86_64:x86_64-linux-android; do
    mkdir -p "$SYMBOLS_DIR/${row%%:*}"
    "$NDK_BIN/llvm-objcopy" --only-keep-debug \
        "target/${row#*:}/release/libpubkycore.so" "$SYMBOLS_DIR/${row%%:*}/libpubkycore.so.dbg"
done

echo "Stripping debug symbols..."
LLVM_STRIP=$(ls "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-strip 2>/dev/null | head -1)
if [[ -z "$LLVM_STRIP" ]]; then
    echo "Error: llvm-strip not found under $ANDROID_NDK_HOME." >&2
    exit 1
fi
find "$JNILIBS_DIR" -name 'libpubkycore.so' -exec "$LLVM_STRIP" {} +

echo "Checking the symbols belong to the stripped libraries..."
LLVM_READELF="$NDK_BIN/llvm-readelf" ./scripts/check_android_symbols.sh "$JNILIBS_DIR" "$SYMBOLS_DIR"

echo "Verifying 16 KB ELF LOAD alignment..."
./scripts/verify_android_page_size.sh "$JNILIBS_DIR"

case "$(uname -s)" in
    Darwin) HOST_LIBRARY="./target/release/libpubkycore.dylib" ;;
    Linux) HOST_LIBRARY="./target/release/libpubkycore.so" ;;
    *)
        echo "Error: unsupported host for UniFFI binding generation: $(uname -s)" >&2
        exit 1
        ;;
esac

if [[ ! -f "$HOST_LIBRARY" ]]; then
    echo "Error: host library not found at $HOST_LIBRARY" >&2
    exit 1
fi

echo "Generating Kotlin bindings..."
readonly TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cargo run --release --bin uniffi-bindgen generate \
    --library "$HOST_LIBRARY" \
    --language kotlin \
    --out-dir "$TMP_DIR"

readonly GENERATED_KOTLIN="$(find "$TMP_DIR" -name pubkycore.kt -type f -print -quit)"
if [[ -z "$GENERATED_KOTLIN" ]]; then
    echo "Error: UniFFI did not generate pubkycore.kt." >&2
    exit 1
fi

mv "$GENERATED_KOTLIN" "$BASE_DIR/pubkycore.kt"

# Throw for a closed object when it is lowered, as bindings before UniFFI 0.29
# did, instead of handing Rust a freed pointer.
python3 ./scripts/patch_kotlin_object_lower.py "$BASE_DIR/pubkycore.kt"

# The four libraries and the binding were just produced from one source, so this can only fail
# on a build-tool mistake.
echo "Checking the libraries export what the binding resolves..."
python3 ./scripts/check_ffi_exports.py --bindings "$BASE_DIR/pubkycore.kt" \
    "$JNILIBS_DIR"/*/libpubkycore.so

echo "Android build process completed successfully!"

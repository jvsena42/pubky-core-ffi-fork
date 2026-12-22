#!/usr/bin/env bash
# Fails unless every library has debug symbols from the same build.
#
#     scripts/check_android_symbols.sh JNILIBS_DIR SYMBOLS_DIR
#
# Compares GNU build IDs, which is how Play and `ndk-stack` pair the two, and checks that the
# symbols have line tables and the library does not.
set -euo pipefail

readonly JNILIBS_DIR="${1:?JNILIBS_DIR}" SYMBOLS_DIR="${2:?SYMBOLS_DIR}"
readonly READELF="${LLVM_READELF:-readelf}"
command -v "$READELF" >/dev/null || { echo "Error: no readelf here; set LLVM_READELF to the NDK's llvm-readelf." >&2; exit 1; }

build_id() { "$READELF" -n "$1" | sed -n 's/.*Build ID: *//p'; }
has_line_tables() { [[ "$("$READELF" -S -W "$1")" == *.debug_line* ]]; }

for abi in armeabi-v7a arm64-v8a x86 x86_64; do
    library="$JNILIBS_DIR/$abi/libpubkycore.so"
    symbols="$SYMBOLS_DIR/$abi/libpubkycore.so.dbg"
    id="$(build_id "$library")"
    if [[ -z "$id" || "$id" != "$(build_id "$symbols")" ]]; then
        echo "Error: $symbols is not from the build of $library." >&2
        exit 1
    fi
    has_line_tables "$symbols" || { echo "Error: $symbols has no line tables." >&2; exit 1; }
    if has_line_tables "$library"; then echo "Error: $library is not stripped." >&2; exit 1; fi
    echo "ok: $abi $id"
done

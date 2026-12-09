#!/usr/bin/env bash
# Builds Unfilter for Windows. Needs:
#   * a clang that runs here: the Android NDK's (Google-signed, so Smart App Control lets it run) or llvm-mingw's
#   * the llvm-mingw sysroot (Windows headers and import libraries): https://github.com/mstorsjo/llvm-mingw
# Override with CLANG=..., MINGW=... if yours are elsewhere.
set -euo pipefail
cd "$(dirname "$0")"

MINGW=${MINGW:-$HOME/tools/llvm-mingw-20261117-ucrt-x86_64}
NDK_BIN=$(ls -d "${LOCALAPPDATA:-$HOME/AppData/Local}"/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/windows-x86_64/bin 2>/dev/null | tail -1 || true)
if [[ -z "${CLANG:-}" ]]; then
  if [[ -n "$NDK_BIN" ]]; then CLANG="$NDK_BIN/clang.exe"; else CLANG="$MINGW/bin/clang.exe"; fi
fi
TOOLBIN=$(dirname "$CLANG")
WINDRES=${WINDRES:-$TOOLBIN/llvm-windres.exe}
CLANG_INC=$(ls -d "$TOOLBIN"/../lib/clang/*/include | tail -1)
RESDIR=$(ls -d "$MINGW"/lib/clang/* | tail -1)

TARGET=(--target=x86_64-w64-windows-gnu -nostdinc -isystem "$CLANG_INC" -isystem "$MINGW/include")
CFLAGS=(-std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-cast-function-type
        -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -Isrc)
LDFLAGS=(-fuse-ld=lld -rtlib=compiler-rt -resource-dir="$RESDIR" -L"$MINGW/x86_64-w64-mingw32/lib" -static)
LIBS=(-lws2_32 -lmswsock -lwinhttp -lwininet -lbcrypt -lcrypt32 -ladvapi32 -lshell32 -luser32 -lole32 -luuid)
GUILIBS=(-lcomctl32 -lgdi32 -luxtheme -ldwmapi)

CORE=(src/common.c src/strategy.c src/desync.c src/wire.c src/hops.c src/dns.c src/auto.c src/rules.c
      src/relay.c src/proxy.c src/sysproxy.c src/finder.c src/config.c)

mkdir -p build
"$WINDRES" -I res -I "$MINGW/include" --target=pe-x86-64 -i res/app.rc -o build/app.res -O coff
what=${1:-all}
if [[ $what == all || $what == gui ]]; then
  "$CLANG" "${TARGET[@]}" "${CFLAGS[@]}" -mwindows -municode "${CORE[@]}" src/gui.c build/app.res \
    "${LDFLAGS[@]}" -o build/unfilter.exe "${LIBS[@]}" "${GUILIBS[@]}" -s
  echo "built build/unfilter.exe"
fi
if [[ $what == all || $what == cli ]]; then
  "$CLANG" "${TARGET[@]}" "${CFLAGS[@]}" "${CORE[@]}" src/cli.c build/app.res \
    "${LDFLAGS[@]}" -o build/unfilter-cli.exe "${LIBS[@]}" -s
  echo "built build/unfilter-cli.exe"
fi
if [[ $what == all || $what == test ]]; then
  "$CLANG" "${TARGET[@]}" "${CFLAGS[@]}" -g "${CORE[@]}" tests/test_core.c \
    "${LDFLAGS[@]}" -o build/test_core.exe "${LIBS[@]}"
  echo "built build/test_core.exe"
fi

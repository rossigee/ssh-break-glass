#!/bin/sh
# Runs the app's UI logic on the host, against a model of the Flipper SDK.
#
# The app's own sources (src/*.c) are compiled unchanged, against the SDK
# signatures in tests/ui/stubs/fake_sdk.h. The scenario in test_ui.c drives the
# buttons, feeds serial frames, and checks the screens and the USB output. The
# export is then checked with the real OpenSSH tools.
#
# Usage: sh tests/ui/run.sh [--sanitize]
# This is not the device. The display layout, USB mode switching, HID timing and
# the real storage are not modelled; see the UI harness section of README.md.
set -eu

SAN=""
case "${1:-}" in
    --sanitize) SAN="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g" ;;
    "") ;;
    *) echo "usage: sh tests/ui/run.sh [--sanitize]" >&2; exit 2 ;;
esac

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(mktemp -d "${TMPDIR:-/tmp}/ssh-bg-ui.XXXXXX")
trap 'rm -rf "$OUT"' EXIT
STUBS="$ROOT/tests/ui/stubs"
FAKE="$STUBS/fake_sdk.h"
BIN="$OUT/ui_test"
DATA="$OUT/root"
PASS='ui harness test passphrase'
INC="-I$OUT/inc -I$STUBS -I$ROOT/src -I$ROOT/lib/bg_core -I$ROOT/lib/openssh -I$ROOT/lib/ed25519-donna"

# One-line include headers, so the app's SDK includes resolve to the stub.
mkdir -p "$OUT/inc/gui/modules" "$OUT/inc/notification" "$OUT/inc/dolphin" "$OUT/inc/storage" "$OUT/inc/mbedtls"
mkdir -p "$OUT/inc/cli"
for h in furi.h furi_hal.h furi_hal_usb.h furi_hal_usb_hid.h furi_hal_usb_cdc.h \
         furi_hal_random.h furi_hal_rtc.h furi_hal_version.h \
         gui/gui.h gui/view.h gui/view_dispatcher.h gui/canvas.h gui/icon.h \
         gui/modules/submenu.h gui/modules/text_input.h \
         notification/notification_messages.h dolphin/dolphin.h \
         storage/storage.h cli/cli_vcp.h mbedtls/aes.h; do
    printf '#include "%s"\n' "$FAKE" > "$OUT/inc/$h"
done

# Vendored upstream code: built without -Werror, as in tests/host/run.sh.
gcc -std=gnu11 -w -DED25519_REFHASH $INC -c "$ROOT/lib/openssh/blowfish.c" -o "$OUT/blowfish.o"
gcc -std=gnu11 -w -DED25519_REFHASH $INC -c "$ROOT/lib/openssh/sha2.c" -o "$OUT/sha2.o"
gcc -std=gnu11 -w -DED25519_REFHASH -DED25519_CUSTOMRANDOM $INC -c "$ROOT/lib/ed25519-donna/ed25519.c" -o "$OUT/ed25519.o"

# Our code, the stubs and the scenario: strict warnings.
# BG_APPROVE_TIMEOUT_MS is shortened so the timeout case runs in one second.
# BG_RESULT_LINGER_MS is lengthened so a result stays on screen while the scenario checks it.
gcc -std=c11 -Wall -Wextra -Werror -Wno-attributes -pthread \
    -DED25519_REFHASH -DBG_APPROVE_TIMEOUT_MS=1000 -DBG_RESULT_LINGER_MS=60000 $INC $SAN \
    "$ROOT/src/keystore.c" \
    "$ROOT/src/hid_type.c" \
    "$ROOT/src/screen.c" \
    "$ROOT/src/sign_worker.c" \
    "$ROOT/src/ssh_bg_app.c" \
    "$ROOT"/lib/bg_core/*.c \
    "$STUBS/fake_platform.c" \
    "$STUBS/fake_gui.c" \
    "$ROOT/tests/ui/test_ui.c" \
    "$OUT/blowfish.o" "$OUT/sha2.o" "$OUT/ed25519.o" \
    -lcrypto -o "$BIN"

# Phase 1: a fresh device. The app generates, shows, types, signs and exports.
mkdir -p "$DATA"
"$BIN" "$DATA" 1

# The export must work with OpenSSH, and the typed line must match the key.
EXPORT="$DATA/ext/ssh_break_glass/export.key"
RECORD="$DATA/ext/ssh_break_glass/export.record"
TYPED="$DATA/typed_line.txt"

# ssh-keygen refuses key files readable by others; the operator sets 0600 on copy.
chmod 600 "$EXPORT"

EXPECT_KEY=$(awk '{print $1, $2}' "$TYPED")
GOT_KEY=$(ssh-keygen -y -P "$PASS" -f "$EXPORT" | awk '{print $1, $2}')
if [ "$EXPECT_KEY" != "$GOT_KEY" ]; then
    echo "FAIL: export does not derive the typed public key" >&2
    exit 1
fi
echo "ok   OpenSSH loads the export with the passphrase and derives the typed key"

EXPECT_FP=$(ssh-keygen -lf "$TYPED" | awk '{print $2}')
GOT_FP=$(awk -F= '/^fingerprint=/ {print $2}' "$RECORD")
if [ "$EXPECT_FP" != "$GOT_FP" ]; then
    echo "FAIL: export.record fingerprint $GOT_FP, ssh-keygen says $EXPECT_FP" >&2
    exit 1
fi
echo "ok   export.record fingerprint matches ssh-keygen -lf of the typed line"

if ssh-keygen -y -P 'wrong passphrase' -f "$EXPORT" > /dev/null; then
    echo "FAIL: export opened with the wrong passphrase" >&2
    exit 1
fi
echo "ok   a wrong passphrase does not open the export"

# Phase 2: a restart. The state persisted; then the key is retired.
"$BIN" "$DATA" 2

if [ -e "$EXPORT" ] || [ -e "$RECORD" ]; then
    echo "FAIL: retire left the card export in place" >&2
    exit 1
fi
echo "ok   retire removed the card export"

echo "UI harness passed (phase 1 and phase 2)"

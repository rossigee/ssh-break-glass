#!/bin/sh
# Builds the portable core for the host, runs the unit tests, and checks the
# exported key and public key against the real OpenSSH tools.
#
# Our own code is built with -Werror. The vendored upstream code is built
# separately without it, because upstream does not build warning-free under
# these flags.
set -eu

# Usage: sh tests/host/run.sh [--sanitize]
# --sanitize builds our code with AddressSanitizer and UBSan (used by CI).
SAN=""
case "${1:-}" in
    --sanitize) SAN="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g" ;;
    "") ;;
    *) echo "usage: sh tests/host/run.sh [--sanitize]" >&2; exit 2 ;;
esac
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(mktemp -d "${TMPDIR:-/tmp}/ssh-bg-test.XXXXXX")
BIN="$OUT/test_core"
PASS='test passphrase'
INC="-I$ROOT/lib/bg_core -I$ROOT/lib/openssh -I$ROOT/lib/ed25519-donna"

# Vendored upstream code: built without -Werror.
gcc -std=gnu11 -w -DED25519_REFHASH $INC -c "$ROOT/lib/openssh/blowfish.c" -o "$OUT/blowfish.o"
gcc -std=gnu11 -w -DED25519_REFHASH $INC -c "$ROOT/lib/openssh/sha2.c" -o "$OUT/sha2.o"
gcc -std=gnu11 -w -DED25519_REFHASH -DED25519_CUSTOMRANDOM $INC -c "$ROOT/lib/ed25519-donna/ed25519.c" -o "$OUT/ed25519.o"

# Our code and the test: strict warnings. -Wno-attributes silences only the
# __bounded__ attributes in the vendored sha2.h, which GCC does not know.
gcc -std=c11 -Wall -Wextra -Werror -Wno-attributes -DED25519_REFHASH $INC $SAN \
    "$ROOT"/lib/bg_core/*.c \
    "$ROOT/tests/host/test_core.c" \
    "$OUT/blowfish.o" "$OUT/sha2.o" "$OUT/ed25519.o" \
    -lcrypto -o "$BIN"

"$BIN" "$OUT"

# ssh-keygen refuses key files readable by others. The operator sets 0600 when
# copying the card's file to a laptop, so the test does the same.
chmod 600 "$OUT/export.key"

# The public key line must match what OpenSSH derives from the exported key.
EXPECT_KEY=$(awk '{print $1, $2}' "$OUT/line.txt")
GOT_KEY=$(ssh-keygen -y -P "$PASS" -f "$OUT/export.key" | awk '{print $1, $2}')
if [ "$EXPECT_KEY" != "$GOT_KEY" ]; then
    echo "FAIL: ssh-keygen derived a different public key from the export" >&2
    echo "  expected: $EXPECT_KEY" >&2
    echo "  got:      $GOT_KEY" >&2
    exit 1
fi
echo "ok   ssh-keygen loads the export and derives the same public key"

# The fingerprint must match ssh-keygen -l.
EXPECT_FP=$(cat "$OUT/fingerprint.txt")
GOT_FP=$(ssh-keygen -lf "$OUT/line.txt" | awk '{print $2}')
if [ "$EXPECT_FP" != "$GOT_FP" ]; then
    echo "FAIL: fingerprint mismatch: expected $EXPECT_FP, got $GOT_FP" >&2
    exit 1
fi
echo "ok   fingerprint matches ssh-keygen -l"

# A wrong passphrase must not load the key.
if ssh-keygen -y -P 'wrong passphrase' -f "$OUT/export.key" >/dev/null; then
    echo "FAIL: export loaded with the wrong passphrase" >&2
    exit 1
fi
echo "ok   wrong passphrase is rejected by ssh-keygen"

# The stored secret must sign: OpenSSH signs with the exported key, and the
# signature must verify against the public key line written by the device code.
# The passphrase reaches ssh-keygen through SSH_ASKPASS, a test-only script.
ASKPASS="$OUT/askpass.sh"
printf '#!/bin/sh\necho "%s"\n' "$PASS" > "$ASKPASS"
chmod 700 "$ASKPASS"
printf 'break-glass test message\n' > "$OUT/msg.txt"
SSH_ASKPASS="$ASKPASS" SSH_ASKPASS_REQUIRE=force \
    ssh-keygen -Y sign -f "$OUT/export.key" -n break-glass-test "$OUT/msg.txt" >/dev/null
printf 'signer@test %s\n' "$(cat "$OUT/line.txt")" > "$OUT/allowed_signers"
ssh-keygen -Y verify -f "$OUT/allowed_signers" -I signer@test -n break-glass-test \
    -s "$OUT/msg.txt.sig" < "$OUT/msg.txt" >/dev/null
echo "ok   signature from the exported key verifies against the device public key"

echo "all host checks passed; artifacts in $OUT"

# Vendored third-party code

Everything in this directory is copied from upstream. Our changes are listed
below each entry. Nothing here is edited except where noted.

## ed25519-donna (`ed25519-donna/`)

- Upstream: https://github.com/floodyberry/ed25519-donna
- Pinned commit: `8757bd4cd209cb032853ece0ce413f122eef212c`
- Licence: public domain (see the file headers, for example `ed25519-donna.h`).
- Used for RFC 8032 Ed25519 key derivation (`ed25519_publickey`) and signing (`ed25519_sign`).
  Standard SHA-512 and standard signatures, so OpenSSH verifies them.
- Build defines: `ED25519_REFHASH` (built-in SHA-512, no OpenSSL) and `ED25519_CUSTOMRANDOM`.
- Our file: `ed25519-randombytes-custom.h` (new). It routes the library's random hook to
  `ssh_bg_random_fill()` in `src/keystore.c`. Our code does not use that hook for key
  derivation or signing.
- The 64-bit, SSE2 and table files are present because the upstream headers include them, but
  only the 32-bit portable path is built (the device has no 128-bit integers, and the build
  defines do not select SSE2).

## OpenSSH Blowfish and SHA-2 (`openssh/`)

- Upstream: https://github.com/openssh/openssh-portable, tag `V_9_9_P2`, under `openbsd-compat/`.
- Files: `blowfish.c`, `blf.h` (Blowfish, Niels Provos, BSD-style);
  `sha2.c`, `sha2.h` (SHA-2, Aaron D. Gifford, BSD-3-Clause).
- The upstream `bcrypt_pbkdf.c` is not vendored. Our adapted version is
  `bg_core/bg_bcrypt_pbkdf.c`, described below.
- Used by `bg_core/bg_bcrypt_pbkdf.c` for the export KDF and by the SSH fingerprint.
- Local changes, all mechanical:
  1. `sha2.c`: `#include "openbsd-compat/sha2.h"` changed to `#include "sha2.h"`.
  2. `sha2.c`, `blowfish.c`: `explicit_bzero(` changed to `ssh_bzero(`. The firmware API
     does not provide `explicit_bzero` to FAPs, and `ssh_bzero` is defined in `includes.h`.
  3. `sha2.h`: the `__attribute__((__bounded__(...)))` annotations are removed. They are
     GCC-only and the firmware build treats their warnings as errors. Each removed line is
     replaced by a bare `;`.
- `includes.h` is not upstream. It is a compatibility shim for building outside the
  OpenSSH tree.

## bcrypt_pbkdf (`bg_core/bg_bcrypt_pbkdf.c`, our file)

- Adapted from OpenSSH `openbsd-compat/bcrypt_pbkdf.c` (V_9_9_P2), ISC-style licence in the file.
- Changes: SHA-512 comes from the vendored `sha2.c`, not the SUPERCOP `crypto_hash` API.
  Memory uses `malloc`/`free`, and zeroing uses volatile writes.
- The algorithm is unchanged. `ssh-keygen` loads the files this code writes, and the host
  test checks that (see `tests/host/run.sh`).

## Status icons (`images/`)

- Upstream: `assets/icons/U2F/` in flipperdevices/flipperzero-firmware, tag `1.5.1`.
  Files: `Connect_me_62x31.png`, `Connected_62x31.png`, `Auth_62x31.png`, `Error_62x31.png`.
- Copied unchanged. The firmware does not export its icon bundle to apps, so the app
  compiles its own copies (`fap_icon_assets` in `application.fam`).
- Licence: the firmware repository is GPL-3.0, the same licence as this project.

## Not vendored

- AES-256-CTR is not vendored. On the device it comes from the firmware's mbedtls, linked
  with `fap_libs=["mbedtls"]` in `application.fam`. On the host, the test uses OpenSSL EVP.
- Monocypher and TweetNaCl were evaluated and not used. Monocypher's EdDSA uses BLAKE2b,
  not SHA-512, so its signatures do not match RFC 8032 Ed25519.

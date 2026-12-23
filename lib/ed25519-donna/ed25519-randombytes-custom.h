/*
 * Project-local randomness hook for ed25519-donna (selected with ED25519_CUSTOMRANDOM).
 * Key derivation and signing in this app are deterministic and do not call it.
 * The app provides ssh_bg_random_fill(), which uses the device's hardware RNG.
 */
#ifndef SSH_BG_ED25519_RANDOMBYTES_CUSTOM_H
#define SSH_BG_ED25519_RANDOMBYTES_CUSTOM_H

#include <stddef.h>

void ssh_bg_random_fill(void* p, size_t len);

void
ED25519_FN(ed25519_randombytes_unsafe) (void *p, size_t len) {
    ssh_bg_random_fill(p, len);
}

#endif /* SSH_BG_ED25519_RANDOMBYTES_CUSTOM_H */

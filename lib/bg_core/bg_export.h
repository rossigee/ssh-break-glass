/*
 * Break-glass export: builds a passphrase-protected OpenSSH private key file
 * (openssh-key-v1, aes256-ctr, bcrypt KDF) for an ed25519 seed.
 */
#ifndef BG_EXPORT_H
#define BG_EXPORT_H

#include <stddef.h>
#include <stdint.h>

#include "bg_crypto.h"

#define BG_EXPORT_MAX_COMMENT 64
#define BG_EXPORT_MAX_PASS 128
/* Minimum rounds required by the specification. */
#define BG_EXPORT_ROUNDS 16
/* Upper bound on the armored output the core writes. */
#define BG_EXPORT_ARMOR_MAX 1024

typedef struct {
    const uint8_t* seed;      /* 32-byte ed25519 seed */
    const uint8_t* pk;        /* 32-byte public key derived from seed */
    const char* comment;      /* at most BG_EXPORT_MAX_COMMENT bytes */
    const char* passphrase;   /* at most BG_EXPORT_MAX_PASS bytes, no NUL */
    size_t passlen;
    unsigned int rounds;      /* must be >= BG_EXPORT_ROUNDS */
    bg_rng_fn rng;
    void* rng_ctx;
    bg_aes256ctr_fn aes;
} bg_export_params_t;

/*
 * Writes the armored key, NUL-terminated, into out. Returns the length written
 * (excluding NUL), or -1 on invalid parameters, RNG or KDF failure, or if out
 * is too small.
 */
int bg_export_armored(const bg_export_params_t* p, char* out, size_t cap);

#endif /* BG_EXPORT_H */

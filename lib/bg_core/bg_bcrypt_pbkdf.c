/*
 * bcrypt_pbkdf key derivation, as used by OpenSSH for openssh-key-v1 files.
 *
 * Adapted from OpenSSH's bcrypt_pbkdf.c (V_9_9_P2, openbsd-compat/), which is
 * Copyright (c) 2013 Ted Unangst, ISC-style permission notice:
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES.
 *
 * Changes from upstream: SHA-512 is taken from the vendored OpenBSD sha2.c
 * (the upstream file uses the SUPERCOP crypto_hash API), and memory is
 * released with free() and zeroed with a volatile write.
 */

#include "bg_bcrypt_pbkdf.h"

#include <stdlib.h>
#include <string.h>

#include "blf.h"
#include "sha2.h"

#define BG_BCRYPT_WORDS 8
#define BG_BCRYPT_HASHSIZE (BG_BCRYPT_WORDS * 4)
#define BG_SHA512_LEN 64
#define BG_MIN(a, b) (((a) < (b)) ? (a) : (b))

static void bg_zero(void* p, size_t n) {
    volatile uint8_t* v = p;
    while(n--) {
        *v++ = 0;
    }
}

static void bg_sha512(uint8_t out[BG_SHA512_LEN], const uint8_t* in, size_t len) {
    SHA2_CTX ctx;
    SHA512Init(&ctx);
    SHA512Update(&ctx, in, len);
    SHA512Final(out, &ctx);
}

static void bg_bcrypt_hash(
    const uint8_t sha2pass[BG_SHA512_LEN],
    const uint8_t sha2salt[BG_SHA512_LEN],
    uint8_t out[BG_BCRYPT_HASHSIZE]) {
    static const char magic[] = "OxychromaticBlowfishSwatDynamite"; /* 32 bytes, no NUL used */
    blf_ctx state;
    uint8_t ciphertext[BG_BCRYPT_HASHSIZE];
    uint32_t cdata[BG_BCRYPT_WORDS];
    int i;
    uint16_t j;
    const uint16_t shalen = BG_SHA512_LEN;

    memcpy(ciphertext, magic, BG_BCRYPT_HASHSIZE);

    /* key expansion */
    Blowfish_initstate(&state);
    Blowfish_expandstate(&state, sha2salt, shalen, sha2pass, shalen);
    for(i = 0; i < 64; i++) {
        Blowfish_expand0state(&state, sha2salt, shalen);
        Blowfish_expand0state(&state, sha2pass, shalen);
    }

    /* encryption */
    j = 0;
    for(i = 0; i < BG_BCRYPT_WORDS; i++) {
        cdata[i] = Blowfish_stream2word(ciphertext, sizeof(ciphertext), &j);
    }
    for(i = 0; i < 64; i++) {
        blf_enc(&state, cdata, BG_BCRYPT_WORDS / 2);
    }

    /* copy out, little-endian per word, as upstream */
    for(i = 0; i < BG_BCRYPT_WORDS; i++) {
        out[4 * i + 3] = (cdata[i] >> 24) & 0xff;
        out[4 * i + 2] = (cdata[i] >> 16) & 0xff;
        out[4 * i + 1] = (cdata[i] >> 8) & 0xff;
        out[4 * i + 0] = cdata[i] & 0xff;
    }

    bg_zero(ciphertext, sizeof(ciphertext));
    bg_zero(cdata, sizeof(cdata));
    bg_zero(&state, sizeof(state));
}

int bg_bcrypt_pbkdf(
    const char* pass,
    size_t passlen,
    const uint8_t* salt,
    size_t saltlen,
    uint8_t* key,
    size_t keylen,
    unsigned int rounds) {
    uint8_t sha2pass[BG_SHA512_LEN];
    uint8_t sha2salt[BG_SHA512_LEN];
    uint8_t out[BG_BCRYPT_HASHSIZE];
    uint8_t tmpout[BG_BCRYPT_HASHSIZE];
    uint8_t* countsalt;
    size_t i, j, amt, stride;
    uint32_t count;
    const size_t origkeylen = keylen;

    if(rounds < 1) return -1;
    if(passlen == 0 || saltlen == 0 || keylen == 0 ||
       keylen > sizeof(out) * sizeof(out) || saltlen > (1u << 20)) {
        return -1;
    }

    countsalt = malloc(saltlen + 4);
    if(countsalt == NULL) return -1;

    stride = (keylen + sizeof(out) - 1) / sizeof(out);
    amt = (keylen + stride - 1) / stride;

    memcpy(countsalt, salt, saltlen);

    /* collapse password */
    bg_sha512(sha2pass, (const uint8_t*)pass, passlen);

    /* generate key, sizeof(out) at a time */
    for(count = 1; keylen > 0; count++) {
        countsalt[saltlen + 0] = (count >> 24) & 0xff;
        countsalt[saltlen + 1] = (count >> 16) & 0xff;
        countsalt[saltlen + 2] = (count >> 8) & 0xff;
        countsalt[saltlen + 3] = count & 0xff;

        /* first round, salt is salt */
        bg_sha512(sha2salt, countsalt, saltlen + 4);
        bg_bcrypt_hash(sha2pass, sha2salt, tmpout);
        memcpy(out, tmpout, sizeof(out));

        for(i = 1; i < rounds; i++) {
            /* subsequent rounds, salt is previous output */
            bg_sha512(sha2salt, tmpout, sizeof(tmpout));
            bg_bcrypt_hash(sha2pass, sha2salt, tmpout);
            for(j = 0; j < sizeof(out); j++) {
                out[j] ^= tmpout[j];
            }
        }

        /* pbkdf2 deviation: output the key material non-linearly. */
        amt = BG_MIN(amt, keylen);
        for(i = 0; i < amt; i++) {
            size_t dest = i * stride + (count - 1);
            if(dest >= origkeylen) break;
            key[dest] = out[i];
        }
        keylen -= i;
    }

    bg_zero(countsalt, saltlen + 4);
    free(countsalt);
    bg_zero(sha2pass, sizeof(sha2pass));
    bg_zero(sha2salt, sizeof(sha2salt));
    bg_zero(out, sizeof(out));
    bg_zero(tmpout, sizeof(tmpout));
    return 0;
}

/*
 * Platform hooks used by the portable core. The firmware build and the host
 * tests each provide their own implementations.
 */
#ifndef BG_CRYPTO_H
#define BG_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Fill buf with len random bytes from a hardware or OS source. 0 on success. */
typedef int (*bg_rng_fn)(void* ctx, uint8_t* buf, size_t len);

/*
 * AES-256 in CTR mode, in place. key is 32 bytes, iv is the 16-byte initial
 * counter block. Returns 0 on success.
 */
typedef int (*bg_aes256ctr_fn)(
    const uint8_t key[32],
    const uint8_t iv[16],
    uint8_t* buf,
    size_t len);

#endif /* BG_CRYPTO_H */

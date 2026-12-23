/*
 * bcrypt_pbkdf key derivation for openssh-key-v1 files.
 * Returns 0 on success, -1 on invalid input or allocation failure.
 */
#ifndef BG_BCRYPT_PBKDF_H
#define BG_BCRYPT_PBKDF_H

#include <stddef.h>
#include <stdint.h>

int bg_bcrypt_pbkdf(
    const char* pass,
    size_t passlen,
    const uint8_t* salt,
    size_t saltlen,
    uint8_t* key,
    size_t keylen,
    unsigned int rounds);

#endif /* BG_BCRYPT_PBKDF_H */

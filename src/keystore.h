/*
 * Seed storage, key derivation, signing, and card-side export files.
 * All functions run on the app thread that owns the storage record, except
 * keystore_sign, which the signing worker calls.
 */
#ifndef SSH_BG_KEYSTORE_H
#define SSH_BG_KEYSTORE_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

/* Creates the internal directory. Returns true if it exists afterwards. */
bool keystore_init(void);

bool keystore_has_seed(void);

/* True after a break-glass export, until the key is retired. */
bool keystore_is_exported(void);

/* Generates a new seed from the hardware RNG and overwrites any existing seed. */
bool keystore_generate(void);

/* Derives the public key from the stored seed. */
bool keystore_public_key(uint8_t pk[32]);

/* Signs data with the stored seed. The seed is cleared before returning. */
bool keystore_sign(const uint8_t* data, size_t len, const uint8_t pk[32], uint8_t sig[64]);

/* True if an SD card is present and mounted. */
bool keystore_card_present(void);

/*
 * Writes the encrypted key and the export record to the card, then records
 * the export on the device. Returns true on success.
 */
bool keystore_export(const char* passphrase, const uint8_t pk[32], const char* comment);

/*
 * Deletes the export file and export record from the card. Returns true if
 * both are gone afterwards.
 */
bool keystore_remove_card_export(void);

/* Clears the exported flag. Call only after the card files are removed and the seed is replaced. */
bool keystore_clear_exported(void);

#endif /* SSH_BG_KEYSTORE_H */

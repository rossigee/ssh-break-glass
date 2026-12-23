/*
 * OpenSSH public key encodings for ssh-ed25519 keys, and base64.
 */
#ifndef BG_SSHKEY_H
#define BG_SSHKEY_H

#include <stddef.h>
#include <stdint.h>

/* Length of the ssh-ed25519 public key blob: 4+11 (type) + 4+32 (key). */
#define BG_SSHKEY_BLOB_LEN 51

/*
 * Standard base64 (RFC 4648). Writes a NUL-terminated string. If pad is 0,
 * trailing '=' characters are omitted. Returns the string length, or 0 if
 * out is too small (cap includes the NUL).
 */
size_t bg_base64_encode(
    const uint8_t* in,
    size_t inlen,
    char* out,
    size_t cap,
    int pad);

/* Builds the SSH wire blob for an ssh-ed25519 public key. */
void bg_sshkey_blob(const uint8_t pk[32], uint8_t out[BG_SSHKEY_BLOB_LEN]);

/*
 * Writes the OpenSSH public key line "ssh-ed25519 <base64> <comment>".
 * Returns 0 on success, -1 if out is too small.
 */
int bg_sshkey_line(const uint8_t pk[32], const char* comment, char* out, size_t cap);

/*
 * Writes the SHA256 fingerprint as "SHA256:<base64 without padding>", the
 * same form ssh-keygen -l prints. Returns 0 on success, -1 if out is too small.
 */
int bg_sshkey_fingerprint(const uint8_t pk[32], char* out, size_t cap);

#endif /* BG_SSHKEY_H */

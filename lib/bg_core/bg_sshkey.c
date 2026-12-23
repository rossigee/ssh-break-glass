#include "bg_sshkey.h"

#include <string.h>

#include "sha2.h"

static const char b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static const char ssh_ed25519_name[] = "ssh-ed25519";

size_t bg_base64_encode(
    const uint8_t* in,
    size_t inlen,
    char* out,
    size_t cap,
    int pad) {
    size_t full = (inlen / 3) * 4;
    size_t rem = inlen % 3;
    size_t total = full + (rem ? 4 : 0);
    size_t o = 0;
    size_t i;

    if(cap < total + 1) return 0;

    for(i = 0; i + 2 < inlen; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = b64_alphabet[(v >> 18) & 0x3f];
        out[o++] = b64_alphabet[(v >> 12) & 0x3f];
        out[o++] = b64_alphabet[(v >> 6) & 0x3f];
        out[o++] = b64_alphabet[v & 0x3f];
    }
    if(rem == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = b64_alphabet[(v >> 18) & 0x3f];
        out[o++] = b64_alphabet[(v >> 12) & 0x3f];
        if(pad) {
            out[o++] = '=';
            out[o++] = '=';
        }
    } else if(rem == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = b64_alphabet[(v >> 18) & 0x3f];
        out[o++] = b64_alphabet[(v >> 12) & 0x3f];
        out[o++] = b64_alphabet[(v >> 6) & 0x3f];
        if(pad) out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

static void put_u32_be(uint8_t* p, uint32_t v) {
    p[0] = (v >> 24) & 0xff;
    p[1] = (v >> 16) & 0xff;
    p[2] = (v >> 8) & 0xff;
    p[3] = v & 0xff;
}

void bg_sshkey_blob(const uint8_t pk[32], uint8_t out[BG_SSHKEY_BLOB_LEN]) {
    put_u32_be(out, sizeof(ssh_ed25519_name) - 1);
    memcpy(out + 4, ssh_ed25519_name, sizeof(ssh_ed25519_name) - 1);
    put_u32_be(out + 15, 32);
    memcpy(out + 19, pk, 32);
}

int bg_sshkey_line(const uint8_t pk[32], const char* comment, char* out, size_t cap) {
    uint8_t blob[BG_SSHKEY_BLOB_LEN];
    char b64[96];
    size_t clen = strlen(comment);
    size_t need;
    size_t n;

    bg_sshkey_blob(pk, blob);
    n = bg_base64_encode(blob, sizeof(blob), b64, sizeof(b64), 1);
    if(n == 0) return -1;

    need = sizeof(ssh_ed25519_name) - 1 + 1 + n + 1 + clen + 1;
    if(need > cap) return -1;

    memcpy(out, ssh_ed25519_name, sizeof(ssh_ed25519_name) - 1);
    out[sizeof(ssh_ed25519_name) - 1] = ' ';
    memcpy(out + sizeof(ssh_ed25519_name), b64, n);
    out[sizeof(ssh_ed25519_name) + n] = ' ';
    memcpy(out + sizeof(ssh_ed25519_name) + n + 1, comment, clen + 1);
    return 0;
}

int bg_sshkey_fingerprint(const uint8_t pk[32], char* out, size_t cap) {
    uint8_t blob[BG_SSHKEY_BLOB_LEN];
    uint8_t digest[SHA256_DIGEST_LENGTH];
    char b64[64];
    SHA2_CTX ctx;
    size_t n;

    bg_sshkey_blob(pk, blob);
    SHA256Init(&ctx);
    SHA256Update(&ctx, blob, sizeof(blob));
    SHA256Final(digest, &ctx);

    n = bg_base64_encode(digest, sizeof(digest), b64, sizeof(b64), 0);
    if(n == 0 || 7 + n + 1 > cap) return -1;

    memcpy(out, "SHA256:", 7);
    memcpy(out + 7, b64, n + 1);
    return 0;
}

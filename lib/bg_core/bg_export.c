#include "bg_export.h"

#include <string.h>

#include "bg_bcrypt_pbkdf.h"
#include "bg_sshkey.h"

#define BG_SALT_LEN 16
#define BG_AES_BLOCK 16
#define BG_KDF_KEYLEN 48 /* 32-byte AES-256 key + 16-byte IV */
#define BG_BIN_MAX 1024
#define BG_B64_LINE 70

static const char armor_begin[] = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
static const char armor_end[] = "-----END OPENSSH PRIVATE KEY-----\n";
static const char magic[] = "openssh-key-v1";
static const char cipher_name[] = "aes256-ctr";
static const char kdf_name[] = "bcrypt";
static const char key_type[] = "ssh-ed25519";

typedef struct {
    uint8_t* buf;
    size_t cap;
    size_t len;
    int failed;
} writer_t;

static void w_bytes(writer_t* w, const void* p, size_t n) {
    if(w->failed || n > w->cap - w->len) {
        w->failed = 1;
        return;
    }
    memcpy(w->buf + w->len, p, n);
    w->len += n;
}

static void w_u32(writer_t* w, uint32_t v) {
    uint8_t b[4] = {(v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff};
    w_bytes(w, b, 4);
}

static void w_string(writer_t* w, const void* p, size_t n) {
    w_u32(w, (uint32_t)n);
    w_bytes(w, p, n);
}

int bg_export_armored(const bg_export_params_t* p, char* out, size_t cap) {
    uint8_t bin[BG_BIN_MAX];
    uint8_t salt[BG_SALT_LEN];
    uint8_t check[4];
    uint8_t blob[BG_SSHKEY_BLOB_LEN];
    uint8_t kdf_material[BG_KDF_KEYLEN];
    uint8_t priv[256];
    uint8_t kdfopts[4 + BG_SALT_LEN + 4]; /* string(salt) + uint32(rounds) */
    writer_t priv_w = {priv, sizeof(priv), 0, 0};
    writer_t bin_w = {bin, sizeof(bin), 0, 0};
    uint8_t keypair[64];
    size_t comment_len;
    size_t armor_len;
    size_t b64_len;
    size_t pad;
    size_t enc_len;
    size_t i;
    size_t o = 0;
    int rc = -1;

    if(p == NULL || p->seed == NULL || p->pk == NULL || p->comment == NULL ||
       p->passphrase == NULL || p->passlen == 0 || p->passlen > BG_EXPORT_MAX_PASS ||
       p->rounds < BG_EXPORT_ROUNDS || p->rng == NULL || p->aes == NULL || out == NULL) {
        return -1;
    }
    comment_len = strlen(p->comment);
    if(comment_len > BG_EXPORT_MAX_COMMENT) return -1;

    /* Fresh salt and check integers for every export. */
    if(p->rng(p->rng_ctx, salt, sizeof(salt)) != 0) return -1;
    if(p->rng(p->rng_ctx, check, sizeof(check)) != 0) return -1;

    bg_sshkey_blob(p->pk, blob);

    /* Private section: check ints, key type, public key, 64-byte secret (seed||pk), comment. */
    w_bytes(&priv_w, check, 4);
    w_bytes(&priv_w, check, 4);
    w_string(&priv_w, key_type, sizeof(key_type) - 1);
    w_string(&priv_w, p->pk, 32);
    memcpy(keypair, p->seed, 32);
    memcpy(keypair + 32, p->pk, 32);
    w_string(&priv_w, keypair, 64);
    w_string(&priv_w, p->comment, comment_len);
    if(priv_w.failed) goto done;

    /* Pad to the cipher block size with 1, 2, 3, ... as OpenSSH does. */
    pad = (BG_AES_BLOCK - (priv_w.len % BG_AES_BLOCK)) % BG_AES_BLOCK;
    for(i = 0; i < pad; i++) {
        uint8_t b = (uint8_t)(i + 1);
        w_bytes(&priv_w, &b, 1);
    }
    if(priv_w.failed) goto done;
    enc_len = priv_w.len;

    /* Derive the AES key and IV from the passphrase. */
    kdfopts[0] = 0;
    kdfopts[1] = 0;
    kdfopts[2] = 0;
    kdfopts[3] = BG_SALT_LEN;
    memcpy(kdfopts + 4, salt, BG_SALT_LEN);
    kdfopts[4 + BG_SALT_LEN + 0] = (p->rounds >> 24) & 0xff;
    kdfopts[4 + BG_SALT_LEN + 1] = (p->rounds >> 16) & 0xff;
    kdfopts[4 + BG_SALT_LEN + 2] = (p->rounds >> 8) & 0xff;
    kdfopts[4 + BG_SALT_LEN + 3] = p->rounds & 0xff;

    if(bg_bcrypt_pbkdf(p->passphrase, p->passlen, salt, sizeof(salt),
                       kdf_material, sizeof(kdf_material), p->rounds) != 0) {
        goto done;
    }
    if(p->aes(kdf_material, kdf_material + 32, priv, enc_len) != 0) goto done;

    /* Binary openssh-key-v1 container. */
    w_bytes(&bin_w, magic, sizeof(magic));          /* includes the trailing NUL */
    w_string(&bin_w, cipher_name, sizeof(cipher_name) - 1);
    w_string(&bin_w, kdf_name, sizeof(kdf_name) - 1);
    w_string(&bin_w, kdfopts, sizeof(kdfopts));
    w_u32(&bin_w, 1);                               /* one key */
    w_string(&bin_w, blob, sizeof(blob));
    w_string(&bin_w, priv, enc_len);
    if(bin_w.failed) goto done;

    /* Armor: base64 in 70-column lines between the BEGIN and END markers. */
    b64_len = ((bin_w.len + 2) / 3) * 4;
    armor_len = sizeof(armor_begin) - 1 + b64_len +
                (b64_len + BG_B64_LINE - 1) / BG_B64_LINE + /* one newline per line */
                sizeof(armor_end) - 1 + 1;                 /* and the NUL */
    if(armor_len > cap) goto done;

    memcpy(out, armor_begin, sizeof(armor_begin) - 1);
    o = sizeof(armor_begin) - 1;
    {
        char b64[BG_BIN_MAX * 4 / 3 + 8];
        size_t n = bg_base64_encode(bin, bin_w.len, b64, sizeof(b64), 1);
        size_t off;
        if(n == 0) goto done;
        for(off = 0; off < n; off += BG_B64_LINE) {
            size_t chunk = (n - off < BG_B64_LINE) ? (n - off) : BG_B64_LINE;
            memcpy(out + o, b64 + off, chunk);
            o += chunk;
            out[o++] = '\n';
        }
    }
    memcpy(out + o, armor_end, sizeof(armor_end) - 1);
    o += sizeof(armor_end) - 1;
    out[o] = '\0';
    rc = (int)o;

done:
    memset(kdf_material, 0, sizeof(kdf_material));
    memset(keypair, 0, sizeof(keypair));
    memset(priv, 0, sizeof(priv));
    memset(bin, 0, sizeof(bin));
    return rc;
}

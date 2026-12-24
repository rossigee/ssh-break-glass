/*
 * Host tests for the portable core. Run through tests/host/run.sh, which also
 * checks the written artifacts with the real ssh-keygen.
 *
 * Usage: test_core <output-dir>
 * Writes: export.key (armored, passphrase "test passphrase"), line.txt,
 *         fingerprint.txt into <output-dir>.
 */
#include <errno.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "bg_bcrypt_pbkdf.h"
#include "bg_export.h"
#include "bg_frame.h"
#include "bg_sshkey.h"
#include "ed25519.h"

static int failures = 0;

#define CHECK(cond, ...)                              \
    do {                                              \
        if(!(cond)) {                                 \
            failures++;                               \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
            fprintf(stderr, __VA_ARGS__);             \
            fprintf(stderr, "\n");                    \
        } else {                                      \
            printf("ok   %s\n", #cond);               \
        }                                             \
    } while(0)

static void hex_to_bytes(const char* hex, uint8_t* out, size_t n) {
    size_t i;
    for(i = 0; i < n; i++) {
        unsigned int v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

/* RFC 8032 section 7.1, TEST 1. */
static const char rfc_seed_hex[] =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
static const char rfc_pk_hex[] =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/* Host implementation of the hook used by ed25519-donna (ED25519_CUSTOMRANDOM). */
void ssh_bg_random_fill(void* p, size_t len) {
    FILE* f = fopen("/dev/urandom", "rb");
    if(f == NULL || fread(p, 1, len, f) != len) {
        fprintf(stderr, "cannot read /dev/urandom\n");
    }
    if(f) fclose(f);
}

/* Deterministic RNG for reproducible tests. */
static int fixed_rng(void* ctx, uint8_t* buf, size_t len) {
    static uint8_t counter = 0x40;
    size_t i;
    (void)ctx;
    for(i = 0; i < len; i++) buf[i] = counter++;
    return 0;
}

static int aes256ctr(const uint8_t key[32], const uint8_t iv[16], uint8_t* buf, size_t len) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    int ok;
    if(ctx == NULL) return -1;
    ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv) &&
         EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)len);
    EVP_CIPHER_CTX_free(ctx);
    return (ok && (size_t)outl == len) ? 0 : -1;
}

static void test_base64(void) {
    char out[32];
    CHECK(bg_base64_encode((const uint8_t*)"f", 1, out, sizeof(out), 1) == 4 &&
              strcmp(out, "Zg==") == 0,
          "base64 pads one byte");
    CHECK(bg_base64_encode((const uint8_t*)"fo", 2, out, sizeof(out), 0) == 3 &&
              strcmp(out, "Zm8") == 0,
          "base64 unpadded two bytes");
    CHECK(bg_base64_encode((const uint8_t*)"foobar", 6, out, sizeof(out), 1) == 8 &&
              strcmp(out, "Zm9vYmFy") == 0,
          "base64 six bytes");
    CHECK(bg_base64_encode((const uint8_t*)"foobar", 6, out, 4, 1) == 0,
          "base64 rejects a small buffer");
}

static void test_crc(void) {
    CHECK(bg_crc16((const uint8_t*)"123456789", 9) == 0x29B1,
          "CRC-16/CCITT-FALSE check value");
}

static void test_public_key(uint8_t pk[32]) {
    uint8_t seed[32];
    char line[256];
    char fp[64];
    uint8_t expect[32];

    hex_to_bytes(rfc_seed_hex, seed, 32);
    hex_to_bytes(rfc_pk_hex, expect, 32);
    ed25519_publickey(seed, pk);
    CHECK(memcmp(pk, expect, 32) == 0, "ed25519 public key matches RFC 8032 test 1");

    CHECK(bg_sshkey_line(pk, "ssh-break-glass test", line, sizeof(line)) == 0 &&
              strncmp(line, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5", 32) == 0,
          "OpenSSH line starts with the ssh-ed25519 base64 prefix");
    CHECK(bg_sshkey_line(pk, "x", line, 20) == -1, "public key line rejects a small buffer");
    CHECK(bg_sshkey_fingerprint(pk, fp, sizeof(fp)) == 0 && strncmp(fp, "SHA256:", 7) == 0,
          "fingerprint has SHA256: prefix");
}

static void test_bcrypt_inputs(void) {
    /* Output correctness is verified by ssh-keygen in run.sh, which derives the
     * same key from the passphrase when it loads the exported file. */
    static const uint8_t salt[] = "salt";
    uint8_t key[48];
    CHECK(bg_bcrypt_pbkdf("", 0, salt, 4, key, sizeof(key), 4) == -1,
          "bcrypt_pbkdf rejects an empty passphrase");
    CHECK(bg_bcrypt_pbkdf("password", 8, salt, 4, key, sizeof(key), 0) == -1,
          "bcrypt_pbkdf rejects zero rounds");
    CHECK(bg_bcrypt_pbkdf("password", 8, salt, 4, key, sizeof(key), 4) == 0,
          "bcrypt_pbkdf succeeds on valid input");
}

static void test_frames(void) {
    uint8_t payload[80];
    uint8_t frame[160];
    bg_frame_t decoded;
    size_t n;
    uint8_t sig[64];
    uint8_t resp[128];
    bg_sign_request_t req;
    uint8_t reqpayload[4 + 1 + 4 + 2 + 3];

    memset(payload, 0x5a, sizeof(payload));
    n = bg_frame_encode(BG_MSG_HELLO, payload, 0, frame, sizeof(frame));
    CHECK(n == 6, "empty-payload frame is header plus CRC");
    CHECK(bg_frame_decode(frame, n, &decoded) == 0 && decoded.type == BG_MSG_HELLO,
          "frame round-trips");
    frame[5] ^= 0x01;
    CHECK(bg_frame_decode(frame, n, &decoded) == -1, "corrupt CRC is rejected");

    n = bg_frame_encode(BG_MSG_SIGN_REQUEST, payload, 80, frame, sizeof(frame));
    CHECK(bg_frame_total_length(frame, 3) == 0, "header incomplete reports zero");
    CHECK(bg_frame_total_length(frame, n) == (int)n, "total length from header");
    CHECK(bg_frame_encode(BG_MSG_SIGN_REQUEST, payload, 1101, frame, sizeof(frame)) == 0,
          "oversize payload is refused");
    frame[0] = 0x00;
    CHECK(bg_frame_total_length(frame, 4) == -1, "bad magic is rejected");

    /* SIGN_REQUEST payload: id, label, data */
    reqpayload[0] = 7; reqpayload[1] = 0; reqpayload[2] = 0; reqpayload[3] = 0;
    reqpayload[4] = 3; reqpayload[5] = 'h'; reqpayload[6] = 'o'; reqpayload[7] = 's';
    reqpayload[8] = 4; reqpayload[9] = 0;
    reqpayload[10] = 'a'; reqpayload[11] = 'b'; reqpayload[12] = 'c'; reqpayload[13] = 'd';
    CHECK(bg_sign_request_parse(reqpayload, 14, &req) == 0 && req.request_id == 7 &&
              req.label_len == 3 && req.data_len == 4,
          "sign request parses");
    CHECK(bg_sign_request_parse(reqpayload, 13, &req) == -1, "truncated sign request is rejected");
    CHECK(bg_sign_request_parse(reqpayload, 15, &req) == -1, "trailing bytes are rejected");

    memset(sig, 0xab, sizeof(sig));
    /* Approved: header 4 + (id 4 + status 1 + signature 64) + CRC 2 = 75 bytes. */
    n = bg_sign_response_encode(7, BG_STATUS_APPROVED, sig, resp, sizeof(resp));
    CHECK(n == 75, "approved response is 75 bytes");
    CHECK(bg_frame_decode(resp, n, &decoded) == 0 && decoded.type == BG_MSG_SIGN_RESPONSE &&
              decoded.payload_len == 69 && decoded.payload[4] == BG_STATUS_APPROVED,
          "approved response decodes");
    /* Denied: header 4 + (id 4 + status 1) + CRC 2 = 11 bytes, no signature. */
    n = bg_sign_response_encode(7, BG_STATUS_DENIED, NULL, resp, sizeof(resp));
    CHECK(n == 11, "denied response is 11 bytes");
    CHECK(bg_sign_response_encode(7, BG_STATUS_APPROVED, NULL, resp, sizeof(resp)) == 0,
          "approved response requires a signature");
}

/* True if the n bytes, in lower-case hex, equal expect. */
static int vector_matches(const uint8_t* frame, size_t n, const char* expect) {
    static const char digits[] = "0123456789abcdef";
    char hex[2 * 512 + 1];
    size_t i;
    if(n > 512) return 0;
    for(i = 0; i < n; i++) {
        hex[2 * i] = digits[frame[i] >> 4];
        hex[2 * i + 1] = digits[frame[i] & 0x0F];
    }
    hex[2 * n] = '\0';
    return strcmp(hex, expect) == 0;
}

/* Frames must match tests/vectors/protocol-v1.json byte for byte. */
static void test_vectors(void) {
    uint8_t buf[256];
    uint8_t hello_resp[33];
    uint8_t req[14] = {7, 0, 0, 0, 3, 's', 's', 'h', 4, 0, 't', 'e', 's', 't'};
    uint8_t sig[64];
    size_t n;
    size_t i;

    hello_resp[0] = 1;
    for(i = 0; i < 32; i++) hello_resp[1 + i] = (uint8_t)i;
    for(i = 0; i < 64; i++) sig[i] = (uint8_t)i;

    n = bg_frame_encode(BG_MSG_HELLO, NULL, 0, buf, sizeof(buf));
    CHECK(vector_matches(buf, n, "a5010000c3e5"), "vector hello");

    n = bg_frame_encode(BG_MSG_HELLO_RESPONSE, hello_resp, sizeof(hello_resp), buf, sizeof(buf));
    CHECK(vector_matches(buf, n,
                         "a581210001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f21e5"),
          "vector hello_response");

    n = bg_frame_encode(BG_MSG_SIGN_REQUEST, req, sizeof(req), buf, sizeof(buf));
    CHECK(vector_matches(buf, n, "a5020e0007000000037373680400746573743825"), "vector sign_request");

    n = bg_sign_response_encode(7, BG_STATUS_APPROVED, sig, buf, sizeof(buf));
    CHECK(vector_matches(buf, n,
                         "a58245000700000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4288"),
          "vector sign_response_approved");

    n = bg_sign_response_encode(7, BG_STATUS_DENIED, NULL, buf, sizeof(buf));
    CHECK(vector_matches(buf, n, "a58205000700000001850b"), "vector sign_response_denied");

    n = bg_sign_response_encode(0, BG_STATUS_BAD_REQUEST, NULL, buf, sizeof(buf));
    CHECK(vector_matches(buf, n, "a58205000000000003134c"), "vector sign_response_bad_request");

    /* hello_bad_crc: the HELLO frame with its CRC low byte flipped must be rejected. */
    {
        bg_frame_t decoded;
        const uint8_t bad[] = {0xa5, 0x01, 0x00, 0x00, 0xc2, 0xe5};
        CHECK(bg_frame_decode(bad, sizeof(bad), &decoded) == -1, "vector hello_bad_crc is rejected");
    }
}

static void test_export(const char* outdir, const uint8_t seed[32], const uint8_t pk[32]) {
    char path[512];
    char armored[2048];
    FILE* f;
    bg_export_params_t p;
    int n;

    memset(&p, 0, sizeof(p));
    p.seed = seed;
    p.pk = pk;
    p.comment = "break-glass-test";
    p.passphrase = "test passphrase";
    p.passlen = strlen(p.passphrase);
    p.rounds = BG_EXPORT_ROUNDS;
    p.rng = fixed_rng;
    p.aes = aes256ctr;

    n = bg_export_armored(&p, armored, sizeof(armored));
    CHECK(n > 0, "export produces output");
    {
        static const char begin[] = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
        static const char end[] = "-----END OPENSSH PRIVATE KEY-----\n";
        CHECK(strncmp(armored, begin, sizeof(begin) - 1) == 0,
              "export starts with the OpenSSH armor header");
        CHECK(n > (int)(sizeof(end) - 1) &&
                  strcmp(armored + n - (sizeof(end) - 1), end) == 0,
              "export ends with the OpenSSH armor footer");
    }

    p.rounds = 8;
    CHECK(bg_export_armored(&p, armored, sizeof(armored)) == -1,
          "export refuses fewer than the minimum rounds");
    p.rounds = BG_EXPORT_ROUNDS;

    CHECK(bg_export_armored(&p, armored, 64) == -1, "export refuses a small buffer");

    snprintf(path, sizeof(path), "%s/export.key", outdir);
    f = fopen(path, "w");
    CHECK(f != NULL, "open export.key for writing");
    if(f) {
        fputs(armored, f);
        fclose(f);
    }
}

static void write_text(const char* outdir, const char* name, const char* text) {
    char path[512];
    FILE* f;
    snprintf(path, sizeof(path), "%s/%s", outdir, name);
    f = fopen(path, "w");
    CHECK(f != NULL, "open %s for writing", name);
    if(f) {
        fputs(text, f);
        fclose(f);
    }
}

static void test_signature(const uint8_t seed[32], const uint8_t pk[32]) {
    const uint8_t msg[] = "session-id and userauth request bytes";
    uint8_t sig[64];
    ed25519_sign(msg, sizeof(msg) - 1, seed, pk, sig);
    CHECK(ed25519_sign_open(msg, sizeof(msg) - 1, pk, sig) == 0,
          "ed25519 signature verifies against the public key");
    sig[0] ^= 1;
    CHECK(ed25519_sign_open(msg, sizeof(msg) - 1, pk, sig) != 0,
          "tampered signature is rejected");
}

int main(int argc, char** argv) {
    uint8_t seed[32];
    uint8_t pk[32];
    char line[256];
    char fp[64];

    if(argc != 2) {
        fprintf(stderr, "usage: %s <output-dir>\n", argv[0]);
        return 2;
    }

    test_base64();
    test_crc();
    test_public_key(pk);
    test_bcrypt_inputs();
    test_frames();
    test_vectors();

    hex_to_bytes(rfc_seed_hex, seed, 32);
    hex_to_bytes(rfc_pk_hex, pk, 32);
    test_signature(seed, pk);
    test_export(argv[1], seed, pk);

    bg_sshkey_line(pk, "break-glass-test", line, sizeof(line));
    bg_sshkey_fingerprint(pk, fp, sizeof(fp));
    write_text(argv[1], "line.txt", line);
    write_text(argv[1], "fingerprint.txt", fp);

    printf("%s: %d failure(s)\n", argv[0], failures);
    return failures ? 1 : 0;
}

#include "keystore.h"

#include <furi.h>
#include <furi_hal_random.h>
#include <furi_hal_rtc.h>
#include <furi_hal_version.h>
#include <storage/storage.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/aes.h>

#include "bg_export.h"
#include "bg_sshkey.h"
#include "ed25519.h"
#include "ssh_bg.h"

#define BG_ARMOR_BUF 1024
#define BG_RECORD_BUF 256
#define BG_EXPORTED_TEXT "exported=1"

/* Random bytes for the export: the hardware RNG. */
static int rng_fill(void* ctx, uint8_t* buf, size_t len) {
    (void)ctx;
    furi_hal_random_fill_buf(buf, (uint32_t)len);
    return 0;
}

/* Hook required by lib/ed25519-donna (ED25519_CUSTOMRANDOM). */
void ssh_bg_random_fill(void* p, size_t len) {
    furi_hal_random_fill_buf(p, (uint32_t)len);
}

/* AES-256-CTR, in place, from the firmware's mbedtls. */
static int aes256_ctr(const uint8_t key[32], const uint8_t iv[16], uint8_t* buf, size_t len) {
    mbedtls_aes_context ctx;
    uint8_t nonce[16];
    uint8_t stream[16];
    size_t nc_off = 0;
    int rc;

    mbedtls_aes_init(&ctx);
    memcpy(nonce, iv, sizeof(nonce));
    rc = mbedtls_aes_setkey_enc(&ctx, key, 256);
    if(rc == 0) {
        rc = mbedtls_aes_crypt_ctr(&ctx, len, &nc_off, nonce, stream, buf, buf);
    }
    mbedtls_aes_free(&ctx);
    memset(nonce, 0, sizeof(nonce));
    memset(stream, 0, sizeof(stream));
    return rc == 0 ? 0 : -1;
}

static bool write_file(Storage* st, const char* path, const void* data, size_t len) {
    File* file = storage_file_alloc(st);
    bool ok = storage_file_open(file, path, FSAM_WRITE, FSOM_CREATE_ALWAYS) &&
              storage_file_write(file, data, len) == len;
    storage_file_close(file);
    storage_file_free(file);
    return ok;
}

static bool read_file(Storage* st, const char* path, void* data, size_t len) {
    File* file = storage_file_alloc(st);
    bool ok = storage_file_open(file, path, FSAM_READ, FSOM_OPEN_EXISTING) &&
              storage_file_read(file, data, len) == len;
    storage_file_close(file);
    storage_file_free(file);
    return ok;
}

bool keystore_init(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    FS_Error err = storage_common_mkdir(st, BG_INT_DIR);
    furi_record_close(RECORD_STORAGE);
    return err == FSE_OK || err == FSE_EXIST;
}

bool keystore_has_seed(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    bool exists = storage_file_exists(st, BG_SEED_PATH);
    furi_record_close(RECORD_STORAGE);
    return exists;
}

bool keystore_is_exported(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    char state[32] = {0};
    File* file = storage_file_alloc(st);
    bool ok = storage_file_open(file, BG_STATE_PATH, FSAM_READ, FSOM_OPEN_EXISTING);
    if(ok) {
        storage_file_read(file, state, sizeof(state) - 1);
    }
    storage_file_close(file);
    storage_file_free(file);
    furi_record_close(RECORD_STORAGE);
    return ok && strncmp(state, BG_EXPORTED_TEXT, strlen(BG_EXPORTED_TEXT)) == 0;
}

bool keystore_clear_exported(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    static const char cleared[] = "exported=0\n";
    bool ok = write_file(st, BG_STATE_PATH, cleared, sizeof(cleared) - 1);
    furi_record_close(RECORD_STORAGE);
    return ok;
}

static bool set_exported(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    static const char exported[] = BG_EXPORTED_TEXT "\n";
    bool ok = write_file(st, BG_STATE_PATH, exported, sizeof(exported) - 1);
    furi_record_close(RECORD_STORAGE);
    return ok;
}

bool keystore_generate(void) {
    uint8_t seed[32];
    Storage* st;
    bool ok = false;

    if(!keystore_init()) return false;
    furi_hal_random_fill_buf(seed, sizeof(seed));
    st = furi_record_open(RECORD_STORAGE);
    ok = write_file(st, BG_SEED_PATH, seed, sizeof(seed));
    furi_record_close(RECORD_STORAGE);
    memset(seed, 0, sizeof(seed));
    return ok;
}

bool keystore_public_key(uint8_t pk[32]) {
    uint8_t seed[32];
    Storage* st = furi_record_open(RECORD_STORAGE);
    bool ok = read_file(st, BG_SEED_PATH, seed, sizeof(seed));
    furi_record_close(RECORD_STORAGE);
    if(ok) {
        ed25519_publickey(seed, pk);
    }
    memset(seed, 0, sizeof(seed));
    return ok;
}

bool keystore_sign(const uint8_t* data, size_t len, const uint8_t pk[32], uint8_t sig[64]) {
    uint8_t seed[32];
    Storage* st = furi_record_open(RECORD_STORAGE);
    bool ok = read_file(st, BG_SEED_PATH, seed, sizeof(seed));
    furi_record_close(RECORD_STORAGE);
    if(ok) {
        ed25519_sign(data, len, seed, pk, sig);
    }
    memset(seed, 0, sizeof(seed));
    return ok;
}

bool keystore_card_present(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    bool ok = storage_sd_status(st) == FSE_OK;
    furi_record_close(RECORD_STORAGE);
    return ok;
}

bool keystore_export(const char* passphrase, const uint8_t pk[32], const char* comment) {
    uint8_t seed[32];
    uint8_t* armored = malloc(BG_ARMOR_BUF);
    char fingerprint[64];
    char record[BG_RECORD_BUF];
    DateTime now;
    const char* device;
    Storage* st;
    bg_export_params_t params;
    int armored_len;
    bool ok = false;

    if(armored == NULL) return false;
    if(bg_sshkey_fingerprint(pk, fingerprint, sizeof(fingerprint)) != 0) goto done;

    st = furi_record_open(RECORD_STORAGE);
    if(!read_file(st, BG_SEED_PATH, seed, sizeof(seed))) {
        furi_record_close(RECORD_STORAGE);
        goto done;
    }

    memset(&params, 0, sizeof(params));
    params.seed = seed;
    params.pk = pk;
    params.comment = comment;
    params.passphrase = passphrase;
    params.passlen = strlen(passphrase);
    params.rounds = BG_EXPORT_ROUNDS;
    params.rng = rng_fill;
    params.aes = aes256_ctr;

    armored_len = bg_export_armored(&params, (char*)armored, BG_ARMOR_BUF);
    memset(seed, 0, sizeof(seed));
    if(armored_len < 0) {
        furi_record_close(RECORD_STORAGE);
        goto done;
    }

    furi_hal_rtc_get_datetime(&now);
    device = furi_hal_version_get_name_ptr();
    snprintf(
        record,
        sizeof(record),
        "timestamp=%04u-%02u-%02uT%02u:%02u:%02u\nfingerprint=%s\ndevice=%s\n",
        now.year,
        now.month,
        now.day,
        now.hour,
        now.minute,
        now.second,
        fingerprint,
        device ? device : "unknown");

    storage_common_mkdir(st, BG_EXT_DIR);
    ok = write_file(st, BG_EXPORT_PATH, armored, (size_t)armored_len) &&
         write_file(st, BG_RECORD_PATH, record, strlen(record));
    furi_record_close(RECORD_STORAGE);

    if(ok) {
        ok = set_exported();
    }

done:
    if(armored) {
        memset(armored, 0, BG_ARMOR_BUF);
        free(armored);
    }
    return ok;
}

bool keystore_remove_card_export(void) {
    Storage* st = furi_record_open(RECORD_STORAGE);
    FS_Error a = storage_common_remove(st, BG_EXPORT_PATH);
    FS_Error b = storage_common_remove(st, BG_RECORD_PATH);
    bool ok = (a == FSE_OK || a == FSE_NOT_EXIST) && (b == FSE_OK || b == FSE_NOT_EXIST);
    furi_record_close(RECORD_STORAGE);
    return ok;
}

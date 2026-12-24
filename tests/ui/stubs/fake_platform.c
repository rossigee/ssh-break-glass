#define _GNU_SOURCE
/*
 * Host model of the Flipper platform for the UI harness: threads and thread
 * flags, USB mode, HID keyboard (decoded to text), CDC serial, storage on a
 * host directory, RTC, RNG, and the AES-256-CTR subset used by the export.
 *
 * Time is real (monotonic clock), so timeouts in the app run at real speed.
 * Waits in the harness have a 10 second guard; hitting it is a harness failure.
 */
#include "fake_sdk.h"
#include "fake_harness.h"

#include <errno.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define GUARD_MS 10000

static const char* g_root = NULL;
static int g_failures = 0;

void h_fatal(const char* msg) {
    printf("harness error: %s\n", msg);
    exit(2);
}

static uint32_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000u + ts.tv_nsec / 1000000u);
}

/* Absolute deadline on the monotonic clock, for pthread_cond_timedwait. */
static void deadline_in(struct timespec* ts, uint32_t ms) {
    clock_gettime(CLOCK_MONOTONIC, ts);
    ts->tv_sec += ms / 1000;
    ts->tv_nsec += (long)(ms % 1000) * 1000000L;
    if(ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

static void cond_init_mono(pthread_cond_t* cv) {
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(cv, &attr);
    pthread_condattr_destroy(&attr);
}

/* ---- furi: threads and flags ---- */

struct FuriThread {
    FuriThreadCallback cb;
    void* ctx;
    pthread_t pt;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    uint32_t flags;
};

static _Thread_local FuriThread* tls_thread = NULL;
static FuriThread g_main_thread = {0};
static bool g_main_init = false;

static FuriThread* current_thread(void) {
    if(tls_thread) return tls_thread;
    if(!g_main_init) {
        pthread_mutex_init(&g_main_thread.mu, NULL);
        cond_init_mono(&g_main_thread.cv);
        g_main_init = true;
    }
    return &g_main_thread;
}

static void* thread_entry(void* arg) {
    FuriThread* t = arg;
    tls_thread = t;
    t->cb(t->ctx);
    return NULL;
}

FuriThread* furi_thread_alloc_ex(const char* name, uint32_t stack, FuriThreadCallback cb, void* ctx) {
    FuriThread* t;
    UNUSED(name);
    UNUSED(stack);
    t = calloc(1, sizeof(FuriThread));
    if(t == NULL) h_fatal("out of memory");
    t->cb = cb;
    t->ctx = ctx;
    pthread_mutex_init(&t->mu, NULL);
    cond_init_mono(&t->cv);
    return t;
}

void furi_thread_start(FuriThread* thread) {
    if(pthread_create(&thread->pt, NULL, thread_entry, thread) != 0) h_fatal("pthread_create");
}

bool furi_thread_join(FuriThread* thread) {
    return pthread_join(thread->pt, NULL) == 0;
}

void furi_thread_free(FuriThread* thread) {
    pthread_mutex_destroy(&thread->mu);
    pthread_cond_destroy(&thread->cv);
    free(thread);
}

FuriThreadId furi_thread_get_id(FuriThread* thread) {
    return thread;
}

uint32_t furi_thread_flags_set(FuriThreadId id, uint32_t flags) {
    FuriThread* t = id;
    uint32_t now;
    pthread_mutex_lock(&t->mu);
    t->flags |= flags;
    now = t->flags;
    pthread_cond_broadcast(&t->cv);
    pthread_mutex_unlock(&t->mu);
    return now;
}

uint32_t furi_thread_flags_clear(uint32_t flags) {
    FuriThread* t = current_thread();
    uint32_t before;
    pthread_mutex_lock(&t->mu);
    before = t->flags;
    t->flags &= ~flags;
    pthread_mutex_unlock(&t->mu);
    return before;
}

uint32_t furi_thread_flags_wait(uint32_t flags, uint32_t options, uint32_t timeout) {
    FuriThread* t = current_thread();
    uint32_t deadline = mono_ms() + timeout;
    uint32_t result = 0;

    pthread_mutex_lock(&t->mu);
    for(;;) {
        uint32_t hit = t->flags & flags;
        if(hit) {
            if(!(options & FuriFlagNoClear)) t->flags &= ~hit;
            result = hit;
            break;
        }
        if(timeout == FuriWaitForever) {
            pthread_cond_wait(&t->cv, &t->mu);
            continue;
        }
        if((int32_t)(deadline - mono_ms()) <= 0) {
            result = FuriFlagErrorTimeout;
            break;
        }
        {
            struct timespec ts;
            deadline_in(&ts, deadline - mono_ms());
            pthread_cond_timedwait(&t->cv, &t->mu, &ts);
        }
    }
    pthread_mutex_unlock(&t->mu);
    return result;
}

uint32_t furi_get_tick(void) {
    return mono_ms();
}

void furi_delay_ms(uint32_t ms) {
    /* The host model does not pace key reports; the 5 ms pacing is a device timing detail. */
    UNUSED(ms);
}

struct FuriMutex {
    pthread_mutex_t mu;
};

FuriMutex* furi_mutex_alloc(FuriMutexType type) {
    FuriMutex* m;
    UNUSED(type);
    m = calloc(1, sizeof(FuriMutex));
    if(m == NULL) h_fatal("out of memory");
    pthread_mutex_init(&m->mu, NULL);
    return m;
}

void furi_mutex_free(FuriMutex* mutex) {
    pthread_mutex_destroy(&mutex->mu);
    free(mutex);
}

/* Only the infinite wait is used by the app. */
FuriStatus furi_mutex_acquire(FuriMutex* mutex, uint32_t timeout) {
    if(timeout != FuriWaitForever) h_fatal("timed mutex wait not modelled");
    return pthread_mutex_lock(&mutex->mu) == 0 ? FuriStatusOk : FuriStatusError;
}

FuriStatus furi_mutex_release(FuriMutex* mutex) {
    return pthread_mutex_unlock(&mutex->mu) == 0 ? FuriStatusOk : FuriStatusError;
}

void furi_check_failed(const char* expr) {
    printf("harness: furi_check failed: %s\n", expr);
    exit(2);
}

static Gui* g_gui_record = NULL;
static Storage* g_storage_record = NULL;
static int g_notes_record = 0;
static int g_cli_vcp_record = 0;

void* furi_record_open(const char* record) {
    if(strcmp(record, RECORD_GUI) == 0) return &g_gui_record;
    if(strcmp(record, RECORD_STORAGE) == 0) return &g_storage_record;
    if(strcmp(record, RECORD_NOTIFICATION) == 0) return &g_notes_record;
    if(strcmp(record, RECORD_CLI_VCP) == 0) return &g_cli_vcp_record;
    h_fatal("unknown record");
    return NULL;
}

void furi_record_close(const char* record) {
    UNUSED(record);
}

/* The CLI hand-over has no visible effect in the UI harness. */
void cli_vcp_enable(CliVcp* cli_vcp) {
    UNUSED(cli_vcp);
}

void cli_vcp_disable(CliVcp* cli_vcp) {
    UNUSED(cli_vcp);
}

/* ---- furi_hal: USB mode ---- */

FuriHalUsbInterface usb_cdc_single = {"cdc_single"};
FuriHalUsbInterface usb_cdc_dual = {"cdc_dual"};
FuriHalUsbInterface usb_hid = {"hid"};
FuriHalUsbInterface usb_hid_u2f = {"hid_u2f"};

/* The device starts in CDC dual mode in this model, so restores can be checked. */
static FuriHalUsbInterface* g_usb = &usb_cdc_dual;
static bool g_usb_locked = false;

void h_set_usb_locked(bool locked) {
    g_usb_locked = locked;
}

bool furi_hal_usb_set_config(FuriHalUsbInterface* new_if, void* ctx) {
    UNUSED(ctx);
    if(g_usb_locked) return false;
    g_usb = new_if;
    return true;
}

FuriHalUsbInterface* furi_hal_usb_get_config(void) {
    return g_usb;
}

FuriHalUsbInterface* h_usb(void) {
    return g_usb;
}

/* ---- furi_hal: HID keyboard, decoded to text ---- */

static bool g_host_connected = false;
static char g_typed[1024];
static size_t g_typed_len = 0;

static HidStateCallback g_hid_state_cb = NULL;
static void* g_hid_state_ctx = NULL;

/* Sets the host's HID state, and reports the change as the USB stack does. */
void h_set_host(bool connected) {
    g_host_connected = connected;
    if(g_hid_state_cb) g_hid_state_cb(connected, g_hid_state_ctx);
}

void furi_hal_hid_set_state_callback(HidStateCallback cb, void* ctx) {
    g_hid_state_cb = cb;
    g_hid_state_ctx = ctx;
}

const char* h_typed(void) {
    return g_typed;
}

void h_typed_reset(void) {
    g_typed_len = 0;
    g_typed[0] = '\0';
}

bool furi_hal_hid_is_connected(void) {
    return g_host_connected;
}

static char decode_key(uint16_t key) {
    uint16_t code = key & 0xFFu;
    bool shift = (key & KEY_MOD_LEFT_SHIFT) != 0;

    if(code >= HID_KEYBOARD_A && code <= HID_KEYBOARD_Z) {
        return (char)((shift ? 'A' : 'a') + (code - HID_KEYBOARD_A));
    }
    if(code >= HID_KEYBOARD_1 && code <= HID_KEYBOARD_9) {
        static const char shifted[] = "!@#$%^&*(";
        return shift ? shifted[code - HID_KEYBOARD_1] : (char)('1' + (code - HID_KEYBOARD_1));
    }
    switch(code) {
    case HID_KEYBOARD_0:
        return shift ? ')' : '0';
    case HID_KEYBOARD_RETURN:
        return '\n';
    case HID_KEYBOARD_SPACEBAR:
        return ' ';
    case HID_KEYBOARD_MINUS:
        return shift ? '_' : '-';
    case HID_KEYBOARD_EQUAL_SIGN:
        return shift ? '+' : '=';
    case HID_KEYBOARD_DOT:
        return shift ? '>' : '.';
    case HID_KEYBOARD_SLASH:
        return shift ? '?' : '/';
    default:
        return '?';
    }
}

/* Only a keyboard in HID mode reaches the host; in serial mode the keys go nowhere. */
bool furi_hal_hid_kb_press(uint16_t button) {
    if(g_usb != &usb_hid) return true;
    if(g_typed_len + 2 < sizeof(g_typed)) {
        g_typed[g_typed_len++] = decode_key(button);
        g_typed[g_typed_len] = '\0';
    }
    return true;
}

bool furi_hal_hid_kb_release(uint16_t button) {
    UNUSED(button);
    return true;
}

bool furi_hal_hid_kb_release_all(void) {
    return true;
}

/* ---- furi_hal: CDC serial ---- */

static pthread_mutex_t g_serial_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_serial_cv;
static bool g_serial_cv_init = false;
static CdcCallbacks* g_cdc_cb = NULL;
static void* g_cdc_ctx = NULL;
static uint8_t g_rx[4096];
static size_t g_rx_len = 0;
static uint8_t g_tx[16384];
static size_t g_tx_read = 0;
static size_t g_tx_write = 0;

static void serial_init(void) {
    if(!g_serial_cv_init) {
        cond_init_mono(&g_serial_cv);
        g_serial_cv_init = true;
    }
}

static bool g_serial_connected = false;

void furi_hal_cdc_set_callbacks(uint8_t if_num, CdcCallbacks* cb, void* context) {
    UNUSED(if_num);
    g_cdc_cb = cb;
    g_cdc_ctx = context;
    /* As the firmware does: a callback set while the host is connected is told so at once. */
    if(cb && cb->state_callback && g_serial_connected) cb->state_callback(context, CdcStateConnected);
}

/* Host side: the laptop opens the serial port. Reported to the app as the USB stack does. */
void h_serial_connect(void) {
    g_serial_connected = true;
    if(g_cdc_cb && g_cdc_cb->state_callback) g_cdc_cb->state_callback(g_cdc_ctx, CdcStateConnected);
}

void furi_hal_cdc_send(uint8_t if_num, uint8_t* buf, uint16_t len) {
    UNUSED(if_num);
    /* Output only reaches the host in serial mode. */
    if(g_usb != &usb_cdc_single) return;
    pthread_mutex_lock(&g_serial_mu);
    serial_init();
    if(g_tx_write + len > sizeof(g_tx)) h_fatal("serial output buffer full");
    memcpy(g_tx + g_tx_write, buf, len);
    g_tx_write += len;
    pthread_cond_broadcast(&g_serial_cv);
    pthread_mutex_unlock(&g_serial_mu);
}

int32_t furi_hal_cdc_receive(uint8_t if_num, uint8_t* buf, uint16_t max_len) {
    size_t n;
    UNUSED(if_num);
    pthread_mutex_lock(&g_serial_mu);
    n = g_rx_len < max_len ? g_rx_len : max_len;
    memcpy(buf, g_rx, n);
    memmove(g_rx, g_rx + n, g_rx_len - n);
    g_rx_len -= n;
    pthread_mutex_unlock(&g_serial_mu);
    return (int32_t)n;
}

/* Host side: bytes the laptop sends. Fires the rx callback, as the USB stack does. */
void h_serial_push(const uint8_t* data, size_t len) {
    if(g_usb != &usb_cdc_single) h_fatal("serial push while not in serial mode");
    pthread_mutex_lock(&g_serial_mu);
    if(g_rx_len + len > sizeof(g_rx)) h_fatal("serial input buffer full");
    memcpy(g_rx + g_rx_len, data, len);
    g_rx_len += len;
    pthread_mutex_unlock(&g_serial_mu);
    if(g_cdc_cb && g_cdc_cb->rx_ep_callback) g_cdc_cb->rx_ep_callback(g_cdc_ctx);
}

void h_serial_disconnect(void) {
    pthread_mutex_lock(&g_serial_mu);
    g_rx_len = 0;
    g_serial_connected = false;
    pthread_mutex_unlock(&g_serial_mu);
    if(g_cdc_cb && g_cdc_cb->state_callback) g_cdc_cb->state_callback(g_cdc_ctx, CdcStateDisconnected);
}

size_t h_serial_wait(size_t min_bytes) {
    struct timespec ts;
    size_t unread;
    deadline_in(&ts, GUARD_MS);
    pthread_mutex_lock(&g_serial_mu);
    serial_init();
    while(g_tx_write - g_tx_read < min_bytes) {
        if(pthread_cond_timedwait(&g_serial_cv, &g_serial_mu, &ts) == ETIMEDOUT) {
            pthread_mutex_unlock(&g_serial_mu);
            h_fatal("timed out waiting for serial output");
        }
    }
    unread = g_tx_write - g_tx_read;
    pthread_mutex_unlock(&g_serial_mu);
    return unread;
}

size_t h_serial_unread(void) {
    size_t unread;
    pthread_mutex_lock(&g_serial_mu);
    unread = g_tx_write - g_tx_read;
    pthread_mutex_unlock(&g_serial_mu);
    return unread;
}

size_t h_serial_peek(uint8_t* out, size_t cap) {
    size_t n;
    pthread_mutex_lock(&g_serial_mu);
    n = g_tx_write - g_tx_read;
    if(n > cap) n = cap;
    memcpy(out, g_tx + g_tx_read, n);
    pthread_mutex_unlock(&g_serial_mu);
    return n;
}

void h_serial_consume(size_t n) {
    pthread_mutex_lock(&g_serial_mu);
    if(n > g_tx_write - g_tx_read) h_fatal("consume past unread output");
    g_tx_read += n;
    if(g_tx_read == g_tx_write) g_tx_read = g_tx_write = 0;
    pthread_mutex_unlock(&g_serial_mu);
}

/* ---- furi_hal: RNG, RTC, version ---- */

void furi_hal_random_fill_buf(uint8_t* buf, uint32_t len) {
    if(RAND_bytes(buf, (int)len) != 1) h_fatal("RAND_bytes failed");
}

void furi_hal_rtc_get_datetime(DateTime* datetime) {
    /* Fixed, so the record file is the same on every run. */
    datetime->year = 2026;
    datetime->month = 12;
    datetime->day = 23;
    datetime->weekday = 3;
    datetime->hour = 10;
    datetime->minute = 0;
    datetime->second = 0;
}

const char* furi_hal_version_get_name_ptr(void) {
    return "harness-device";
}

/* ---- storage: /int and /ext on the host, under the test root ---- */

struct Storage {
    int unused;
};

struct File {
    FILE* fp;
};

static bool g_card = false;

void h_set_card(bool present) {
    g_card = present;
}

void h_init(const char* root_dir) {
    char buf[512];
    g_root = root_dir;
    snprintf(buf, sizeof(buf), "%s/int", root_dir);
    mkdir(buf, 0755);
    snprintf(buf, sizeof(buf), "%s/ext", root_dir);
    mkdir(buf, 0755);
}

/* Maps a device path to a host path. /ext exists only while the card is present. */
static bool map_path(const char* path, char* out, size_t cap) {
    const char* rest;
    const char* area;
    if(strncmp(path, "/int/", 5) == 0) {
        area = "int";
        rest = path + 5;
    } else if(strncmp(path, "/ext/", 5) == 0) {
        if(!g_card) return false;
        area = "ext";
        rest = path + 5;
    } else {
        h_fatal("storage path outside /int or /ext");
        return false;
    }
    return snprintf(out, cap, "%s/%s/%s", g_root, area, rest) < (int)cap;
}

File* storage_file_alloc(Storage* storage) {
    UNUSED(storage);
    return calloc(1, sizeof(File));
}

void storage_file_free(File* file) {
    if(file->fp) fclose(file->fp);
    free(file);
}

bool storage_file_open(File* file, const char* path, FS_AccessMode access, FS_OpenMode mode) {
    char host[512];
    const char* fmode;

    if(!map_path(path, host, sizeof(host))) return false;
    if(access == FSAM_READ && mode == FSOM_OPEN_EXISTING) {
        fmode = "rb";
    } else if(access == FSAM_WRITE && mode == FSOM_CREATE_ALWAYS) {
        fmode = "wb";
    } else {
        h_fatal("storage open mode not modelled");
        return false;
    }
    file->fp = fopen(host, fmode);
    return file->fp != NULL;
}

bool storage_file_close(File* file) {
    bool ok = true;
    if(file->fp) {
        ok = fclose(file->fp) == 0;
        file->fp = NULL;
    }
    return ok;
}

size_t storage_file_read(File* file, void* buff, size_t bytes_to_read) {
    if(!file->fp) return 0;
    return fread(buff, 1, bytes_to_read, file->fp);
}

size_t storage_file_write(File* file, const void* buff, size_t bytes_to_write) {
    if(!file->fp) return 0;
    return fwrite(buff, 1, bytes_to_write, file->fp);
}

bool storage_file_exists(Storage* storage, const char* path) {
    char host[512];
    struct stat st;
    UNUSED(storage);
    if(!map_path(path, host, sizeof(host))) return false;
    return stat(host, &st) == 0;
}

FS_Error storage_common_mkdir(Storage* storage, const char* path) {
    char host[512];
    char part[512];
    size_t i;
    UNUSED(storage);
    if(!map_path(path, host, sizeof(host))) return FSE_INTERNAL;
    if(storage_file_exists(storage, path)) return FSE_EXIST;
    /* Create each level, so a missing parent is created too, as the device does. */
    for(i = 1; host[i] != '\0'; i++) {
        if(host[i] != '/') continue;
        memcpy(part, host, i);
        part[i] = '\0';
        if(mkdir(part, 0755) != 0 && errno != EEXIST) return FSE_INTERNAL;
    }
    if(mkdir(host, 0755) != 0 && errno != EEXIST) return FSE_INTERNAL;
    return FSE_OK;
}

FS_Error storage_common_remove(Storage* storage, const char* path) {
    char host[512];
    UNUSED(storage);
    if(!map_path(path, host, sizeof(host))) return FSE_INTERNAL;
    if(!storage_file_exists(storage, path)) return FSE_NOT_EXIST;
    return remove(host) == 0 ? FSE_OK : FSE_INTERNAL;
}

FS_Error storage_sd_status(Storage* storage) {
    UNUSED(storage);
    return g_card ? FSE_OK : FSE_INTERNAL;
}

/* ---- mbedtls: AES-256-CTR, one call per context (the export makes one call) ---- */

void mbedtls_aes_init(mbedtls_aes_context* ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void mbedtls_aes_free(mbedtls_aes_context* ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

int mbedtls_aes_setkey_enc(mbedtls_aes_context* ctx, const unsigned char* key, unsigned int keybits) {
    if(keybits != 256) return -1;
    memcpy(ctx->key, key, 32);
    return 0;
}

int mbedtls_aes_crypt_ctr(mbedtls_aes_context* ctx, size_t length, size_t* nc_off,
                          unsigned char nonce_counter[16], unsigned char stream_block[16],
                          const unsigned char* input, unsigned char* output) {
    EVP_CIPHER_CTX* c;
    int outl = 0;
    int rc;
    UNUSED(stream_block);
    if(*nc_off != 0) h_fatal("multi-call CTR not modelled");
    c = EVP_CIPHER_CTX_new();
    if(c == NULL) return -1;
    rc = EVP_EncryptInit_ex(c, EVP_aes_256_ctr(), NULL, ctx->key, nonce_counter) == 1 &&
         EVP_EncryptUpdate(c, output, &outl, input, (int)length) == 1 && outl == (int)length;
    EVP_CIPHER_CTX_free(c);
    return rc ? 0 : -1;
}

/* ---- checks ---- */

/* ---- notification and dolphin: a log of what the app asked for, for the checks ---- */

const NotificationSequence sequence_display_backlight_enforce_on = {"backlight_enforce_on"};
const NotificationSequence sequence_display_backlight_enforce_auto = {"backlight_enforce_auto"};
const NotificationSequence sequence_single_vibro = {"single_vibro"};
const NotificationSequence sequence_blink_magenta_10 = {"blink_magenta_10"};
const NotificationSequence sequence_set_green_255 = {"set_green_255"};
const NotificationSequence sequence_set_red_255 = {"set_red_255"};
const NotificationSequence sequence_reset_rgb = {"reset_rgb"};

#define NOTE_LOG_MAX 64
static pthread_mutex_t g_note_mu = PTHREAD_MUTEX_INITIALIZER;
static const NotificationSequence* g_note_log[NOTE_LOG_MAX];
static size_t g_note_n = 0;

/* Called from the worker thread as well as the GUI thread. */
void notification_message(NotificationApp* app, const NotificationSequence* sequence) {
    UNUSED(app);
    pthread_mutex_lock(&g_note_mu);
    if(g_note_n >= NOTE_LOG_MAX) {
        pthread_mutex_unlock(&g_note_mu);
        h_fatal("notification log full");
    }
    g_note_log[g_note_n++] = sequence;
    pthread_mutex_unlock(&g_note_mu);
}

void h_notes_clear(void) {
    pthread_mutex_lock(&g_note_mu);
    g_note_n = 0;
    pthread_mutex_unlock(&g_note_mu);
}

bool h_notes_has(const NotificationSequence* sequence) {
    size_t i;
    bool found = false;
    pthread_mutex_lock(&g_note_mu);
    for(i = 0; i < g_note_n; i++) {
        if(g_note_log[i] == sequence) found = true;
    }
    pthread_mutex_unlock(&g_note_mu);
    return found;
}

void dolphin_deed(DolphinDeed deed) {
    UNUSED(deed);
}

void h_check(bool ok, const char* what) {
    if(ok) {
        printf("ok   %s\n", what);
    } else {
        printf("FAIL %s\n", what);
        g_failures++;
    }
}

int h_failures(void) {
    return g_failures;
}

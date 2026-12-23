#include "sign_worker.h"

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_usb_cdc.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bg_frame.h"
#include "ed25519.h"
#include "keystore.h"
#include "screen.h"
#include "sha2.h"
#include "ssh_bg.h"

/* The single CDC interface in serial mode. */
#define CDC_IF 0
/* Largest frame: header, maximum payload, CRC. */
#define RX_CAP (BG_FRAME_HEADER_LEN + BG_FRAME_MAX_PAYLOAD + BG_FRAME_CRC_LEN)
/* Bytes read from the CDC endpoint per call. */
#define CDC_CHUNK 64
#define WORKER_STACK (6 * 1024)
#define HINT_LEAVE "Hold Back to leave"

/* Worker flags, set from the USB callbacks and the GUI thread. */
enum {
    EVT_RX = 1u << 0,
    EVT_STOP = 1u << 1,
    EVT_DISCONNECT = 1u << 2,
    EVT_APPROVE = 1u << 3,
    EVT_DENY = 1u << 4,
};

/* Outcome of waiting for the operator. */
typedef enum {
    OutcomeApproved,
    OutcomeDenied,
    OutcomeTimeout,
    OutcomeAbort,
} Outcome;

typedef struct {
    uint32_t request_id;
    uint8_t label[BG_SIGN_MAX_LABEL];
    uint8_t label_len;
    uint8_t data[BG_SIGN_MAX_DATA];
    uint16_t data_len;
} PendingRequest;

struct SignWorker {
    SshBgApp* app;
    FuriThread* thread;
    FuriThreadId id;
    uint8_t pk[32];

    uint8_t rx[RX_CAP];
    size_t rx_len;

    bool pending_active;
    PendingRequest pending;
    bool stopping;
};

static void handle_frame(SignWorker* w, const uint8_t* frame, size_t len);

/* ---- USB callbacks: run in USB context, only set flags ---- */

static void cdc_rx_cb(void* context) {
    SignWorker* w = context;
    furi_thread_flags_set(w->id, EVT_RX);
}

static void cdc_state_cb(void* context, CdcState state) {
    SignWorker* w = context;
    if(state != CdcStateConnected) {
        furi_thread_flags_set(w->id, EVT_DISCONNECT);
    }
}

static void cdc_noop_tx(void* context) {
    (void)context;
}

static void cdc_noop_ctrl(void* context, CdcCtrlLine ctrl_lines) {
    (void)context;
    (void)ctrl_lines;
}

static void cdc_noop_config(void* context, struct usb_cdc_line_coding* config) {
    (void)context;
    (void)config;
}

static void cdc_noop_state(void* context, CdcState state) {
    (void)context;
    (void)state;
}

/* Installed for the duration of the session. */
static CdcCallbacks session_callbacks = {
    .tx_ep_callback = cdc_noop_tx,
    .rx_ep_callback = cdc_rx_cb,
    .state_callback = cdc_state_cb,
    .ctrl_line_callback = cdc_noop_ctrl,
    .config_callback = cdc_noop_config,
};

/* Installed after the session, so the USB layer never calls into a freed worker. */
static CdcCallbacks idle_callbacks = {
    .tx_ep_callback = cdc_noop_tx,
    .rx_ep_callback = cdc_noop_tx,
    .state_callback = cdc_noop_state,
    .ctrl_line_callback = cdc_noop_ctrl,
    .config_callback = cdc_noop_config,
};

/* ---- Output ---- */

static void send_bytes(const uint8_t* buf, size_t len) {
    size_t off = 0;
    while(off < len) {
        size_t chunk = len - off < CDC_CHUNK ? len - off : CDC_CHUNK;
        furi_hal_cdc_send(CDC_IF, (uint8_t*)buf + off, (uint16_t)chunk);
        off += chunk;
    }
}

static void send_sign_response(uint32_t id, uint8_t status, const uint8_t* sig) {
    uint8_t out[BG_FRAME_HEADER_LEN + 5 + BG_SIGNATURE_LEN + BG_FRAME_CRC_LEN];
    size_t n = bg_sign_response_encode(id, status, sig, out, sizeof(out));
    if(n) send_bytes(out, n);
}

/* ---- Screen posting: the worker writes its slot under a lock; the GUI thread copies it ---- */

static void stage_and_post(SignWorker* w, const ScreenText* text) {
    furi_check(furi_mutex_acquire(w->app->post_lock, FuriWaitForever) == FuriStatusOk);
    memcpy(&w->app->posted, text, sizeof(ScreenText));
    furi_check(furi_mutex_release(w->app->post_lock) == FuriStatusOk);
    view_dispatcher_send_custom_event(w->app->views, BG_UI_SHOW_STAGED);
}

static void stage_status(SignWorker* w, const char* line) {
    ScreenText text;
    size_t count = 0;
    memset(&text, 0, sizeof(text));
    text.mode = ScreenModeSignStatus;
    strncpy(text.title, "Sign over USB", sizeof(text.title) - 1);
    if(line) {
        screen_wrap(line, text.lines, BG_SCREEN_LINES, &count, BG_SCREEN_LINE_LEN - 1);
    }
    text.count = (uint8_t)count;
    strncpy(text.hint, HINT_LEAVE, sizeof(text.hint) - 1);
    stage_and_post(w, &text);
}

static void hex_encode(const uint8_t* bytes, size_t len, char* out) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for(i = 0; i < len; i++) {
        out[2 * i] = hex[bytes[i] >> 4];
        out[2 * i + 1] = hex[bytes[i] & 0x0f];
    }
    out[2 * len] = '\0';
}

static void stage_approval(SignWorker* w) {
    ScreenText text;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    char hex[SHA256_DIGEST_LENGTH * 2 + 1];
    char label[BG_SIGN_MAX_LABEL + 1];
    SHA2_CTX ctx;
    size_t i;

    SHA256Init(&ctx);
    SHA256Update(&ctx, w->pending.data, w->pending.data_len);
    SHA256Final(digest, &ctx);
    hex_encode(digest, sizeof(digest), hex);

    memcpy(label, w->pending.label, w->pending.label_len);
    label[w->pending.label_len] = '\0';

    memset(&text, 0, sizeof(text));
    text.mode = ScreenModeApprove;
    strncpy(text.title, "Approve signing", sizeof(text.title) - 1);
    snprintf(text.lines[0], sizeof(text.lines[0]), "%.22s", label);
    /* The 64-character SHA256 of the data, in four groups of 16, one per line. */
    for(i = 0; i < 4; i++) {
        memcpy(text.lines[1 + i], hex + i * 16, 16);
        text.lines[1 + i][16] = '\0';
    }
    text.count = 5;
    strncpy(text.hint, "OK approves  Back denies", sizeof(text.hint) - 1);
    stage_and_post(w, &text);
}

/* ---- Request handling ---- */

/* Stores the request and shows it for approval. Returns false if the request was refused. */
static bool accept_request(SignWorker* w, const uint8_t* payload, uint16_t payload_len) {
    bg_sign_request_t req;

    if(bg_sign_request_parse(payload, payload_len, &req) != 0) {
        uint32_t id = 0;
        if(payload_len >= 4) {
            id = (uint32_t)payload[0] | ((uint32_t)payload[1] << 8) |
                 ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 24);
        }
        send_sign_response(id, BG_STATUS_BAD_REQUEST, NULL);
        return false;
    }
    if(w->pending_active) {
        send_sign_response(req.request_id, BG_STATUS_BUSY, NULL);
        return false;
    }

    w->pending.request_id = req.request_id;
    w->pending.label_len = req.label_len;
    memcpy(w->pending.label, req.label, req.label_len);
    w->pending.data_len = req.data_len;
    memcpy(w->pending.data, req.data, req.data_len);
    w->pending_active = true;
    stage_approval(w);
    return true;
}

static void finish_request(SignWorker* w, Outcome outcome) {
    switch(outcome) {
    case OutcomeApproved: {
        uint8_t sig[BG_SIGNATURE_LEN];
        if(keystore_sign(w->pending.data, w->pending.data_len, w->pk, sig)) {
            send_sign_response(w->pending.request_id, BG_STATUS_APPROVED, sig);
            stage_status(w, "Last request approved");
        } else {
            /* The requirements define no status for an internal failure. Denied is the safe report. */
            send_sign_response(w->pending.request_id, BG_STATUS_DENIED, NULL);
            stage_status(w, "Signing failed, denied");
        }
        memset(sig, 0, sizeof(sig));
        break;
    }
    case OutcomeDenied:
        send_sign_response(w->pending.request_id, BG_STATUS_DENIED, NULL);
        stage_status(w, "Last request denied");
        break;
    case OutcomeTimeout:
        send_sign_response(w->pending.request_id, BG_STATUS_TIMEOUT, NULL);
        stage_status(w, "Last request timed out");
        break;
    case OutcomeAbort:
        stage_status(w, "Request cancelled");
        break;
    }
    memset(w->pending.data, 0, sizeof(w->pending.data));
    w->pending_active = false;
}

/* Waits for the operator, up to the approval window, and serves serial traffic meanwhile. */
static Outcome await_decision(SignWorker* w);

/* Reads serial bytes and handles every complete frame. Shared by the main loop and the approval wait. */
static void pump_serial(SignWorker* w) {
    uint8_t tmp[CDC_CHUNK];
    int32_t n;

    while((n = furi_hal_cdc_receive(CDC_IF, tmp, sizeof(tmp))) > 0) {
        if(w->rx_len + (size_t)n > sizeof(w->rx)) {
            w->rx_len = 0;
            send_sign_response(0, BG_STATUS_BAD_REQUEST, NULL);
            return;
        }
        memcpy(w->rx + w->rx_len, tmp, (size_t)n);
        w->rx_len += (size_t)n;
    }

    for(;;) {
        int total = bg_frame_total_length(w->rx, w->rx_len);
        uint8_t frame[RX_CAP];

        if(total == 0) break;
        if(total < 0) {
            w->rx_len = 0;
            send_sign_response(0, BG_STATUS_BAD_REQUEST, NULL);
            break;
        }
        if((size_t)total > w->rx_len) break;

        /* Move the frame out of the buffer before handling it, since handling can re-enter. */
        memcpy(frame, w->rx, (size_t)total);
        memmove(w->rx, w->rx + total, w->rx_len - (size_t)total);
        w->rx_len -= (size_t)total;
        handle_frame(w, frame, (size_t)total);
        if(w->stopping) return;
    }
}

static Outcome await_decision(SignWorker* w) {
    uint32_t deadline = furi_get_tick() + BG_APPROVE_TIMEOUT_MS;
    furi_thread_flags_clear(EVT_APPROVE | EVT_DENY);

    for(;;) {
        uint32_t now = furi_get_tick();
        uint32_t flags;

        if((int32_t)(deadline - now) <= 0) return OutcomeTimeout;

        flags = furi_thread_flags_wait(
            EVT_RX | EVT_APPROVE | EVT_DENY | EVT_STOP | EVT_DISCONNECT,
            FuriFlagWaitAny,
            deadline - now);
        if(flags & FuriFlagError) continue;

        if(flags & EVT_STOP) {
            w->stopping = true;
            return OutcomeAbort;
        }
        if(flags & EVT_DISCONNECT) return OutcomeAbort;
        if(flags & EVT_RX) {
            pump_serial(w);
            if(w->stopping) return OutcomeAbort;
        }
        if(flags & EVT_APPROVE) return OutcomeApproved;
        if(flags & EVT_DENY) return OutcomeDenied;
    }
}

static void handle_frame(SignWorker* w, const uint8_t* frame, size_t len) {
    bg_frame_t f;
    uint8_t out[BG_FRAME_HEADER_LEN + 1 + 32 + BG_FRAME_CRC_LEN];

    if(bg_frame_decode(frame, len, &f) != 0) {
        send_sign_response(0, BG_STATUS_BAD_REQUEST, NULL);
        return;
    }

    switch(f.type) {
    case BG_MSG_HELLO: {
        uint8_t payload[1 + 32];
        size_t n;
        payload[0] = BG_PROTOCOL_VERSION;
        memcpy(payload + 1, w->pk, 32);
        n = bg_frame_encode(BG_MSG_HELLO_RESPONSE, payload, sizeof(payload), out, sizeof(out));
        if(n) send_bytes(out, n);
        break;
    }
    case BG_MSG_SIGN_REQUEST:
        if(accept_request(w, f.payload, f.payload_len)) {
            Outcome outcome = await_decision(w);
            if(w->stopping) {
                w->pending_active = false;
                return;
            }
            finish_request(w, outcome);
        }
        break;
    default:
        send_sign_response(0, BG_STATUS_BAD_REQUEST, NULL);
        break;
    }
}

static int32_t worker_main(void* context) {
    SignWorker* w = context;

    for(;;) {
        uint32_t flags = furi_thread_flags_wait(
            EVT_RX | EVT_STOP | EVT_DISCONNECT, FuriFlagWaitAny, FuriWaitForever);
        if(flags & FuriFlagError) continue;
        if(flags & EVT_STOP) break;
        if(flags & EVT_DISCONNECT) {
            w->rx_len = 0;
            continue;
        }
        if(flags & EVT_RX) {
            pump_serial(w);
            if(w->stopping) break;
        }
    }
    return 0;
}

/* ---- Public API ---- */

SignWorker* sign_worker_start(SshBgApp* app) {
    SignWorker* w = malloc(sizeof(SignWorker));
    if(w == NULL) return NULL;
    memset(w, 0, sizeof(SignWorker));
    w->app = app;

    if(!keystore_public_key(w->pk)) {
        free(w);
        return NULL;
    }

    w->thread = furi_thread_alloc_ex("ssh_bg_sign", WORKER_STACK, worker_main, w);
    w->id = furi_thread_get_id(w->thread);

    app->saved_usb = furi_hal_usb_get_config();
    furi_hal_cdc_set_callbacks(CDC_IF, &session_callbacks, w);
    if(!furi_hal_usb_set_config(&usb_cdc_single, NULL)) {
        furi_hal_cdc_set_callbacks(CDC_IF, &idle_callbacks, NULL);
        furi_thread_free(w->thread);
        free(w);
        return NULL;
    }

    furi_thread_start(w->thread);
    return w;
}

void sign_worker_decide(SignWorker* worker, bool approve) {
    furi_thread_flags_set(worker->id, approve ? EVT_APPROVE : EVT_DENY);
}

void sign_worker_stop(SignWorker* worker) {
    SshBgApp* app = worker->app;

    furi_thread_flags_set(worker->id, EVT_STOP);
    furi_thread_join(worker->thread);
    furi_thread_free(worker->thread);

    furi_hal_cdc_set_callbacks(CDC_IF, &idle_callbacks, NULL);
    furi_hal_usb_set_config(app->saved_usb, NULL);

    memset(worker->pending.data, 0, sizeof(worker->pending.data));
    free(worker);
}

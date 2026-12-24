/*
 * UI scenarios for the SSH break-glass app, run against the host harness.
 *
 * The app's own code runs unchanged (src/). The scenario presses buttons,
 * feeds serial frames, and checks what the screens and the USB output show.
 *
 *   ui_test <root-dir> 1    fresh device: generate, show, type, sign, export
 *   ui_test <root-dir> 2    restart: the state persisted; then retire
 *
 * run.sh runs phase 1, checks the export with OpenSSH, then runs phase 2.
 * The shared passphrase is written only here and in run.sh, never to a file.
 */
#include "bg_frame.h"
#include "bg_sshkey.h"
#include "ed25519.h"
#include "fake_harness.h"
#include "keystore.h"
#include "sha2.h"
#include "ssh_bg.h"
#include "ssh_break_glass_icons.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Test passphrase, 26 characters: over the 20-character minimum. run.sh uses the same value. */
#define TEST_PASSPHRASE "ui harness test passphrase"

#define FRAME_CAP (BG_FRAME_HEADER_LEN + BG_FRAME_MAX_PAYLOAD + BG_FRAME_CRC_LEN)

int32_t ssh_bg_app(void* p);

static int g_phase = 0;
static char g_root[512];
static uint8_t g_pk[32];
static char g_fp_phase1[64];
static char g_typed_saved[256];

/* ---- helpers ---- */

static void hex_sha256(const uint8_t* data, size_t len, char out[2 * SHA256_DIGEST_LENGTH + 1]) {
    SHA2_CTX ctx;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    size_t i;
    SHA256Init(&ctx);
    SHA256Update(&ctx, data, len);
    SHA256Final(digest, &ctx);
    for(i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        snprintf(out + 2 * i, 3, "%02x", digest[i]);
    }
}

static void send_frame(uint8_t type, const uint8_t* payload, uint16_t len) {
    uint8_t frame[FRAME_CAP];
    size_t n = bg_frame_encode(type, payload, len, frame, sizeof(frame));
    if(n == 0) h_fatal("frame encode failed");
    h_serial_push(frame, n);
}

static void send_request(uint32_t id, const char* label, const char* data) {
    uint8_t payload[BG_FRAME_MAX_PAYLOAD];
    size_t label_len = strlen(label);
    size_t data_len = strlen(data);
    size_t n = 0;

    payload[n++] = (uint8_t)(id & 0xFF);
    payload[n++] = (uint8_t)((id >> 8) & 0xFF);
    payload[n++] = (uint8_t)((id >> 16) & 0xFF);
    payload[n++] = (uint8_t)((id >> 24) & 0xFF);
    payload[n++] = (uint8_t)label_len;
    memcpy(payload + n, label, label_len);
    n += label_len;
    payload[n++] = (uint8_t)(data_len & 0xFF);
    payload[n++] = (uint8_t)(data_len >> 8);
    memcpy(payload + n, data, data_len);
    n += data_len;
    send_frame(BG_MSG_SIGN_REQUEST, payload, (uint16_t)n);
}

/* Reads one frame from the device. Returns false if the type or CRC is wrong. */
static bool recv_frame(uint8_t expect, uint8_t* out, size_t* out_len) {
    uint8_t buf[FRAME_CAP];
    bg_frame_t f;
    int total;

    h_serial_wait(BG_FRAME_HEADER_LEN);
    h_serial_peek(buf, BG_FRAME_HEADER_LEN);
    total = bg_frame_total_length(buf, BG_FRAME_HEADER_LEN);
    if(total <= 0) return false;
    h_serial_wait((size_t)total);
    h_serial_peek(buf, (size_t)total);
    h_serial_consume((size_t)total);
    if(bg_frame_decode(buf, (size_t)total, &f) != 0 || f.type != expect) return false;
    memcpy(out, f.payload, f.payload_len);
    *out_len = f.payload_len;
    return true;
}

/* Reads one SIGN_RESPONSE. Returns false on a framing error. */
static bool recv_response(uint32_t* id, uint8_t* status, uint8_t sig[BG_SIGNATURE_LEN], size_t* len) {
    uint8_t payload[BG_FRAME_MAX_PAYLOAD];
    if(!recv_frame(BG_MSG_SIGN_RESPONSE, payload, len)) return false;
    if(*len < 5) return false;
    *id = (uint32_t)payload[0] | ((uint32_t)payload[1] << 8) | ((uint32_t)payload[2] << 16) |
          ((uint32_t)payload[3] << 24);
    *status = payload[4];
    if(*len == 5 + BG_SIGNATURE_LEN) memcpy(sig, payload + 5, BG_SIGNATURE_LEN);
    return true;
}

static bool read_file(const char* rel, char* buf, size_t cap) {
    char path[600];
    FILE* f;
    size_t n;
    snprintf(path, sizeof(path), "%s/%s", g_root, rel);
    f = fopen(path, "rb");
    if(f == NULL) return false;
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    fclose(f);
    return true;
}

static bool exists_in_root(const char* rel) {
    char path[600];
    FILE* f;
    snprintf(path, sizeof(path), "%s/%s", g_root, rel);
    f = fopen(path, "rb");
    if(f == NULL) return false;
    fclose(f);
    return true;
}

static bool screen_mode_is(ScreenMode mode) {
    const ScreenText* m = h_screen_model();
    return h_in_screen() && m != NULL && m->mode == mode;
}

static bool screen_icon_is(const Icon* icon) {
    const ScreenText* m = h_screen_model();
    return h_in_screen() && m != NULL && m->icon == icon;
}

static void fingerprint_of(const uint8_t pk[32], char out[64]) {
    bg_sshkey_fingerprint(pk, out, 64);
}

/* ---- phase 1: fresh device ---- */

static void phase1_generate(void) {
    char fp[64];

    printf("\n-- generate\n");
    h_render();
    h_check(
        h_menu_has("Generate key") && !h_menu_has("Show public key") && h_menu_has("About"),
        "fresh device: menu offers Generate key and About only");

    h_pick("Generate key");
    h_check(screen_mode_is(ScreenModeConfirm), "generate opens a confirm screen");
    h_press(InputKeyOk, InputTypeShort);
    h_check(!keystore_has_seed(), "a short OK does not generate");
    h_press(InputKeyOk, InputTypeLong);
    h_check(keystore_has_seed(), "a long OK generates the key");
    h_check(keystore_public_key(g_pk), "the seed reads back and derives a public key");
    fingerprint_of(g_pk, fp);
    memcpy(g_fp_phase1, fp, sizeof(fp));
    h_render();
    h_check(h_screen_contains(fp), "the generated screen shows the fingerprint");
    h_press(InputKeyBack, InputTypeShort);
    h_check(
        h_menu_has("Show public key") && h_menu_has("Type public key") &&
            h_menu_has("Sign over USB") && h_menu_has("Break-glass export") && h_menu_has("About") &&
            !h_menu_has("Generate key"),
        "after generating, the menu offers the key actions");
}

static void phase1_show_and_type(void) {
    char expect[320];
    char line[256];

    printf("\n-- show and type\n");
    h_pick("Show public key");
    h_render();
    h_check(
        h_screen_contains("ssh-ed25519") && h_screen_contains(g_fp_phase1),
        "show public key: algorithm and fingerprint on screen");
    h_press(InputKeyBack, InputTypeShort);

    h_set_usb_locked(true);
    h_pick("Type public key");
    h_check(h_screen_contains("USB mode is locked"), "typing refuses while USB is locked");
    h_press(InputKeyBack, InputTypeShort);
    h_set_usb_locked(false);

    h_pick("Type public key");
    h_render();
    h_check(h_usb() == &usb_hid, "typing switches the USB to HID");
    h_check(
        h_screen_contains("Connect to a computer") && screen_icon_is(&I_Connect_me_62x31),
        "type screen asks to connect, with the connect icon");

    h_press(InputKeyOk, InputTypeShort);
    h_check(h_screen_contains("Host not connected"), "OK with no host connected types nothing and says so");
    h_check(h_typed()[0] == '\0', "nothing is typed without a host");

    h_set_host(true);
    h_drain();
    h_check(
        screen_icon_is(&I_Connected_62x31) && h_screen_contains("Press OK to type."),
        "a host that attaches while the screen is open is shown at once");

    h_press(InputKeyOk, InputTypeShort);
    h_render();
    h_check(bg_sshkey_line(g_pk, BG_KEY_COMMENT, line, sizeof(line)) == 0, "key line builds");
    snprintf(expect, sizeof(expect), "%s\n", line);
    h_check(strcmp(h_typed(), expect) == 0, "the typed text is the public key line and a newline");
    h_check(
        h_screen_contains("Typed.") && h_screen_contains("fingerprint:"),
        "typing reports success");
    h_check(h_screen_contains(g_fp_phase1), "after typing, the screen shows the fingerprint to compare");
    snprintf(g_typed_saved, sizeof(g_typed_saved), "%s", h_typed());

    h_press(InputKeyBack, InputTypeLong);
    h_check(h_usb() == &usb_cdc_dual, "leaving typing restores the previous USB mode");
    h_check(h_menu_has("Show public key"), "leaving typing returns to the menu");
}

static void phase1_sign(void) {
    static const char data1[] = "approve me";
    static const char data2[] = "deny me";
    static const char data3[] = "first request";
    static const char data5[] = "slow request";
    static const char data6[] = "dropped request";
    char hex[2 * SHA256_DIGEST_LENGTH + 1];
    uint8_t payload[BG_FRAME_MAX_PAYLOAD];
    uint8_t sig[BG_SIGNATURE_LEN];
    uint32_t id;
    uint8_t status;
    size_t len;

    printf("\n-- sign over USB\n");
    h_pick("Sign over USB");
    h_render();
    h_check(h_usb() == &usb_cdc_single, "signing switches the USB to serial");
    h_check(
        h_screen_contains("Connect to a computer") && screen_icon_is(&I_Connect_me_62x31),
        "signing asks for a host connection first, with the connect icon");

    h_serial_connect();
    h_wait_event();
    h_render();
    h_check(
        h_screen_contains("Waiting for requests.") && screen_icon_is(&I_Connected_62x31),
        "a host connects: the waiting screen shows the connected icon");

    send_frame(BG_MSG_HELLO, payload, 0); /* HELLO has no payload */
    h_check(recv_frame(BG_MSG_HELLO_RESPONSE, payload, &len), "HELLO is answered with HELLO_RESPONSE");
    h_check(
        len == 33 && payload[0] == BG_PROTOCOL_VERSION && memcmp(payload + 1, g_pk, 32) == 0,
        "HELLO_RESPONSE carries protocol 1 and the device public key");

    /* Approve. */
    h_notes_clear();
    send_request(1, "ssh test login", data1);
    h_wait_event();
    h_render();
    h_check(screen_mode_is(ScreenModeApprove), "a request opens the approval screen");
    hex_sha256((const uint8_t*)data1, strlen(data1), hex);
    {
        const ScreenText* m = h_screen_model();
        char shown[2 * SHA256_DIGEST_LENGTH + 1] = {0};
        size_t i;
        for(i = 0; i < 4; i++) strcat(shown, m->lines[1 + i]);
        h_check(strcmp(shown, hex) == 0, "approval screen shows the full SHA256 of the data");
    }
    h_press(InputKeyOk, InputTypeShort);
    h_check(recv_response(&id, &status, sig, &len), "approved request gets a response");
    h_check(id == 1 && status == BG_STATUS_APPROVED && len == 5 + BG_SIGNATURE_LEN,
            "approved response: id 1, status APPROVED, 64-byte signature");
    h_check(ed25519_sign_open((const uint8_t*)data1, strlen(data1), g_pk, sig) == 0,
            "the signature verifies against the device public key");
    h_check(
        h_notes_has(&sequence_single_vibro) && h_notes_has(&sequence_blink_magenta_10),
        "a request vibrates and blinks, so the operator notices it");
    h_wait_event();
    h_check(
        h_screen_contains("Approved.") && screen_icon_is(&I_Connected_62x31),
        "status screen reports the approval, with the connected icon");
    h_check(h_notes_has(&sequence_set_green_255), "an approval lights the LED green");

    /* Deny. */
    h_notes_clear();
    send_request(2, "ssh test login", data2);
    h_wait_event();
    h_check(screen_mode_is(ScreenModeApprove), "second request opens approval");
    h_press(InputKeyBack, InputTypeShort);
    h_check(recv_response(&id, &status, sig, &len) && id == 2 && status == BG_STATUS_DENIED && len == 5,
            "denied request: id 2, status DENIED, no signature");
    h_wait_event();
    h_check(
        h_screen_contains("Denied.") && screen_icon_is(&I_Error_62x31),
        "status screen reports the denial, with the error icon");
    h_check(h_notes_has(&sequence_set_red_255), "a denial lights the LED red");

    /* Busy: a second request while one is pending. */
    send_request(3, "ssh test login", data3);
    h_wait_event();
    send_request(4, "ssh test login", "second");
    h_check(recv_response(&id, &status, sig, &len) && id == 4 && status == BG_STATUS_BUSY,
            "a request while one is pending gets BUSY");
    h_check(screen_mode_is(ScreenModeApprove), "the first request is still waiting for approval");
    h_press(InputKeyOk, InputTypeShort);
    h_check(recv_response(&id, &status, sig, &len) && id == 3 && status == BG_STATUS_APPROVED,
            "the first request is approved after BUSY");
    h_wait_event();

    /* Bad CRC: a frame with a corrupted checksum. */
    {
        /* A well-formed empty request (id 0, empty label, empty data), with the checksum broken. */
        static const uint8_t body[7] = {0};
        uint8_t frame[FRAME_CAP];
        size_t n = bg_frame_encode(BG_MSG_SIGN_REQUEST, body, sizeof(body), frame, sizeof(frame));
        if(n == 0) h_fatal("frame encode failed");
        frame[n - 1] ^= 0xFF;
        h_serial_push(frame, n);
        h_check(recv_response(&id, &status, sig, &len) && status == BG_STATUS_BAD_REQUEST && id == 0,
                "a frame with a bad CRC gets BAD_REQUEST and no approval screen");
    }

    /* Timeout: no press within the approval window (the test build uses 1 s). */
    send_request(5, "ssh test login", data5);
    h_wait_event();
    h_wait_event();
    h_check(recv_response(&id, &status, sig, &len) && id == 5 && status == BG_STATUS_TIMEOUT,
            "no press within the window: TIMEOUT");
    h_check(h_screen_contains("Timed out.") && screen_icon_is(&I_Error_62x31),
            "status screen reports the timeout, with the error icon");

    /* Disconnect while pending: the request is cancelled and nothing is sent. */
    send_request(6, "ssh test login", data6);
    h_wait_event();
    h_serial_disconnect();
    h_wait_event();
    h_check(h_screen_contains("Request cancelled"), "disconnect cancels the pending request");
    h_check(h_serial_unread() == 0, "a cancelled request gets no response");

    /*
     * Two worker posts before the GUI handles any: the approval, then the
     * cancellation. The GUI must end on the latest screen, never the stale one.
     */
    send_request(7, "ssh test login", data6);
    h_wait_queued(1);
    h_serial_disconnect();
    h_wait_queued(2);
    h_wait_event();
    h_check(screen_mode_is(ScreenModeSignStatus) && h_screen_contains("Request cancelled"),
            "back-to-back worker posts: the screen shows the latest state");
    h_check(h_serial_unread() == 0, "the cancelled request still gets no response");

    h_press(InputKeyBack, InputTypeLong);
    h_check(h_usb() == &usb_cdc_dual, "leaving signing restores the previous USB mode");
    h_check(h_menu_has("Show public key"), "leaving signing returns to the menu");
}

static void phase1_export(void) {
    char text[512];
    char dir[600];
    DIR* d;
    struct dirent* e;
    int names = 0;
    bool only_export_files = true;

    printf("\n-- break-glass export\n");
    h_pick("Break-glass export");
    h_check(h_screen_contains("Insert the SD card"), "export without a card says so");
    h_press(InputKeyBack, InputTypeShort);

    h_set_card(true);
    h_pick("Break-glass export");
    h_render();
    h_check(h_screen_contains(g_fp_phase1), "the export confirmation shows the fingerprint it will carry");
    h_press(InputKeyOk, InputTypeLong);
    h_check(h_in_text_input(), "export asks for a passphrase");
    h_render();

    h_text("too short");
    h_press(InputKeyOk, InputTypeShort);
    h_check(h_in_text_input(), "a passphrase under 20 characters is refused");
    h_text_clear();
    h_text(TEST_PASSPHRASE);
    h_press(InputKeyOk, InputTypeShort);
    h_render();
    h_check(h_screen_contains("Export written"), "a valid passphrase writes the export");
    h_check(h_screen_contains("Log the incident."), "the export screen reminds to record an incident");

    h_check(exists_in_root("ext/ssh_break_glass/export.key"), "export.key is on the card");
    h_check(exists_in_root("ext/ssh_break_glass/export.record"), "export.record is on the card");
    h_check(read_file("ext/ssh_break_glass/export.record", text, sizeof(text)) &&
                strstr(text, g_fp_phase1) != NULL,
            "export.record names the same fingerprint as the screen");

    /* The card carries only the export and its record. The seed must never be there. */
    snprintf(dir, sizeof(dir), "%s/ext/ssh_break_glass", g_root);
    d = opendir(dir);
    if(d != NULL) {
        while((e = readdir(d)) != NULL) {
            if(strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            names++;
            if(strcmp(e->d_name, "export.key") != 0 && strcmp(e->d_name, "export.record") != 0) {
                only_export_files = false;
            }
        }
        closedir(d);
    }
    h_check(names == 2 && only_export_files, "the card holds only export.key and export.record");

    h_press(InputKeyBack, InputTypeShort);
    h_check(h_menu_has("Retire after export") && !h_menu_has("Break-glass export"),
            "after export the menu offers retire, not export");
}

static void phase1(void) {
    printf("== phase 1: fresh device ==\n");
    phase1_generate();
    phase1_show_and_type();
    phase1_sign();
    phase1_export();
    h_press(InputKeyBack, InputTypeShort);
    h_check(h_exited(), "Back from the menu leaves the app");
}

/* ---- phase 2: restart, persisted state, retire ---- */

static void phase2(void) {
    uint8_t pk_now[32];
    char fp_now[64];
    char fp_new[64];
    char text[256];
    const char* key = "fingerprint=";
    const char* at = NULL;

    printf("== phase 2: restart ==\n");
    /* The fingerprint phase 1 recorded on the card is the reference for this run. */
    h_check(read_file("ext/ssh_break_glass/export.record", text, sizeof(text)) &&
                (at = strstr(text, key)) != NULL,
            "restart: export.record is on the card");
    if(at != NULL) {
        size_t n = 0;
        at += strlen(key);
        while(at[n] != '\n' && at[n] != '\0' && n < sizeof(g_fp_phase1) - 1) {
            g_fp_phase1[n] = at[n];
            n++;
        }
        g_fp_phase1[n] = '\0';
    }

    h_render();
    h_check(h_menu_has("Retire after export") && !h_menu_has("Break-glass export"),
            "restart: the exported state persisted");
    h_check(keystore_public_key(pk_now), "restart: the seed is still on the device");
    fingerprint_of(pk_now, fp_now);
    h_check(strcmp(fp_now, g_fp_phase1) == 0, "restart: the same key is loaded");

    h_pick("About");
    h_render();
    h_check(h_screen_contains("Device: harness-device") && h_screen_contains("Key present"),
            "about: device name and key state");
    h_press(InputKeyBack, InputTypeShort);

    printf("\n-- retire\n");
    /* Without the card, retire must refuse and keep the key. */
    h_pick("Retire after export");
    h_check(h_screen_contains("Deletes the card export"), "retire warns what it deletes");
    h_press(InputKeyOk, InputTypeLong);
    h_check(h_screen_contains("Insert the SD card"), "retire without the card is refused");
    h_press(InputKeyBack, InputTypeShort);
    h_check(keystore_public_key(pk_now), "the seed is still readable after a refused retire");
    fingerprint_of(pk_now, fp_now);
    h_check(strcmp(fp_now, g_fp_phase1) == 0, "a refused retire keeps the same key");
    h_check(h_menu_has("Retire after export"), "a refused retire keeps the export state");

    h_set_card(true);
    h_pick("Retire after export");
    h_press(InputKeyOk, InputTypeLong);
    h_render();
    h_check(keystore_public_key(pk_now), "retire: a new key is stored");
    fingerprint_of(pk_now, fp_new);
    h_check(strcmp(fp_new, g_fp_phase1) != 0, "retire: the new fingerprint differs from the old one");
    h_check(h_screen_contains(fp_new), "retire: the new fingerprint is on screen");
    h_check(h_screen_contains("Log the incident."), "retire: the incident reminder is on screen");
    h_check(!exists_in_root("ext/ssh_break_glass/export.key") &&
                !exists_in_root("ext/ssh_break_glass/export.record"),
            "retire: the card export is deleted");
    h_check(!read_file("ext/ssh_break_glass/export.record", text, sizeof(text)),
            "retire: export.record is gone");
    h_press(InputKeyBack, InputTypeShort);
    h_check(h_menu_has("Break-glass export") && !h_menu_has("Retire after export"),
            "after retire the menu offers export again");
    h_press(InputKeyBack, InputTypeShort);
    h_check(h_exited(), "Back from the menu leaves the app");
}

void harness_script(void) {
    if(g_phase == 1) {
        phase1();
    } else {
        phase2();
    }
}

int main(int argc, char** argv) {
    FILE* f;
    char path[600];

    if(argc != 3 || (strcmp(argv[2], "1") != 0 && strcmp(argv[2], "2") != 0)) {
        printf("usage: ui_test <root-dir> 1|2\n");
        return 2;
    }
    snprintf(g_root, sizeof(g_root), "%s", argv[1]);
    g_phase = argv[2][0] == '1' ? 1 : 2;

    h_init(g_root);
    ssh_bg_app(NULL);

    if(g_phase == 1) {
        /* run.sh reads this to check the typed line with ssh-keygen. */
        snprintf(path, sizeof(path), "%s/typed_line.txt", g_root);
        f = fopen(path, "wb");
        if(f == NULL) {
            h_check(false, "write typed line for the OpenSSH check");
        } else {
            fputs(g_typed_saved, f);
            fclose(f);
        }
    }

    printf("\n%d check(s) failed\n", h_failures());
    return h_failures() == 0 ? 0 : 1;
}

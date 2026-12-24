/*
 * Shared declarations for the SSH break-glass Flipper app (README.md, Version 1 requirements).
 */
#ifndef SSH_BG_H
#define SSH_BG_H

#include <furi.h>
#include <furi_hal_usb.h>
#include <gui/icon.h>
#include <gui/view.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/modules/text_input.h>
#include <storage/storage.h>

#include <stdbool.h>
#include <stdint.h>

#include "bg_export.h"

/* Device-side locations (README.md, Key generation: seed on /int/ only; card gets export files only). */
#define BG_KEY_COMMENT "ssh-break-glass"
#define BG_SEED_PATH INT_PATH("ssh_break_glass/seed.bin")
#define BG_STATE_PATH INT_PATH("ssh_break_glass/state.txt")
#define BG_INT_DIR INT_PATH("ssh_break_glass")
#define BG_EXPORT_PATH EXT_PATH("ssh_break_glass/export.key")
#define BG_RECORD_PATH EXT_PATH("ssh_break_glass/export.record")
#define BG_EXT_DIR EXT_PATH("ssh_break_glass")

/* Passphrase limits. The minimum is a local choice; see the notes with the build. */
#define BG_PASS_MIN_LEN 20
#define BG_PASS_MAX BG_EXPORT_MAX_PASS

/* Signing approval window (PROTOCOL.md, Device behaviour step 4). */
#ifndef BG_APPROVE_TIMEOUT_MS
#define BG_APPROVE_TIMEOUT_MS 30000
#endif

/* How long a signing result (approved, denied, timed out) stays on screen before the idle screen returns. */
#ifndef BG_RESULT_LINGER_MS
#define BG_RESULT_LINGER_MS 3000
#endif

/* Custom events posted to the view dispatcher. */
#define BG_UI_SHOW_STAGED 1 /* copy the staged screen into the view */
#define BG_UI_HID_STATE 2 /* the host connected or disconnected while the type screen is open */

/*
 * Screen content: a title, then either up to five lines of text, or one icon
 * with one line of text under it (status screens), then a hint line.
 */
#define BG_SCREEN_LINES 5
#define BG_SCREEN_LINE_LEN 24

/* What the OK and Back buttons do on the screen (see app.c screen_input). */
typedef enum {
    ScreenModeInfo,        /* Back returns to the menu */
    ScreenModeConfirm,     /* long OK runs the pending action, Back cancels */
    ScreenModeTypeKey,     /* OK types the key, long Back leaves */
    ScreenModeSignStatus,  /* waiting for requests, long Back leaves */
    ScreenModeApprove,     /* OK approves, Back denies */
} ScreenMode;

/* Confirm screens: the action to run on a long OK press. */
typedef enum {
    PendingNone,
    PendingGenerate,
    PendingExport,
    PendingRetire,
} PendingAction;

typedef struct {
    ScreenMode mode;
    char title[BG_SCREEN_LINE_LEN];
    char lines[BG_SCREEN_LINES][BG_SCREEN_LINE_LEN];
    uint8_t count;
    char hint[32];
    /* Status screens: the icon drawn under the title. NULL for text screens. */
    const Icon* icon;
} ScreenText;

typedef struct SignWorker SignWorker;

typedef struct SshBgApp {
    ViewDispatcher* views;
    Submenu* menu;
    View* screen_view;
    TextInput* text_input;

    /*
     * Written only by the GUI thread, then copied into the view.
     * The signing worker never touches it: it writes posted under post_lock and
     * posts BG_UI_SHOW_STAGED, and the GUI thread copies posted into staging.
     */
    ScreenText staging;
    ScreenText posted;
    FuriMutex* post_lock;

    /* Public key and its text forms, derived from the seed. Valid when has_key. */
    bool has_key;
    uint8_t pk[32];
    char fingerprint[64];

    /* Action pending a long OK press on a confirm screen. */
    PendingAction pending;

    /* The view currently shown, one of the BG_VIEW_* values. */
    uint32_t view;

    /* Export passphrase, entered on the device and cleared after use. */
    char passphrase[BG_PASS_MAX + 1];

    /* USB mode saved while the app has switched it, and whether HID mode is active. */
    FuriHalUsbInterface* saved_usb;
    bool hid_active;

    /* Signing worker, present only while signing mode is active. */
    SignWorker* sign;
} SshBgApp;

/* View identifiers. */
enum {
    BG_VIEW_MENU = 0,
    BG_VIEW_SCREEN = 1,
    BG_VIEW_TEXT_INPUT = 2,
};

#endif /* SSH_BG_H */

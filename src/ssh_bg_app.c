/*
 * SSH break-glass app: menu, confirm flows, export, and the screen input map.
 * See README.md (Version 1 requirements) for the behaviour this implements.
 */
#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_usb.h>
#include <furi_hal_usb_hid.h>
#include <furi_hal_version.h>
#include <dolphin/dolphin.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <ssh_break_glass_icons.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bg_sshkey.h"
#include "hid_type.h"
#include "keystore.h"
#include "screen.h"
#include "sign_worker.h"
#include "ssh_bg.h"

#define MENU_MAX 8

typedef enum {
    ActNone,
    ActShowKey,
    ActTypeKey,
    ActSign,
    ActExport,
    ActGenerate,
    ActRetire,
    ActAbout,
} MenuAction;

static MenuAction menu_ids[MENU_MAX];

/* ---- Staging helpers: GUI thread only ---- */

static void stage_begin(SshBgApp* app, ScreenMode mode, const char* title, const char* hint) {
    memset(&app->staging, 0, sizeof(app->staging));
    app->staging.mode = mode;
    strncpy(app->staging.title, title, sizeof(app->staging.title) - 1);
    strncpy(app->staging.hint, hint, sizeof(app->staging.hint) - 1);
}

static void stage_text(SshBgApp* app, const char* text) {
    size_t count = app->staging.count;
    screen_wrap(text, app->staging.lines, BG_SCREEN_LINES, &count, BG_SCREEN_LINE_LEN - 1);
    app->staging.count = (uint8_t)count;
}

static void switch_view(SshBgApp* app, uint32_t view) {
    app->view = view;
    view_dispatcher_switch_to_view(app->views, view);
}

static void go_menu(SshBgApp* app) {
    app->pending = PendingNone;
    switch_view(app, BG_VIEW_MENU);
}

static void show_screen(SshBgApp* app) {
    screen_flush(app);
    switch_view(app, BG_VIEW_SCREEN);
}

static void show_info(SshBgApp* app, const char* title, const char* text) {
    stage_begin(app, ScreenModeInfo, title, "Back to menu");
    stage_text(app, text);
    show_screen(app);
}

static void show_confirm(SshBgApp* app, PendingAction action, const char* title, const char* text) {
    stage_begin(app, ScreenModeConfirm, title, "Hold OK to continue");
    stage_text(app, text);
    app->pending = action;
    show_screen(app);
}

/* ---- Key state ---- */

static void refresh_key(SshBgApp* app) {
    app->has_key = keystore_has_seed() && keystore_public_key(app->pk);
    if(app->has_key) {
        bg_sshkey_fingerprint(app->pk, app->fingerprint, sizeof(app->fingerprint));
    } else {
        app->fingerprint[0] = '\0';
    }
}

static void menu_callback(void* context, uint32_t index);

static void rebuild_menu(SshBgApp* app) {
    uint32_t n = 0;
    bool exported = app->has_key && keystore_is_exported();

    submenu_reset(app->menu);
    submenu_set_header(app->menu, "SSH break-glass");

#define ADD_ITEM(label, action)                                       \
    do {                                                              \
        menu_ids[n] = (action);                                       \
        submenu_add_item(app->menu, (label), n, menu_callback, app); \
        n++;                                                          \
    } while(0)

    if(app->has_key) {
        ADD_ITEM("Show public key", ActShowKey);
        ADD_ITEM("Type public key", ActTypeKey);
        ADD_ITEM("Sign over USB", ActSign);
        if(!exported) ADD_ITEM("Break-glass export", ActExport);
        if(exported) ADD_ITEM("Retire after export", ActRetire);
    } else {
        ADD_ITEM("Generate key", ActGenerate);
    }
    ADD_ITEM("About", ActAbout);
#undef ADD_ITEM
}

/* ---- Menu actions ---- */

static void action_show_key(SshBgApp* app) {
    stage_begin(app, ScreenModeInfo, "Public key", "Back to menu");
    stage_text(app, "ssh-ed25519");
    stage_text(app, app->fingerprint);
    stage_text(app, "Check against the typed key");
    show_screen(app);
}

/* The host connection changed while the type screen is open (USB context: only posts an event). */
static void hid_state_changed(bool connected, void* context) {
    SshBgApp* app = context;
    UNUSED(connected);
    view_dispatcher_send_custom_event(app->views, BG_UI_HID_STATE);
}

/* The connect screen: a dolphin that shows whether a host is attached, and what to do. */
static void stage_type_status(SshBgApp* app) {
    stage_begin(app, ScreenModeTypeKey, "Type public key", "OK types  hold Back exits");
    if(furi_hal_hid_is_connected()) {
        app->staging.icon = &I_Connected_62x31;
        stage_text(app, "Press OK to type.");
    } else {
        app->staging.icon = &I_Connect_me_62x31;
        stage_text(app, "Connect to a computer");
    }
}

static void action_type_key(SshBgApp* app) {
    app->saved_usb = furi_hal_usb_get_config();
    if(!furi_hal_usb_set_config(&usb_hid, NULL)) {
        show_info(app, "USB busy", "USB mode is locked. Try again.");
        return;
    }
    app->hid_active = true;
    furi_hal_hid_set_state_callback(hid_state_changed, app);
    stage_type_status(app);
    show_screen(app);
}

static void action_sign(SshBgApp* app) {
    app->sign = sign_worker_start(app);
    if(app->sign == NULL) {
        show_info(app, "Sign over USB", "Could not start. Check the key and USB.");
        return;
    }
    /* The worker corrects this at once if a host is already connected. */
    stage_begin(app, ScreenModeSignStatus, "Sign over USB", "");
    app->staging.icon = &I_Connect_me_62x31;
    stage_text(app, "Connect to a computer");
    show_screen(app);
}

static void action_generate(SshBgApp* app) {
    show_confirm(
        app,
        PendingGenerate,
        "Generate key",
        "Creates a new ed25519 key on this device.");
}

static void action_export(SshBgApp* app) {
    char text[160];
    if(!keystore_card_present()) {
        show_info(app, "Export", "Insert the SD card, then try again.");
        return;
    }
    /* The confirm screen shows the fingerprint the export will carry (README.md, Break-glass export). */
    snprintf(
        text,
        sizeof(text),
        "Writes the encrypted key to the card, once. %s",
        app->fingerprint);
    show_confirm(app, PendingExport, "Break-glass export", text);
}

static void action_retire(SshBgApp* app) {
    show_confirm(
        app,
        PendingRetire,
        "Retire export",
        "Deletes the card export and generates a new key. Remove the old key from authorized_keys.");
}

static void action_about(SshBgApp* app) {
    char text[64];
    const char* name = furi_hal_version_get_name_ptr();
    snprintf(text, sizeof(text), "Device: %s", name ? name : "unknown");
    stage_begin(app, ScreenModeInfo, "SSH break-glass", "Back to menu");
    stage_text(app, "Protocol 1, ed25519");
    stage_text(app, text);
    stage_text(app, app->has_key ? "Key present" : "No key yet");
    show_screen(app);
}

static void menu_callback(void* context, uint32_t index) {
    SshBgApp* app = context;
    if(index >= MENU_MAX) return;
    switch(menu_ids[index]) {
    case ActShowKey:
        action_show_key(app);
        break;
    case ActTypeKey:
        action_type_key(app);
        break;
    case ActSign:
        action_sign(app);
        break;
    case ActExport:
        action_export(app);
        break;
    case ActGenerate:
        action_generate(app);
        break;
    case ActRetire:
        action_retire(app);
        break;
    case ActAbout:
        action_about(app);
        break;
    default:
        break;
    }
}

/* ---- Confirm actions (long OK) ---- */

static void passphrase_done(void* context);

static void run_generate(SshBgApp* app) {
    if(keystore_generate()) {
        refresh_key(app);
        stage_begin(app, ScreenModeInfo, "Key generated", "Back to menu");
        stage_text(app, app->fingerprint);
        stage_text(app, "Record it in the key register.");
        show_screen(app);
    } else {
        show_info(app, "Generate failed", "The seed could not be stored.");
    }
    rebuild_menu(app);
}

static void run_retire(SshBgApp* app) {
    if(!keystore_card_present()) {
        show_info(app, "Retire", "Insert the SD card to delete the export.");
        return;
    }
    if(!keystore_remove_card_export()) {
        show_info(app, "Retire failed", "The card export could not be deleted.");
        return;
    }
    if(!keystore_generate() || !keystore_clear_exported()) {
        show_info(app, "Retire failed", "The new key could not be stored.");
        return;
    }
    refresh_key(app);
    rebuild_menu(app);
    /* Five lines at most (BG_SCREEN_LINES). The fingerprint wraps to three, so the rest must be short. */
    stage_begin(app, ScreenModeInfo, "Retired", "Back to menu");
    stage_text(app, app->fingerprint);
    stage_text(app, "Publish to all nodes.");
    stage_text(app, "Log the incident.");
    show_screen(app);
}

static void run_export(SshBgApp* app) {
    TextInput* ti = app->text_input;
    text_input_reset(ti);
    text_input_set_header_text(ti, "Break-glass passphrase");
    text_input_set_minimum_length(ti, BG_PASS_MIN_LEN);
    text_input_set_result_callback(
        ti, passphrase_done, app, app->passphrase, sizeof(app->passphrase), true);
    switch_view(app, BG_VIEW_TEXT_INPUT);
}

static void run_pending(SshBgApp* app) {
    PendingAction action = app->pending;
    app->pending = PendingNone;
    switch(action) {
    case PendingGenerate:
        run_generate(app);
        break;
    case PendingExport:
        run_export(app);
        break;
    case PendingRetire:
        run_retire(app);
        break;
    default:
        break;
    }
}

/* Called when the passphrase has been entered. Exports, then clears the passphrase. */
static void passphrase_done(void* context) {
    SshBgApp* app = context;
    bool ok = keystore_export(app->passphrase, app->pk, BG_KEY_COMMENT);
    memset(app->passphrase, 0, sizeof(app->passphrase));

    if(ok) {
        /* Five lines at most (BG_SCREEN_LINES). The fingerprint wraps to three, so the rest must be short. */
        stage_begin(app, ScreenModeInfo, "Export written", "Back to menu");
        stage_text(app, "Key and record written.");
        stage_text(app, app->fingerprint);
        stage_text(app, "Log the incident.");
        show_screen(app);
        rebuild_menu(app);
    } else {
        show_info(app, "Export failed", "Nothing was marked exported. Check the card.");
    }
}

/* ---- Typing and signing controls ---- */

static void type_key(SshBgApp* app) {
    char line[160];

    if(!furi_hal_hid_is_connected()) {
        stage_begin(app, ScreenModeTypeKey, "Type public key", "OK retries  hold Back exits");
        app->staging.icon = &I_Connect_me_62x31;
        stage_text(app, "Host not connected.");
        show_screen(app);
        return;
    }
    if(bg_sshkey_line(app->pk, BG_KEY_COMMENT, line, sizeof(line)) != 0) {
        show_info(app, "Type failed", "Key line too long.");
        return;
    }
    {
        /* Typing blocks the GUI thread, so no "typing" screen is shown first. */
        bool ok = hid_type_text(line);
        stage_begin(app, ScreenModeTypeKey, "Type public key", "OK types  hold Back exits");
        if(ok) {
            /* Five lines at most (BG_SCREEN_LINES): the prompt wraps to two, the fingerprint to three. */
            stage_text(app, "Typed. Compare the fingerprint:");
            stage_text(app, app->fingerprint);
        } else {
            stage_text(app, "Typing failed. Try again.");
        }
        show_screen(app);
    }
}

static void restore_usb_after_type(SshBgApp* app) {
    if(app->hid_active) {
        furi_hal_hid_set_state_callback(NULL, NULL);
        furi_hal_hid_kb_release_all();
        furi_hal_usb_set_config(app->saved_usb, NULL);
        app->hid_active = false;
    }
}

static void leave_type(SshBgApp* app) {
    restore_usb_after_type(app);
    go_menu(app);
}

static void leave_sign(SshBgApp* app) {
    SignWorker* worker = app->sign;
    app->sign = NULL;
    sign_worker_stop(worker);
    go_menu(app);
}

/* ---- Screen input: what OK and Back do depends on the mode on screen ---- */

static bool screen_input(InputEvent* event, void* context) {
    SshBgApp* app = context;
    bool is_long;

    if(event->type != InputTypeShort && event->type != InputTypeLong) return false;
    is_long = event->type == InputTypeLong;

    if(event->key == InputKeyOk) {
        switch(app->staging.mode) {
        case ScreenModeConfirm:
            if(is_long) run_pending(app);
            break;
        case ScreenModeTypeKey:
            if(!is_long) type_key(app);
            break;
        case ScreenModeApprove:
            if(!is_long && app->sign) sign_worker_decide(app->sign, true);
            break;
        default:
            break;
        }
        return true;
    }

    if(event->key == InputKeyBack) {
        switch(app->staging.mode) {
        case ScreenModeSignStatus:
            if(is_long && app->sign) leave_sign(app);
            break;
        case ScreenModeTypeKey:
            if(is_long) leave_type(app);
            break;
        case ScreenModeApprove:
            if(!is_long && app->sign) sign_worker_decide(app->sign, false);
            break;
        default:
            go_menu(app);
            break;
        }
        return true;
    }
    return false;
}

/* ---- View dispatcher callbacks ---- */

static bool custom_event_callback(void* context, uint32_t event) {
    SshBgApp* app = context;
    if(event == BG_UI_SHOW_STAGED) {
        /* Signing worker screens appear only while signing mode is active. */
        if(app->sign) {
            furi_check(furi_mutex_acquire(app->post_lock, FuriWaitForever) == FuriStatusOk);
            memcpy(&app->staging, &app->posted, sizeof(app->staging));
            furi_check(furi_mutex_release(app->post_lock) == FuriStatusOk);
            show_screen(app);
        }
        return true;
    }
    if(event == BG_UI_HID_STATE) {
        /* Refresh only the connect screen. The screen after typing does not depend on the host. */
        if(app->hid_active && app->staging.icon != NULL && app->staging.mode == ScreenModeTypeKey) {
            stage_type_status(app);
            show_screen(app);
        }
        return true;
    }
    return false;
}

static bool navigation_callback(void* context) {
    SshBgApp* app = context;
    /* Back from the menu leaves the app. Back from other views returns to the menu. */
    if(app->view == BG_VIEW_MENU) return false;
    go_menu(app);
    return true;
}

/* ---- Entry point ---- */

int32_t ssh_bg_app(void* p) {
    SshBgApp* app;
    Gui* gui;

    UNUSED(p);
    app = malloc(sizeof(SshBgApp));
    if(app == NULL) return -1;
    memset(app, 0, sizeof(SshBgApp));
    app->post_lock = furi_mutex_alloc(FuriMutexTypeNormal);
    if(app->post_lock == NULL) {
        free(app);
        return -1;
    }

    keystore_init();
    refresh_key(app);

    app->views = view_dispatcher_alloc();
    app->menu = submenu_alloc();
    app->screen_view = screen_view_alloc(app, screen_input);
    app->text_input = text_input_alloc();

    view_dispatcher_add_view(app->views, BG_VIEW_MENU, submenu_get_view(app->menu));
    view_dispatcher_add_view(app->views, BG_VIEW_SCREEN, app->screen_view);
    view_dispatcher_add_view(app->views, BG_VIEW_TEXT_INPUT, text_input_get_view(app->text_input));
    view_dispatcher_set_custom_event_callback(app->views, custom_event_callback);
    view_dispatcher_set_navigation_event_callback(app->views, navigation_callback);
    view_dispatcher_set_event_callback_context(app->views, app);

    gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->views, gui, ViewDispatcherTypeFullscreen);

    rebuild_menu(app);
    switch_view(app, BG_VIEW_MENU);
    dolphin_deed(DolphinDeedPluginStart);
    view_dispatcher_run(app->views);

    /* Leaving: end any signing or typing session and restore USB before freeing. */
    if(app->sign) {
        SignWorker* worker = app->sign;
        app->sign = NULL;
        sign_worker_stop(worker);
    }
    restore_usb_after_type(app);

    view_dispatcher_remove_view(app->views, BG_VIEW_MENU);
    view_dispatcher_remove_view(app->views, BG_VIEW_SCREEN);
    view_dispatcher_remove_view(app->views, BG_VIEW_TEXT_INPUT);
    submenu_free(app->menu);
    view_free(app->screen_view);
    text_input_free(app->text_input);
    view_dispatcher_free(app->views);
    furi_record_close(RECORD_GUI);

    memset(app->passphrase, 0, sizeof(app->passphrase));
    memset(app->pk, 0, sizeof(app->pk));
    furi_mutex_free(app->post_lock);
    free(app);
    return 0;
}

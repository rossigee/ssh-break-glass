/*
 * Harness API: how a scenario drives the app and checks what it shows.
 * Implemented in fake_platform.c and fake_gui.c. Used by test_ui.c.
 */
#ifndef FAKE_HARNESS_H
#define FAKE_HARNESS_H

#include <stddef.h>
#include <stdint.h>

#include "fake_sdk.h"

/* The scenario. Defined by the test; run by view_dispatcher_run(). */
void harness_script(void);

/* Setup, set before the app starts. */
void h_init(const char* root_dir);
void h_set_card(bool present);
void h_set_usb_locked(bool locked);
void h_set_host(bool connected);

/* Drive the UI as the user would. */
void h_press(InputKey key, InputType type);
void h_pick(const char* label);   /* move to a menu item by label, then short OK */
void h_text(const char* text);    /* type into the open text input */
void h_text_clear(void);          /* clear the text input (Back in the input field, held) */
void h_wait_event(void);          /* block until the app posts a UI event, then handle it */
void h_wait_queued(size_t n);     /* block until n UI events are queued, without handling them */
void h_drain(void);               /* handle pending UI events now */

/* What is on screen. */
bool h_menu_has(const char* label);
bool h_in_text_input(void);
bool h_in_screen(void);
void* h_screen_model(void);       /* ScreenText* when h_in_screen() */
bool h_screen_contains(const char* text);
void h_render(void);              /* print the current view as the device would lay it out */
bool h_exited(void);              /* the app left through the menu's Back */

/* USB and HID, as the host sees them. */
FuriHalUsbInterface* h_usb(void);
const char* h_typed(void);        /* keys typed since the last h_typed_reset() */
void h_typed_reset(void);

/* Serial (CDC). */
void h_serial_push(const uint8_t* data, size_t len);
void h_serial_connect(void);
void h_serial_disconnect(void);
size_t h_serial_wait(size_t min_bytes);  /* block until >= min_bytes are unread; returns unread count */
size_t h_serial_unread(void);
size_t h_serial_peek(uint8_t* out, size_t cap);
void h_serial_consume(size_t n);

/* Notifications (LED, vibration, backlight): what the app asked for since the last clear. */
void h_notes_clear(void);
bool h_notes_has(const NotificationSequence* sequence);

/* Checks. A failed check prints FAIL and makes the run exit non-zero. */
void h_check(bool ok, const char* what);
int h_failures(void);

/* Harness error (a timeout or an unmodelled call): prints the message and exits with 2. */
void h_fatal(const char* msg);

#endif /* FAKE_HARNESS_H */

#include "hid_type.h"

#include <furi.h>
#include <furi_hal_usb_hid.h>

#include <string.h>

/* Pause between key reports so the host registers each key. */
#define HID_KEY_PACING_MS 5

static const uint16_t letter_keys[26] = {
    HID_KEYBOARD_A, HID_KEYBOARD_B, HID_KEYBOARD_C, HID_KEYBOARD_D, HID_KEYBOARD_E,
    HID_KEYBOARD_F, HID_KEYBOARD_G, HID_KEYBOARD_H, HID_KEYBOARD_I, HID_KEYBOARD_J,
    HID_KEYBOARD_K, HID_KEYBOARD_L, HID_KEYBOARD_M, HID_KEYBOARD_N, HID_KEYBOARD_O,
    HID_KEYBOARD_P, HID_KEYBOARD_Q, HID_KEYBOARD_R, HID_KEYBOARD_S, HID_KEYBOARD_T,
    HID_KEYBOARD_U, HID_KEYBOARD_V, HID_KEYBOARD_W, HID_KEYBOARD_X, HID_KEYBOARD_Y,
    HID_KEYBOARD_Z,
};

static const uint16_t digit_keys[10] = {
    HID_KEYBOARD_0, HID_KEYBOARD_1, HID_KEYBOARD_2, HID_KEYBOARD_3, HID_KEYBOARD_4,
    HID_KEYBOARD_5, HID_KEYBOARD_6, HID_KEYBOARD_7, HID_KEYBOARD_8, HID_KEYBOARD_9,
};

/* Maps one character to a key report value (key code with modifier bits). */
static bool key_for_char(char c, uint16_t* key) {
    if(c >= 'a' && c <= 'z') {
        *key = letter_keys[c - 'a'];
    } else if(c >= 'A' && c <= 'Z') {
        *key = letter_keys[c - 'A'] | KEY_MOD_LEFT_SHIFT;
    } else if(c >= '0' && c <= '9') {
        *key = digit_keys[c - '0'];
    } else {
        switch(c) {
        case ' ':
            *key = HID_KEYBOARD_SPACEBAR;
            break;
        case '+':
            *key = HID_KEYBOARD_EQUAL_SIGN | KEY_MOD_LEFT_SHIFT;
            break;
        case '/':
            *key = HID_KEYBOARD_SLASH;
            break;
        case '=':
            *key = HID_KEYBOARD_EQUAL_SIGN;
            break;
        case '-':
            *key = HID_KEYBOARD_MINUS;
            break;
        case '_':
            *key = HID_KEYBOARD_MINUS | KEY_MOD_LEFT_SHIFT;
            break;
        case '.':
            *key = HID_KEYBOARD_DOT;
            break;
        case '@':
            *key = HID_KEYBOARD_2 | KEY_MOD_LEFT_SHIFT;
            break;
        case '\n':
            *key = HID_KEYBOARD_RETURN;
            break;
        default:
            return false;
        }
    }
    return true;
}

static bool press_release(uint16_t key) {
    bool ok = furi_hal_hid_kb_press(key);
    furi_delay_ms(HID_KEY_PACING_MS);
    ok = furi_hal_hid_kb_release(key) && ok;
    furi_delay_ms(HID_KEY_PACING_MS);
    return ok;
}

bool hid_type_text(const char* text) {
    size_t i;
    bool ok = true;
    for(i = 0; text[i] != '\0'; i++) {
        uint16_t key;
        if(!key_for_char(text[i], &key)) {
            furi_hal_hid_kb_release_all();
            return false;
        }
        ok = press_release(key) && ok;
    }
    ok = press_release(HID_KEYBOARD_RETURN) && ok;
    furi_hal_hid_kb_release_all();
    return ok;
}

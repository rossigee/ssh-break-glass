/*
 * Types text into the host as a USB keyboard (HID). Assumes a US keyboard layout on the host.
 */
#ifndef SSH_BG_HID_TYPE_H
#define SSH_BG_HID_TYPE_H

#include <stdbool.h>

/*
 * Types each character of text, then a newline. Returns false if a character
 * has no key mapping or the host stops accepting key reports.
 */
bool hid_type_text(const char* text);

#endif /* SSH_BG_HID_TYPE_H */

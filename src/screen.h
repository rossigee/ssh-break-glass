/*
 * Custom text screen used for key display, approval, confirmations and status.
 */
#ifndef SSH_BG_SCREEN_H
#define SSH_BG_SCREEN_H

#include <gui/view.h>
#include <stddef.h>

#include "ssh_bg.h"

/* Allocates the screen view and wires its input callback. */
View* screen_view_alloc(SshBgApp* app, ViewInputCallback input);

/* Copies app->staging into the view model. Call only from the GUI thread. */
void screen_flush(SshBgApp* app);

/*
 * Splits text into lines of at most line_len characters, starting at lines[*count].
 * Stops when the array is full. Returns the number of lines added.
 */
size_t screen_wrap(const char* text, char lines[][BG_SCREEN_LINE_LEN], size_t max_lines,
                   size_t* count, size_t line_len);

#endif /* SSH_BG_SCREEN_H */

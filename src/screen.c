#include "screen.h"

#include <gui/canvas.h>
#include <gui/view.h>

#include <string.h>

static void screen_draw(Canvas* canvas, void* model) {
    const ScreenText* t = model;
    size_t i;

    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 0, 9, t->title);

    canvas_set_font(canvas, FontSecondary);
    for(i = 0; i < t->count && i < BG_SCREEN_LINES; i++) {
        canvas_draw_str(canvas, 0, 19 + i * 9, t->lines[i]);
    }
    canvas_draw_str(canvas, 0, 63, t->hint);
}

View* screen_view_alloc(SshBgApp* app, ViewInputCallback input) {
    View* view = view_alloc();
    view_allocate_model(view, ViewModelTypeLockFree, sizeof(ScreenText));
    view_set_draw_callback(view, screen_draw);
    view_set_input_callback(view, input);
    view_set_context(view, app);
    return view;
}

void screen_flush(SshBgApp* app) {
    with_view_model(
        app->screen_view,
        ScreenText * model,
        { memcpy(model, &app->staging, sizeof(ScreenText)); },
        true);
}

size_t screen_wrap(const char* text, char lines[][BG_SCREEN_LINE_LEN], size_t max_lines,
                   size_t* count, size_t line_len) {
    size_t added = 0;
    size_t len = strlen(text);
    size_t off = 0;

    if(line_len >= BG_SCREEN_LINE_LEN) line_len = BG_SCREEN_LINE_LEN - 1;
    while(off < len && *count < max_lines) {
        size_t chunk = len - off < line_len ? len - off : line_len;
        memcpy(lines[*count], text + off, chunk);
        lines[*count][chunk] = '\0';
        (*count)++;
        added++;
        off += chunk;
    }
    return added;
}

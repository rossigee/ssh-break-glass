#define _GNU_SOURCE
/*
 * Host model of the Flipper GUI for the UI harness: views, the submenu, the
 * text input, the view dispatcher and its event queue, and the input routing
 * that the device does (short and long presses reach the focused view, and an
 * unhandled Back goes to the navigation callback).
 *
 * The render is a text dump of what each view draws, with the device's
 * coordinates, so the layout can be read from the test output.
 */
#include "fake_sdk.h"
#include "fake_harness.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define GUARD_MS 10000
#define MAX_ITEMS 16
#define MAX_VIEWS 8
#define MAX_EVENTS 64
#define MAX_CANVAS_OPS 32

enum { KIND_NONE, KIND_SUBMENU, KIND_TEXT };

struct View {
    int kind;
    ViewDrawCallback draw;
    ViewInputCallback input;
    void* context;
    void* model;
    void* owner;
};

struct Canvas {
    size_t n;
    struct {
        int32_t x;
        int32_t y;
        Font font;
        char text[64];
    } ops[MAX_CANVAS_OPS];
    Font font;
};

struct Submenu {
    char header[64];
    struct {
        char label[48];
        SubmenuItemCallback cb;
        void* ctx;
        uint32_t index;
    } items[MAX_ITEMS];
    size_t count;
    size_t selected;
    View* view;
};

struct TextInput {
    char header[64];
    size_t min_len;
    char* buf;
    size_t buf_size;
    TextInputCallback cb;
    void* ctx;
    char typed[64];
    size_t typed_len;
    View* view;
};

struct ViewDispatcher {
    struct {
        uint32_t id;
        View* view;
    } views[MAX_VIEWS];
    size_t n;
    uint32_t current;
    bool has_current;
    ViewDispatcherCustomEventCallback custom_cb;
    ViewDispatcherNavigationEventCallback nav_cb;
    void* ctx;
};

struct Gui {
    int unused;
};

static ViewDispatcher* g_vd = NULL;
static Submenu* g_menu = NULL;
static bool g_exited = false;

static pthread_mutex_t g_ev_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_ev_cv;
static bool g_ev_cv_init = false;
static uint32_t g_ev[MAX_EVENTS];
static size_t g_ev_n = 0;

/* ---- canvas ---- */

void canvas_clear(Canvas* canvas) {
    canvas->n = 0;
}

void canvas_set_font(Canvas* canvas, Font font) {
    canvas->font = font;
}

void canvas_draw_str(Canvas* canvas, int32_t x, int32_t y, const char* str) {
    if(canvas->n >= MAX_CANVAS_OPS) return;
    canvas->ops[canvas->n].x = x;
    canvas->ops[canvas->n].y = y;
    canvas->ops[canvas->n].font = canvas->font;
    snprintf(canvas->ops[canvas->n].text, sizeof(canvas->ops[canvas->n].text), "%s", str);
    canvas->n++;
}

/* Alignment is not modelled: the text is drawn at x, y, as the app asks. See README (UI harness). */
void canvas_draw_str_aligned(
    Canvas* canvas,
    int32_t x,
    int32_t y,
    Align horizontal,
    Align vertical,
    const char* str) {
    UNUSED(horizontal);
    UNUSED(vertical);
    canvas_draw_str(canvas, x, y, str);
}

/* Icons are drawn as their name, so a test can see which one the screen shows. */
void canvas_draw_icon(Canvas* canvas, int32_t x, int32_t y, const Icon* icon) {
    if(canvas->n >= MAX_CANVAS_OPS) return;
    canvas->ops[canvas->n].x = x;
    canvas->ops[canvas->n].y = y;
    canvas->ops[canvas->n].font = canvas->font;
    snprintf(canvas->ops[canvas->n].text, sizeof(canvas->ops[canvas->n].text), "[icon %s]", icon->name);
    canvas->n++;
}

/* The bundle of icons the app uses (ssh_break_glass_icons.h). */
const Icon I_Connect_me_62x31 = {"Connect_me_62x31"};
const Icon I_Connected_62x31 = {"Connected_62x31"};
const Icon I_Auth_62x31 = {"Auth_62x31"};
const Icon I_Error_62x31 = {"Error_62x31"};

/* ---- views ---- */

View* view_alloc(void) {
    View* v = calloc(1, sizeof(View));
    if(v == NULL) h_fatal("out of memory");
    return v;
}

void view_free(View* view) {
    free(view->model);
    free(view);
}

void view_allocate_model(View* view, ViewModelType type, size_t size) {
    UNUSED(type);
    view->model = calloc(1, size);
    if(view->model == NULL) h_fatal("out of memory");
}

void view_set_draw_callback(View* view, ViewDrawCallback callback) {
    view->draw = callback;
}

void view_set_input_callback(View* view, ViewInputCallback callback) {
    view->input = callback;
}

void view_set_context(View* view, void* context) {
    view->context = context;
}

void* view_get_model(View* view) {
    return view->model;
}

/* ---- submenu ---- */

Submenu* submenu_alloc(void) {
    Submenu* sm = calloc(1, sizeof(Submenu));
    if(sm == NULL) h_fatal("out of memory");
    sm->view = view_alloc();
    sm->view->kind = KIND_SUBMENU;
    sm->view->owner = sm;
    g_menu = sm;
    return sm;
}

void submenu_free(Submenu* submenu) {
    if(g_menu == submenu) g_menu = NULL;
    view_free(submenu->view);
    free(submenu);
}

View* submenu_get_view(Submenu* submenu) {
    return submenu->view;
}

void submenu_add_item(
    Submenu* submenu,
    const char* label,
    uint32_t index,
    SubmenuItemCallback callback,
    void* callback_context) {
    size_t i = submenu->count;
    if(i >= MAX_ITEMS) h_fatal("submenu full");
    snprintf(submenu->items[i].label, sizeof(submenu->items[i].label), "%s", label);
    submenu->items[i].cb = callback;
    submenu->items[i].ctx = callback_context;
    submenu->items[i].index = index;
    submenu->count++;
}

void submenu_reset(Submenu* submenu) {
    submenu->count = 0;
    submenu->selected = 0;
}

void submenu_set_header(Submenu* submenu, const char* header) {
    snprintf(submenu->header, sizeof(submenu->header), "%s", header);
}

/* ---- text input ---- */

TextInput* text_input_alloc(void) {
    TextInput* ti = calloc(1, sizeof(TextInput));
    if(ti == NULL) h_fatal("out of memory");
    ti->view = view_alloc();
    ti->view->kind = KIND_TEXT;
    ti->view->owner = ti;
    return ti;
}

void text_input_free(TextInput* text_input) {
    view_free(text_input->view);
    free(text_input);
}

void text_input_reset(TextInput* text_input) {
    text_input->typed_len = 0;
    text_input->typed[0] = '\0';
}

View* text_input_get_view(TextInput* text_input) {
    return text_input->view;
}

void text_input_set_header_text(TextInput* text_input, const char* text) {
    snprintf(text_input->header, sizeof(text_input->header), "%s", text);
}

void text_input_set_minimum_length(TextInput* text_input, size_t minimum_length) {
    text_input->min_len = minimum_length;
}

void text_input_set_result_callback(
    TextInput* text_input,
    TextInputCallback callback,
    void* callback_context,
    char* text_buffer,
    size_t text_buffer_size,
    bool clear_default_text) {
    text_input->cb = callback;
    text_input->ctx = callback_context;
    text_input->buf = text_buffer;
    text_input->buf_size = text_buffer_size;
    if(clear_default_text) text_input_reset(text_input);
}

/* ---- view dispatcher and event queue ---- */

static void ev_init(void) {
    if(!g_ev_cv_init) {
        pthread_condattr_t attr;
        pthread_condattr_init(&attr);
        pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
        pthread_cond_init(&g_ev_cv, &attr);
        pthread_condattr_destroy(&attr);
        g_ev_cv_init = true;
    }
}

ViewDispatcher* view_dispatcher_alloc(void) {
    ViewDispatcher* vd = calloc(1, sizeof(ViewDispatcher));
    if(vd == NULL) h_fatal("out of memory");
    return vd;
}

void view_dispatcher_free(ViewDispatcher* vd) {
    if(g_vd == vd) g_vd = NULL;
    free(vd);
}

void view_dispatcher_add_view(ViewDispatcher* vd, uint32_t view_id, View* view) {
    if(vd->n >= MAX_VIEWS) h_fatal("too many views");
    vd->views[vd->n].id = view_id;
    vd->views[vd->n].view = view;
    vd->n++;
}

void view_dispatcher_remove_view(ViewDispatcher* vd, uint32_t view_id) {
    size_t i;
    for(i = 0; i < vd->n; i++) {
        if(vd->views[i].id == view_id) {
            vd->views[i] = vd->views[vd->n - 1];
            vd->n--;
            return;
        }
    }
}

void view_dispatcher_switch_to_view(ViewDispatcher* vd, uint32_t view_id) {
    vd->current = view_id;
    vd->has_current = true;
}

void view_dispatcher_send_custom_event(ViewDispatcher* vd, uint32_t event) {
    UNUSED(vd);
    pthread_mutex_lock(&g_ev_mu);
    ev_init();
    if(g_ev_n >= MAX_EVENTS) h_fatal("UI event queue full");
    g_ev[g_ev_n++] = event;
    pthread_cond_broadcast(&g_ev_cv);
    pthread_mutex_unlock(&g_ev_mu);
}

void view_dispatcher_set_custom_event_callback(
    ViewDispatcher* vd,
    ViewDispatcherCustomEventCallback callback) {
    vd->custom_cb = callback;
}

void view_dispatcher_set_navigation_event_callback(
    ViewDispatcher* vd,
    ViewDispatcherNavigationEventCallback callback) {
    vd->nav_cb = callback;
}

void view_dispatcher_set_event_callback_context(ViewDispatcher* vd, void* context) {
    vd->ctx = context;
}

void view_dispatcher_attach_to_gui(ViewDispatcher* vd, Gui* gui, ViewDispatcherType type) {
    UNUSED(vd);
    UNUSED(gui);
    UNUSED(type);
}

/* The app's own loop runs here. The scenario is the user, so it runs as the loop body. */
void view_dispatcher_run(ViewDispatcher* vd) {
    g_vd = vd;
    g_exited = false;
    harness_script();
}

/* ---- harness: the current view and the input routing ---- */

static View* current_view(void) {
    size_t i;
    if(g_vd == NULL || !g_vd->has_current) return NULL;
    for(i = 0; i < g_vd->n; i++) {
        if(g_vd->views[i].id == g_vd->current) return g_vd->views[i].view;
    }
    return NULL;
}

static void go_back_navigation(void) {
    if(g_vd->nav_cb && !g_vd->nav_cb(g_vd->ctx)) g_exited = true;
}

/* Runs the custom events the app has posted, on this (the GUI) thread. */
void h_drain(void) {
    for(;;) {
        uint32_t ev;
        pthread_mutex_lock(&g_ev_mu);
        if(g_ev_n == 0) {
            pthread_mutex_unlock(&g_ev_mu);
            break;
        }
        ev = g_ev[0];
        memmove(g_ev, g_ev + 1, (g_ev_n - 1) * sizeof(uint32_t));
        g_ev_n--;
        pthread_mutex_unlock(&g_ev_mu);
        if(g_vd && g_vd->custom_cb) g_vd->custom_cb(g_vd->ctx, ev);
    }
}

/* Waits until at least n events are queued, without handling them. */
void h_wait_queued(size_t n) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += GUARD_MS / 1000;

    pthread_mutex_lock(&g_ev_mu);
    ev_init();
    while(g_ev_n < n) {
        if(pthread_cond_timedwait(&g_ev_cv, &g_ev_mu, &ts) == ETIMEDOUT) {
            pthread_mutex_unlock(&g_ev_mu);
            h_fatal("timed out waiting for queued UI events");
        }
    }
    pthread_mutex_unlock(&g_ev_mu);
}

void h_wait_event(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += GUARD_MS / 1000;

    pthread_mutex_lock(&g_ev_mu);
    ev_init();
    while(g_ev_n == 0) {
        if(pthread_cond_timedwait(&g_ev_cv, &g_ev_mu, &ts) == ETIMEDOUT) {
            pthread_mutex_unlock(&g_ev_mu);
            h_fatal("timed out waiting for a UI event");
        }
    }
    pthread_mutex_unlock(&g_ev_mu);
    h_drain();
}

void h_press(InputKey key, InputType type) {
    View* v;
    InputEvent ev;

    if(g_exited) {
        printf("     (app has exited; input ignored)\n");
        return;
    }
    v = current_view();
    if(v == NULL) h_fatal("no current view");
    ev.key = key;
    ev.type = type;

    if(v->kind == KIND_SUBMENU) {
        Submenu* sm = v->owner;
        if(type != InputTypeShort) return;
        if(key == InputKeyUp && sm->count) {
            sm->selected = (sm->selected + sm->count - 1) % sm->count;
        } else if(key == InputKeyDown && sm->count) {
            sm->selected = (sm->selected + 1) % sm->count;
        } else if(key == InputKeyOk && sm->count) {
            sm->items[sm->selected].cb(sm->items[sm->selected].ctx, sm->items[sm->selected].index);
        } else if(key == InputKeyBack) {
            go_back_navigation();
        }
    } else if(v->kind == KIND_TEXT) {
        TextInput* ti = v->owner;
        if(type != InputTypeShort) return;
        if(key == InputKeyOk) {
            if(ti->typed_len < ti->min_len) {
                printf("     (text input: OK ignored, %zu of %zu characters)\n", ti->typed_len, ti->min_len);
            } else if(ti->cb) {
                size_t n = ti->typed_len < ti->buf_size - 1 ? ti->typed_len : ti->buf_size - 1;
                memcpy(ti->buf, ti->typed, n);
                ti->buf[n] = '\0';
                ti->cb(ti->ctx);
            }
        } else if(key == InputKeyBack) {
            go_back_navigation();
        }
    } else {
        bool handled = v->input ? v->input(&ev, v->context) : false;
        if(!handled && key == InputKeyBack && type == InputTypeShort) go_back_navigation();
    }
    h_drain();
}

void h_pick(const char* label) {
    size_t i;
    View* v = current_view();
    if(v == NULL || v->kind != KIND_SUBMENU) h_fatal("h_pick outside the menu");
    for(i = 0; i < g_menu->count; i++) {
        if(strcmp(g_menu->items[i].label, label) == 0) {
            g_menu->selected = i;
            printf("> %s\n", label);
            h_press(InputKeyOk, InputTypeShort);
            return;
        }
    }
    printf("FAIL menu has no item \"%s\"\n", label);
    h_check(false, "menu item present");
}

void h_text(const char* text) {
    View* v = current_view();
    TextInput* ti;
    size_t n;
    if(v == NULL || v->kind != KIND_TEXT) h_fatal("h_text outside the text input");
    ti = v->owner;
    for(n = 0; text[n] != '\0' && ti->typed_len < sizeof(ti->typed) - 1; n++) {
        ti->typed[ti->typed_len++] = text[n];
    }
    ti->typed[ti->typed_len] = '\0';
}

void h_text_clear(void) {
    View* v = current_view();
    if(v && v->kind == KIND_TEXT) text_input_reset(v->owner);
}

bool h_menu_has(const char* label) {
    size_t i;
    if(g_menu == NULL) return false;
    for(i = 0; i < g_menu->count; i++) {
        if(strcmp(g_menu->items[i].label, label) == 0) return true;
    }
    return false;
}

bool h_in_text_input(void) {
    View* v = current_view();
    return v && v->kind == KIND_TEXT;
}

bool h_in_screen(void) {
    View* v = current_view();
    return v && v->kind == KIND_NONE && v->input != NULL;
}

void* h_screen_model(void) {
    View* v = current_view();
    return v ? v->model : NULL;
}

bool h_exited(void) {
    return g_exited;
}

/* Draws the current screen into a canvas, exactly as the view's draw callback does. */
static bool draw_current_screen(Canvas* canvas) {
    View* v = current_view();
    if(v == NULL || v->kind != KIND_NONE || v->draw == NULL) return false;
    canvas_clear(canvas);
    v->draw(canvas, v->model);
    return true;
}

/* True if the text appears on the screen. Line wraps are removed first, since the app wraps long text at 23 characters. */
bool h_screen_contains(const char* text) {
    Canvas canvas;
    char joined[512] = {0};
    size_t i;
    if(!draw_current_screen(&canvas)) return false;
    for(i = 0; i < canvas.n; i++) {
        strncat(joined, canvas.ops[i].text, sizeof(joined) - strlen(joined) - 1);
    }
    return strstr(joined, text) != NULL;
}

void h_render(void) {
    View* v = current_view();
    size_t i;

    if(v == NULL) {
        printf("  (no view)\n");
        return;
    }
    if(v->kind == KIND_SUBMENU) {
        Submenu* sm = v->owner;
        printf("  [menu] %s\n", sm->header);
        for(i = 0; i < sm->count; i++) {
            printf("    %s %s\n", i == sm->selected ? ">" : " ", sm->items[i].label);
        }
        return;
    }
    if(v->kind == KIND_TEXT) {
        TextInput* ti = v->owner;
        printf("  [text input] %s  (min %zu characters)\n", ti->header, ti->min_len);
        printf("    typed: %zu characters\n", ti->typed_len);
        return;
    }
    {
        Canvas canvas;
        draw_current_screen(&canvas);
        printf("  [screen 128x64]\n");
        for(i = 0; i < canvas.n; i++) {
            printf(
                "    y=%-2d %-9s |%s\n",
                (int)canvas.ops[i].y,
                canvas.ops[i].font == FontPrimary ? "primary" : "secondary",
                canvas.ops[i].text);
        }
    }
}

/*
 * Host stand-in for the Flipper Zero SDK (firmware 1.5.1) APIs used by src/.
 *
 * Signatures and constant values are copied from the SDK headers, so the app
 * compiles against the same declarations it sees on the device. The behaviour
 * behind them is a host model (see fake_platform.c and fake_gui.c), not the
 * firmware. Anything the model does differently is listed in the UI harness
 * section of README.md.
 *
 * Each SDK header name used by the app is provided by run.sh as a one-line
 * include of this file, so this is the only declaration file.
 */
#ifndef FAKE_SDK_H
#define FAKE_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define UNUSED(x) (void)(x)

/* ---- furi ---- */

typedef void* FuriThreadId;
typedef struct FuriThread FuriThread;
typedef int32_t (*FuriThreadCallback)(void* context);

#define FuriWaitForever 0xFFFFFFFFU
#define FuriFlagWaitAny 0x00000000U
#define FuriFlagNoClear 0x00000002U
#define FuriFlagError 0x80000000U
#define FuriFlagErrorTimeout 0xFFFFFFFEU

FuriThread* furi_thread_alloc_ex(const char* name, uint32_t stack, FuriThreadCallback cb, void* ctx);
void furi_thread_free(FuriThread* thread);
void furi_thread_start(FuriThread* thread);
bool furi_thread_join(FuriThread* thread);
FuriThreadId furi_thread_get_id(FuriThread* thread);
uint32_t furi_thread_flags_set(FuriThreadId id, uint32_t flags);
uint32_t furi_thread_flags_clear(uint32_t flags);
uint32_t furi_thread_flags_wait(uint32_t flags, uint32_t options, uint32_t timeout);
uint32_t furi_get_tick(void);
void furi_delay_ms(uint32_t ms);
void* furi_record_open(const char* record);
void furi_record_close(const char* record);

typedef enum {
    FuriStatusOk = 0,
    FuriStatusError = -1,
} FuriStatus;

typedef struct FuriMutex FuriMutex;
typedef enum {
    FuriMutexTypeNormal,
} FuriMutexType;

FuriMutex* furi_mutex_alloc(FuriMutexType type);
void furi_mutex_free(FuriMutex* mutex);
FuriStatus furi_mutex_acquire(FuriMutex* mutex, uint32_t timeout);
FuriStatus furi_mutex_release(FuriMutex* mutex);

void furi_check_failed(const char* expr);
#define furi_check(expr)                  \
    do {                                  \
        if(!(expr)) furi_check_failed(#expr); \
    } while(0)

#define RECORD_GUI "gui"

/* ---- furi_hal: USB, CDC, HID ---- */

typedef struct FuriHalUsbInterface {
    const char* name;
} FuriHalUsbInterface;

extern FuriHalUsbInterface usb_cdc_single;
extern FuriHalUsbInterface usb_cdc_dual;
extern FuriHalUsbInterface usb_hid;
extern FuriHalUsbInterface usb_hid_u2f;

bool furi_hal_usb_set_config(FuriHalUsbInterface* new_if, void* ctx);
FuriHalUsbInterface* furi_hal_usb_get_config(void);

struct usb_cdc_line_coding;

typedef enum {
    CdcStateDisconnected,
    CdcStateConnected,
} CdcState;

typedef enum {
    CdcCtrlLineDTR = (1 << 0),
    CdcCtrlLineRTS = (1 << 1),
} CdcCtrlLine;

typedef struct {
    void (*tx_ep_callback)(void* context);
    void (*rx_ep_callback)(void* context);
    void (*state_callback)(void* context, CdcState state);
    void (*ctrl_line_callback)(void* context, CdcCtrlLine ctrl_lines);
    void (*config_callback)(void* context, struct usb_cdc_line_coding* config);
} CdcCallbacks;

void furi_hal_cdc_set_callbacks(uint8_t if_num, CdcCallbacks* cb, void* context);
void furi_hal_cdc_send(uint8_t if_num, uint8_t* buf, uint16_t len);
int32_t furi_hal_cdc_receive(uint8_t if_num, uint8_t* buf, uint16_t max_len);

/* USB HID keycodes, from the USB HID usage tables (hid_usage_keyboard.h in the SDK). */
enum {
    HID_KEYBOARD_A = 0x04, HID_KEYBOARD_B, HID_KEYBOARD_C, HID_KEYBOARD_D, HID_KEYBOARD_E,
    HID_KEYBOARD_F, HID_KEYBOARD_G, HID_KEYBOARD_H, HID_KEYBOARD_I, HID_KEYBOARD_J,
    HID_KEYBOARD_K, HID_KEYBOARD_L, HID_KEYBOARD_M, HID_KEYBOARD_N, HID_KEYBOARD_O,
    HID_KEYBOARD_P, HID_KEYBOARD_Q, HID_KEYBOARD_R, HID_KEYBOARD_S, HID_KEYBOARD_T,
    HID_KEYBOARD_U, HID_KEYBOARD_V, HID_KEYBOARD_W, HID_KEYBOARD_X, HID_KEYBOARD_Y,
    HID_KEYBOARD_Z,
    HID_KEYBOARD_1 = 0x1E, HID_KEYBOARD_2, HID_KEYBOARD_3, HID_KEYBOARD_4, HID_KEYBOARD_5,
    HID_KEYBOARD_6, HID_KEYBOARD_7, HID_KEYBOARD_8, HID_KEYBOARD_9, HID_KEYBOARD_0,
    HID_KEYBOARD_RETURN = 0x28,
    HID_KEYBOARD_SPACEBAR = 0x2C,
    HID_KEYBOARD_MINUS = 0x2D,
    HID_KEYBOARD_EQUAL_SIGN = 0x2E,
    HID_KEYBOARD_DOT = 0x37,
    HID_KEYBOARD_SLASH = 0x38,
};

/* Modifier bits sit above the 8-bit keycode, as in the SDK. */
enum HidKeyboardMods {
    KEY_MOD_LEFT_CTRL = (1 << 8),
    KEY_MOD_LEFT_SHIFT = (1 << 9),
};

bool furi_hal_hid_is_connected(void);
bool furi_hal_hid_kb_press(uint16_t button);
bool furi_hal_hid_kb_release(uint16_t button);
bool furi_hal_hid_kb_release_all(void);

typedef void (*HidStateCallback)(bool state, void* context);
void furi_hal_hid_set_state_callback(HidStateCallback cb, void* ctx);

/* ---- furi_hal: random, RTC, version ---- */

void furi_hal_random_fill_buf(uint8_t* buf, uint32_t len);

typedef struct DateTime {
    uint8_t hour;
    uint8_t minute;
    uint8_t second;
    uint8_t day;
    uint8_t month;
    uint16_t year;
    uint8_t weekday;
} DateTime;

void furi_hal_rtc_get_datetime(DateTime* datetime);
const char* furi_hal_version_get_name_ptr(void);

/* ---- storage ---- */

#define STORAGE_INT_PATH_PREFIX "/int"
#define STORAGE_EXT_PATH_PREFIX "/ext"
#define INT_PATH(path) STORAGE_INT_PATH_PREFIX "/" path
#define EXT_PATH(path) STORAGE_EXT_PATH_PREFIX "/" path
#define RECORD_STORAGE "storage"

typedef enum {
    FSE_OK,
    FSE_NOT_READY,
    FSE_EXIST,
    FSE_NOT_EXIST,
    FSE_INTERNAL,
} FS_Error;

typedef enum {
    FSAM_READ,
    FSAM_WRITE,
} FS_AccessMode;

typedef enum {
    FSOM_OPEN_EXISTING,
    FSOM_CREATE_ALWAYS,
} FS_OpenMode;

typedef struct Storage Storage;
typedef struct File File;

File* storage_file_alloc(Storage* storage);
void storage_file_free(File* file);
bool storage_file_open(File* file, const char* path, FS_AccessMode access, FS_OpenMode mode);
bool storage_file_close(File* file);
size_t storage_file_read(File* file, void* buff, size_t bytes_to_read);
size_t storage_file_write(File* file, const void* buff, size_t bytes_to_write);
bool storage_file_exists(Storage* storage, const char* path);
FS_Error storage_common_mkdir(Storage* storage, const char* path);
FS_Error storage_common_remove(Storage* storage, const char* path);
FS_Error storage_sd_status(Storage* storage);

/* ---- mbedtls (AES-256-CTR subset used by the export) ---- */

typedef struct {
    void* ctx;
    unsigned char key[32];
} mbedtls_aes_context;

void mbedtls_aes_init(mbedtls_aes_context* ctx);
void mbedtls_aes_free(mbedtls_aes_context* ctx);
int mbedtls_aes_setkey_enc(mbedtls_aes_context* ctx, const unsigned char* key, unsigned int keybits);
int mbedtls_aes_crypt_ctr(mbedtls_aes_context* ctx, size_t length, size_t* nc_off,
                          unsigned char nonce_counter[16], unsigned char stream_block[16],
                          const unsigned char* input, unsigned char* output);

/* ---- gui: canvas, views, input ---- */

typedef struct Gui Gui;
typedef struct View View;
typedef struct Canvas Canvas;

typedef enum {
    FontPrimary,
    FontSecondary,
} Font;

typedef enum {
    InputKeyUp,
    InputKeyDown,
    InputKeyRight,
    InputKeyLeft,
    InputKeyOk,
    InputKeyBack,
} InputKey;

typedef enum {
    InputTypePress,
    InputTypeRelease,
    InputTypeShort,
    InputTypeLong,
    InputTypeRepeat,
} InputType;

typedef struct {
    InputKey key;
    InputType type;
} InputEvent;

typedef void (*ViewDrawCallback)(Canvas* canvas, void* model);
typedef bool (*ViewInputCallback)(InputEvent* event, void* context);

typedef enum {
    ViewModelTypeNone,
    ViewModelTypeLockFree,
    ViewModelTypeLocking,
} ViewModelType;

void canvas_clear(Canvas* canvas);
void canvas_set_font(Canvas* canvas, Font font);
void canvas_draw_str(Canvas* canvas, int32_t x, int32_t y, const char* str);

typedef enum {
    AlignLeft,
    AlignRight,
    AlignTop,
    AlignBottom,
    AlignCenter,
} Align;

void canvas_draw_str_aligned(
    Canvas* canvas,
    int32_t x,
    int32_t y,
    Align horizontal,
    Align vertical,
    const char* str);

/* The device's Icon is opaque. The harness keeps its name, so the render can print it. */
typedef struct Icon {
    const char* name;
} Icon;
void canvas_draw_icon(Canvas* canvas, int32_t x, int32_t y, const Icon* icon);

View* view_alloc(void);
void view_free(View* view);
void view_allocate_model(View* view, ViewModelType type, size_t size);
void view_set_draw_callback(View* view, ViewDrawCallback callback);
void view_set_input_callback(View* view, ViewInputCallback callback);
void view_set_context(View* view, void* context);
void* view_get_model(View* view);

/* Same form as the SDK macro: "type" may be a declaration such as "ScreenText * model". */
#define with_view_model(view, type, code, update) \
    do {                                          \
        type = view_get_model(view);              \
        code;                                     \
        (void)(update);                           \
    } while(0)

/* ---- gui modules ---- */

typedef struct Submenu Submenu;
typedef void (*SubmenuItemCallback)(void* context, uint32_t index);

Submenu* submenu_alloc(void);
void submenu_free(Submenu* submenu);
View* submenu_get_view(Submenu* submenu);
void submenu_add_item(
    Submenu* submenu,
    const char* label,
    uint32_t index,
    SubmenuItemCallback callback,
    void* callback_context);
void submenu_reset(Submenu* submenu);
void submenu_set_header(Submenu* submenu, const char* header);

typedef struct TextInput TextInput;
typedef void (*TextInputCallback)(void* context);

TextInput* text_input_alloc(void);
void text_input_free(TextInput* text_input);
void text_input_reset(TextInput* text_input);
View* text_input_get_view(TextInput* text_input);
void text_input_set_header_text(TextInput* text_input, const char* text);
void text_input_set_minimum_length(TextInput* text_input, size_t minimum_length);
void text_input_set_result_callback(
    TextInput* text_input,
    TextInputCallback callback,
    void* callback_context,
    char* text_buffer,
    size_t text_buffer_size,
    bool clear_default_text);

/* ---- notification: LED, vibration, backlight ---- */

#define RECORD_NOTIFICATION "notification"

typedef struct NotificationApp NotificationApp;
typedef struct NotificationSequence {
    const char* name;
} NotificationSequence;

void notification_message(NotificationApp* app, const NotificationSequence* sequence);

extern const NotificationSequence sequence_display_backlight_enforce_on;
extern const NotificationSequence sequence_display_backlight_enforce_auto;
extern const NotificationSequence sequence_single_vibro;
extern const NotificationSequence sequence_blink_magenta_10;
extern const NotificationSequence sequence_set_green_255;
extern const NotificationSequence sequence_set_red_255;
extern const NotificationSequence sequence_reset_rgb;

/* ---- dolphin ---- */

typedef enum {
    DolphinDeedPluginStart = 0,
} DolphinDeed;

void dolphin_deed(DolphinDeed deed);

/* ---- gui: view dispatcher ---- */

typedef struct ViewDispatcher ViewDispatcher;

typedef enum {
    ViewDispatcherTypeDesktop,
    ViewDispatcherTypeWindow,
    ViewDispatcherTypeFullscreen,
} ViewDispatcherType;

typedef bool (*ViewDispatcherCustomEventCallback)(void* context, uint32_t event);
typedef bool (*ViewDispatcherNavigationEventCallback)(void* context);

ViewDispatcher* view_dispatcher_alloc(void);
void view_dispatcher_free(ViewDispatcher* vd);
void view_dispatcher_add_view(ViewDispatcher* vd, uint32_t view_id, View* view);
void view_dispatcher_remove_view(ViewDispatcher* vd, uint32_t view_id);
void view_dispatcher_switch_to_view(ViewDispatcher* vd, uint32_t view_id);
void view_dispatcher_send_custom_event(ViewDispatcher* vd, uint32_t event);
void view_dispatcher_set_custom_event_callback(
    ViewDispatcher* vd,
    ViewDispatcherCustomEventCallback callback);
void view_dispatcher_set_navigation_event_callback(
    ViewDispatcher* vd,
    ViewDispatcherNavigationEventCallback callback);
void view_dispatcher_set_event_callback_context(ViewDispatcher* vd, void* context);
void view_dispatcher_attach_to_gui(ViewDispatcher* vd, Gui* gui, ViewDispatcherType type);
void view_dispatcher_run(ViewDispatcher* vd);

/* CLI serial hand-over (firmware CLI owns the port outside a signing session). */
#define RECORD_CLI_VCP "cli_vcp"
typedef struct CliVcp CliVcp;
void cli_vcp_enable(CliVcp* cli_vcp);
void cli_vcp_disable(CliVcp* cli_vcp);

#endif /* FAKE_SDK_H */

/*
 * The colours, the sizes and the fonts of the system (SetSysColors,
 * SystemParametersInfo): a Win32 program (subsystem WINDOWS), compiled with
 * MinGW and linked to ReactOS's user32 and gdi32, which the scenario
 * `system-colors` puts on the boot disk in the place of winlogon.exe. It
 * does what the Appearance page of ReactOS's desk.cpl does (HKCU is .DEFAULT
 * here), with a window of its own on the screen:
 * 1. the profile read again (UpdatePerUserSystemParameters): the sizes of
 *    Control Panel\Desktop\WindowMetrics;
 * 2. four colours set: GetSysColor gives them, GetSysColorBrush the same
 *    handles, which paint the new colours;
 * 3. the window got WM_SYSCOLORCHANGE, and the screen shows the colours: the
 *    desktop, the caption, the client area;
 * 4. a caption of 30 pixels and its font: the metrics, the frame of the
 *    window, WM_SETTINGCHANGE, the registry;
 * 5. the profile read again: the same sizes;
 * 6. the grid of the icons and their font;
 * 7. the effects: the flat menus, the dragged windows, the smoothed fonts;
 * 8. what is refused: arrays and records that cannot be read, which change
 *    nothing; no colour at all is no error;
 * 9. a colour and a higher caption, announced as the Apply button does, while
 *    another thread, which has a window, does not read its messages for up to a
 *    minute: the calls are back within ten seconds, and the frame of its window
 *    follows when it reads them again. Both windows are painted again, though
 *    nothing else asks for it.
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef void *HANDLE;
typedef unsigned short WCHAR;
typedef unsigned char BYTE;

#define SPI_GETICONTITLELOGFONT 0x001F
#define SPI_SETDRAGFULLWINDOWS 0x0025
#define SPI_GETDRAGFULLWINDOWS 0x0026
#define SPI_GETNONCLIENTMETRICS 0x0029
#define SPI_SETNONCLIENTMETRICS 0x002A
#define SPI_GETICONMETRICS 0x002D
#define SPI_SETICONMETRICS 0x002E
#define SPI_GETFONTSMOOTHING 0x004A
#define SPI_SETFONTSMOOTHING 0x004B
#define SPI_GETFLATMENU 0x1022
#define SPI_SETFLATMENU 0x1023
#define SPI_GETGRADIENTCAPTIONS 0x1008
#define SPIF_UPDATEINIFILE 0x0001
#define SPIF_SENDCHANGE 0x0002
#define COLOR_BACKGROUND 1
#define COLOR_ACTIVECAPTION 2
#define COLOR_WINDOW 5
#define COLOR_APPWORKSPACE 12
#define COLOR_GRADIENTACTIVECAPTION 27
#define SM_CYCAPTION 4
#define SM_CXICONSPACING 38
#define MAXIMUM_ALLOWED 0x02000000
#define HKEY_CURRENT_USER ((HANDLE)0x80000001)
#define KEY_ALL_ACCESS 0xF003F
#define REG_SZ 1
#define REG_BINARY 3
#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_VISIBLE 0x10000000
#define PM_REMOVE 1
#define WM_SYSCOLORCHANGE 0x0015
#define WM_SETTINGCHANGE 0x001A
#define ERROR_NOACCESS 998

typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct { LONG x, y; } POINT;
typedef struct { HANDLE window; UINT message; DWORD wparam, lparam, time; POINT point; } MSG;

typedef struct {
    LONG height, width, escapement, orientation, weight;
    BYTE italic, underline, strike_out, char_set, out_precision, clip_precision, quality, pitch_and_family;
    WCHAR face_name[32];
} LOGFONTW;

typedef struct {
    UINT cb_size;
    int border_width, scroll_width, scroll_height, caption_width, caption_height;
    LOGFONTW caption_font;
    int sm_caption_width, sm_caption_height;
    LOGFONTW sm_caption_font;
    int menu_width, menu_height;
    LOGFONTW menu_font, status_font, message_font;
} NONCLIENTMETRICSW;

typedef struct {
    UINT cb_size;
    int horizontal_spacing, vertical_spacing, title_wrap;
    LOGFONTW font;
} ICONMETRICSW;

typedef LONG(__stdcall *WNDPROC)(HANDLE window, UINT message, DWORD wparam, DWORD lparam);
typedef struct {
    UINT style;
    WNDPROC procedure;
    int class_extra, window_extra;
    HANDLE instance, icon, cursor, background;
    const WCHAR *menu, *name;
} WNDCLASSW;

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) void *__stdcall GetProcAddress(HANDLE module, const char *name);
__declspec(dllimport) HANDLE __stdcall LoadLibraryW(const WCHAR *name);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) HANDLE __stdcall CreateThread(void *security, DWORD stack, DWORD(__stdcall *start)(void *),
                                                    void *param, DWORD flags, DWORD *id);
__declspec(dllimport) HANDLE __stdcall CreateEventW(void *security, BOOL manual, BOOL set, const WCHAR *name);
__declspec(dllimport) BOOL __stdcall SetEvent(HANDLE event);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE object, DWORD milliseconds);

__declspec(dllimport) HANDLE __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                      DWORD access, void *attributes);
__declspec(dllimport) HANDLE __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                       DWORD style, int x, int y, int width, int height, HANDLE parent,
                                                       HANDLE menu, HANDLE instance, void *param);
__declspec(dllimport) HANDLE __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                            void *attributes);
__declspec(dllimport) LONG __stdcall DefWindowProcW(HANDLE window, UINT message, DWORD wparam, DWORD lparam);
__declspec(dllimport) LONG __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) int __stdcall FillRect(HANDLE dc, const RECT *rect, HANDLE brush);
__declspec(dllimport) BOOL __stdcall GetClientRect(HANDLE window, RECT *rect);
__declspec(dllimport) HANDLE __stdcall GetDC(HANDLE window);
__declspec(dllimport) DWORD __stdcall GetSysColor(int index);
__declspec(dllimport) HANDLE __stdcall GetSysColorBrush(int index);
__declspec(dllimport) int __stdcall GetSystemMetrics(int index);
__declspec(dllimport) BOOL __stdcall InvalidateRect(HANDLE window, const RECT *rect, BOOL erase);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HANDLE window, UINT first, UINT last, UINT remove);
__declspec(dllimport) unsigned short __stdcall RegisterClassW(const WNDCLASSW *class);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HANDLE station);
__declspec(dllimport) BOOL __stdcall SetSysColors(int count, const int *elements, const DWORD *values);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HANDLE desktop);
__declspec(dllimport) BOOL __stdcall ShowWindow(HANDLE window, int command);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HANDLE desktop);
__declspec(dllimport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void *pv, UINT win_ini);

__declspec(dllimport) HANDLE __stdcall CreateCompatibleBitmap(HANDLE dc, int width, int height);
__declspec(dllimport) HANDLE __stdcall CreateCompatibleDC(HANDLE dc);
__declspec(dllimport) DWORD __stdcall GetPixel(HANDLE dc, int x, int y);
__declspec(dllimport) HANDLE __stdcall SelectObject(HANDLE dc, HANDLE object);

typedef LONG(__stdcall *REG_CREATE_KEY)(HANDLE key, const WCHAR *name, HANDLE *created);
typedef LONG(__stdcall *REG_QUERY_VALUE)(HANDLE key, const WCHAR *name, DWORD *zero, DWORD *type, void *data,
                                         DWORD *size);
typedef BOOL(__stdcall *UPDATE_PER_USER)(DWORD reserved, BOOL enable);

#define DESKTOP_COLOUR 0x00305020
#define CAPTION_COLOUR 0x00208040
#define WINDOW_COLOUR 0x00A0D0F0
#define X 100
#define Y 100
#define W 400
#define ITS_X (X + W + 50)
#define SW_SHOWNOACTIVATE 4
#define H 200

static HANDLE screen, desktop;
static int colour_changes, setting_changes;
static DWORD last_setting;

static LONG __stdcall window_procedure(HANDLE window, UINT message, DWORD wparam, DWORD lparam)
{
    if (message == WM_SYSCOLORCHANGE)
        colour_changes++;
    if (message == WM_SETTINGCHANGE) {
        setting_changes++;
        last_setting = wparam;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

/* Like winlogon: the logon process, WinSta0, a desktop, on it. */
static BOOL take_a_desktop(void)
{
    HANDLE station;

    if (!RegisterLogonProcess(GetCurrentProcessId(), 1))
        return 0;
    station = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, 0);
    if (!station || !SetProcessWindowStation(station))
        return 0;
    desktop = CreateDesktopW(L"Default", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    return desktop && SetThreadDesktop(desktop) && SwitchDesktop(desktop);
}

static void pump(void)
{
    MSG message;

    while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
        DispatchMessageW(&message);
}

static int client_height(HANDLE window)
{
    RECT rect;

    GetClientRect(window, &rect);
    return rect.bottom;
}

/* A thread with a window, which reads no message until `released`. */
static HANDLE its_window, created, released, followed;

static DWORD __stdcall busy_thread(void *name)
{
    SetThreadDesktop(desktop);
    its_window = CreateWindowExW(0, name, L"Busy", WS_OVERLAPPEDWINDOW, ITS_X, Y, W, H, 0, 0, 0, 0);
    ShowWindow(its_window, SW_SHOWNOACTIVATE);
    pump();
    SetEvent(created);
    WaitForSingleObject(released, 60000);
    pump();
    SetEvent(followed);
    Sleep(0xFFFFFFFF);
    return 0;
}

/* The caption of 40 pixels is painted down to its last lines. */
static BOOL whole_caption(int x)
{
    return GetPixel(screen, x + W / 2, Y + 40) == GetPixel(screen, x + W / 2, Y + 10);
}

static BOOL same_text(const WCHAR *left, const WCHAR *right)
{
    while (*left && *left == *right)
        left++, right++;
    return *left == *right;
}

void __stdcall GuiStartup(void)
{
    static const int elements[] = {COLOR_BACKGROUND, COLOR_ACTIVECAPTION, COLOR_GRADIENTACTIVECAPTION, COLOR_WINDOW};
    static const DWORD values[] = {DESKTOP_COLOUR, CAPTION_COLOUR, CAPTION_COLOUR, WINDOW_COLOUR};
    static NONCLIENTMETRICSW metrics, read;
    static ICONMETRICSW icons, icons_read;
    static LOGFONTW font;
    static WNDCLASSW class;
    static WCHAR text[32];
    HANDLE advapi32, metrics_key, desktop_key, window, brushes[4], memory;
    REG_CREATE_KEY create_key;
    REG_QUERY_VALUE query_value;
    UPDATE_PER_USER update_per_user;
    RECT all = {0, 0, 8, 8};
    DWORD size, type, mask, error_colours, error_metrics, ticks;
    BOOL set, got, same = 1, painted = 1, flat, flat_before, drag, smooth, gradient;
    int i, before, still, mine;

    if (!take_a_desktop()) {
        DbgPrint("[system-colors] no desktop: %lu\n", GetLastError());
        ExitProcess(1);
    }
    advapi32 = LoadLibraryW(L"advapi32.dll");
    create_key = (REG_CREATE_KEY)GetProcAddress(advapi32, "RegCreateKeyW");
    query_value = (REG_QUERY_VALUE)GetProcAddress(advapi32, "RegQueryValueExW");
    update_per_user = (UPDATE_PER_USER)GetProcAddress(GetModuleHandleW(L"user32.dll"), "UpdatePerUserSystemParameters");
    if (!create_key || !query_value || !update_per_user
        || create_key(HKEY_CURRENT_USER, L"Control Panel\\Desktop\\WindowMetrics", &metrics_key)
        || create_key(HKEY_CURRENT_USER, L"Control Panel\\Desktop", &desktop_key)) {
        DbgPrint("[system-colors] no profile\n");
        ExitProcess(1);
    }
    screen = GetDC(0);

    /* 1. The profile. */
    got = update_per_user(0, 1);
    metrics.cb_size = sizeof metrics;
    set = SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0);
    DbgPrint("[system-colors] step 1: %d %d, a caption of %d, icons every %d pixels\n", got, set,
             metrics.caption_height, GetSystemMetrics(SM_CXICONSPACING));

    class.procedure = window_procedure;
    class.instance = GetModuleHandleW(0);
    class.background = (HANDLE)(COLOR_WINDOW + 1);
    class.name = L"MinoColours";
    RegisterClassW(&class);
    window = CreateWindowExW(0, class.name, L"Colours", WS_OVERLAPPEDWINDOW | WS_VISIBLE, X, Y, W, H, 0, 0,
                             class.instance, 0);
    pump();

    /* 2. The colours, and their brushes. */
    for (i = 0; i < 4; i++)
        brushes[i] = GetSysColorBrush(elements[i]);
    set = SetSysColors(4, elements, values);
    memory = CreateCompatibleDC(screen);
    SelectObject(memory, CreateCompatibleBitmap(screen, 8, 8));
    for (i = 0; i < 4; i++) {
        same = same && GetSysColor(elements[i]) == values[i] && GetSysColorBrush(elements[i]) == brushes[i];
        FillRect(memory, &all, brushes[i]);
        painted = painted && GetPixel(memory, 4, 4) == values[i];
    }
    DbgPrint("[system-colors] step 2: %d, the colours and the handles %d, the brushes %d\n", set, same, painted);

    /* 3. The screen. */
    pump();
    DbgPrint("[system-colors] step 3: WM_SYSCOLORCHANGE %d, the desktop %06lx, the caption %06lx, the client %06lx\n",
             colour_changes, GetPixel(screen, 20, 20), GetPixel(screen, X + W / 2, Y + 10),
             GetPixel(screen, X + W / 2, Y + H / 2));

    /* 4. A higher caption. */
    before = client_height(window);
    metrics.caption_height = 30;
    metrics.caption_font.height = -20;
    set = SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof metrics, &metrics, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
    InvalidateRect(0, 0, 1);
    pump();
    read.cb_size = sizeof read;
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof read, &read, 0);
    size = sizeof text;
    query_value(metrics_key, L"CaptionHeight", 0, &type, text, &size);
    DbgPrint("[system-colors] step 4: %d, SM_CYCAPTION %d, read %d and %ld, the client area %d lower, told %d (%lx)\n",
             set, GetSystemMetrics(SM_CYCAPTION), read.caption_height, read.caption_font.height,
             before - client_height(window), setting_changes, last_setting);
    DbgPrint("[system-colors] step 4: in the registry %d, painted %d\n", type == REG_SZ && same_text(text, L"-450"),
             GetPixel(screen, X + W / 2, Y + 30) == CAPTION_COLOUR);

    /* 5. The profile again. */
    got = update_per_user(0, 1);
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof read, &read, 0);
    DbgPrint("[system-colors] step 5: %d, still %d and %ld\n", got, read.caption_height, read.caption_font.height);

    /* 6. The icons. */
    icons.cb_size = sizeof icons;
    got = SystemParametersInfoW(SPI_GETICONMETRICS, sizeof icons, &icons, 0);
    icons.horizontal_spacing = 90;
    icons.font.height = -13;
    set = SystemParametersInfoW(SPI_SETICONMETRICS, sizeof icons, &icons, SPIF_SENDCHANGE);
    SystemParametersInfoW(SPI_GETICONMETRICS, sizeof icons_read, &icons_read, 0);
    SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof font, &font, 0);
    pump();
    DbgPrint("[system-colors] step 6: %d %d, icons every %d (%d), their font %ld, told %d (%lx)\n", got, set,
             icons_read.horizontal_spacing, GetSystemMetrics(SM_CXICONSPACING), font.height, setting_changes,
             last_setting);

    /* 7. The effects. */
    got = SystemParametersInfoW(SPI_GETFLATMENU, 0, &flat_before, 0)
        && SystemParametersInfoW(SPI_GETGRADIENTCAPTIONS, 0, &gradient, 0);
    set = SystemParametersInfoW(SPI_SETFLATMENU, 0, (void *)1, SPIF_UPDATEINIFILE)
        && SystemParametersInfoW(SPI_SETDRAGFULLWINDOWS, 0, 0, 0)
        && SystemParametersInfoW(SPI_SETFONTSMOOTHING, 1, 0, 0);
    SystemParametersInfoW(SPI_GETFLATMENU, 0, &flat, 0);
    SystemParametersInfoW(SPI_GETDRAGFULLWINDOWS, 0, &drag, 0);
    SystemParametersInfoW(SPI_GETFONTSMOOTHING, 0, &smooth, 0);
    size = sizeof mask;
    mask = 0;
    query_value(desktop_key, L"UserPreferencesMask", 0, &type, &mask, &size);
    DbgPrint("[system-colors] step 7: %d %d, flat menus %d then %d, gradients %d, dragged whole %d, smooth %d, mask %lx\n",
             got, set, flat_before, flat, gradient, drag, smooth, type == REG_BINARY ? mask : 0);

    /* 8. Refused. */
    mine = COLOR_WINDOW;
    set = SetSysColors(1, (const int *)16, values);
    error_colours = GetLastError();
    got = SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof metrics, (void *)16, SPIF_UPDATEINIFILE);
    error_metrics = GetLastError();
    same = !SetSysColors(1, &mine, (const DWORD *)16) && GetSysColor(COLOR_WINDOW) == WINDOW_COLOUR;
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof read, &read, 0);
    DbgPrint("[system-colors] step 8: %d (%lu), %d (%lu), kept %d, no colour %d\n", set, error_colours, got,
             error_metrics, same && read.caption_height == 30, SetSysColors(0, 0, 0));

    /* 9. Another thread is busy. */
    created = CreateEventW(0, 0, 0, 0);
    released = CreateEventW(0, 0, 0, 0);
    followed = CreateEventW(0, 0, 0, 0);
    CreateThread(0, 0, busy_thread, (void *)class.name, 0, 0);
    same = WaitForSingleObject(created, 30000) == 0 && its_window;
    before = client_height(its_window);
    metrics.caption_height = 40;
    mine = COLOR_APPWORKSPACE;
    ticks = GetTickCount();
    set = SetSysColors(1, &mine, values)
        && SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof metrics, &metrics, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE);
    ticks = GetTickCount() - ticks;
    if (ticks >= 10000)
        DbgPrint("[system-colors] step 9: the calls took %lu ms\n", ticks);
    set = set && ticks < 10000;
    still = before - client_height(its_window);
    SetEvent(released);
    got = WaitForSingleObject(followed, 30000) == 0;
    pump();
    DbgPrint("[system-colors] step 9: a busy thread %d, the calls back %d, its client area %d lower, then %d %d lower\n",
             same, set, still, got, before - client_height(its_window));
    DbgPrint("[system-colors] step 9: painted again: mine %d, its own %d\n", whole_caption(X), whole_caption(ITS_X));

    pump();
    DbgPrint("[system-colors] done\n");
    for (;;) {
        /* The scenario looks at the screen. */
        pump();
        Sleep(50);
    }
}

/*
 * The user API hook and the visual styles of ReactOS: a Win32 program
 * (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32 and
 * user32, which the scenario `visual-styles` puts on the boot disk in the place
 * of winlogon.exe. On WinSta0\Default, one window of 300 x 200 at 100, 100,
 * with a caption and a menu bar.
 * - RegisterUserApiHook, as MINOTHEM.DLL does in winlogon: user32 loads
 *   uxtheme.dll into this process, and nothing changes while no style is
 *   chosen; a second registration is refused.
 * - The style Lautus, chosen as the Display panel does it: OpenThemeFile and
 *   ApplyTheme (ordinals 2 and 4 of uxtheme), then the sizes of the windows
 *   (SPI_SETNONCLIENTMETRICS), at which each window computes its frame again.
 *   uxtheme then draws the frame, and cuts the window: the first three rows of
 *   Lautus's caption are transparent. The menu bar is still the kernel's
 *   (NtUserPaintMenuBar).
 * - A second window, created under the style: it is cut too, and the first one,
 *   no longer active, has its other caption.
 * - No style again: the frame of the kernel, and no region.
 * - UnregisterUserApiHook: the DLL leaves the process.
 * Each step goes to the debug port (DbgPrint), with pixels read on the screen;
 * the program ends with EXIT_STATUS.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned short WCHAR;
typedef unsigned short ATOM;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef void *HWND;
typedef void *HINSTANCE;
typedef void *HMENU;
typedef void *HICON;
typedef void *HCURSOR;
typedef void *HBRUSH;
typedef void *HDC;
typedef void *HRGN;
typedef void *HWINSTA;
typedef void *HDESK;
typedef void *HGDIOBJ;
typedef unsigned int WPARAM;
typedef long LPARAM;
typedef long LRESULT;
typedef DWORD COLORREF;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct {
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

typedef struct {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT;

typedef struct {
    LONG x;
    LONG y;
} POINT;

typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;

typedef struct {
    DWORD size;
    const WCHAR *library1;
    const WCHAR *function1;
    const WCHAR *library2;
    const WCHAR *function2;
} USERAPIHOOKINFO;

/* NONCLIENTMETRICSW as XP has it: 500 bytes, given back as they were read. */
typedef struct {
    UINT cbSize;
    unsigned char rest[496];
} NONCLIENTMETRICSW;

#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_VISIBLE 0x10000000
#define PM_REMOVE 1
#define MF_STRING 0
#define SPI_GETNONCLIENTMETRICS 0x29
#define SPI_SETNONCLIENTMETRICS 0x2A
#define MAXIMUM_ALLOWED 0x02000000
#define EXIT_STATUS 0x7070
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

typedef long(__stdcall *OPEN_THEME_FILE)(const WCHAR *path, const WCHAR *color, const WCHAR *size, void **file,
                                         DWORD unknown);
typedef long(__stdcall *APPLY_THEME)(void *file, UINT flags, HWND window);
typedef BOOL(__stdcall *IS_THEME_ACTIVE)(void);

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) void *__stdcall GetProcAddress(HINSTANCE module, const char *name);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) void __stdcall SetLastError(DWORD error);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);

__declspec(dllimport) HBRUSH __stdcall CreateSolidBrush(COLORREF color);
__declspec(dllimport) COLORREF __stdcall GetPixel(HDC hdc, int x, int y);

__declspec(dllimport) BOOL __stdcall AppendMenuW(HMENU menu, UINT flags, unsigned int id, const WCHAR *text);
__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HMENU __stdcall CreateMenu(void);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) BOOL __stdcall DestroyWindow(HWND window);
__declspec(dllimport) HDC __stdcall GetDC(HWND window);
__declspec(dllimport) int __stdcall GetWindowRgnBox(HWND window, RECT *box);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) BOOL __stdcall RegisterUserApiHook(const USERAPIHOOKINFO *info);
__declspec(dllimport) int __stdcall ReleaseDC(HWND window, HDC hdc);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void *data, UINT win_ini);
__declspec(dllimport) BOOL __stdcall UnregisterUserApiHook(void);

void *memset(void *destination, int value, unsigned int count)
{
    unsigned char *bytes = destination;
    while (count--)
        *bytes++ = (unsigned char)value;
    return destination;
}

/* Like winlogon: the logon process, WinSta0, a desktop, on it. */
static BOOL take_a_desktop(void)
{
    HWINSTA station;
    HDESK desktop;

    if (!RegisterLogonProcess(GetCurrentProcessId(), 1))
        return 0;
    station = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, 0);
    if (!station || !SetProcessWindowStation(station))
        return 0;
    desktop = CreateDesktopW(L"Default", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    if (!desktop || !SetThreadDesktop(desktop) || !SwitchDesktop(desktop))
        return 0;
    DbgPrint("[theme] on WinSta0\\Default\n");
    return 1;
}

static LRESULT __stdcall procedure(HWND window, UINT message, WPARAM w, LPARAM l)
{
    return DefWindowProcW(window, message, w, l);
}

/* Everything asked to paint has painted. */
static void pump(DWORD milliseconds)
{
    MSG message;
    DWORD start = GetTickCount();
    do {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
            DispatchMessageW(&message);
        Sleep(10);
    } while (GetTickCount() - start < milliseconds);
}

/* The box of the window's region, and pixels of the screen, from the window's
 * corner at `x`, `y`: its first row, the row under the three transparent ones,
 * the middle of its caption, its menu bar, its client area. */
static void show(const char *step, HWND window, int x, int y)
{
    static const int at[5][2] = {{150, 0}, {150, 3}, {150, 14}, {250, 32}, {150, 120}};
    COLORREF color[COUNT(at)];
    RECT box = {0, 0, 0, 0};
    HDC screen = GetDC(0);
    unsigned int i;
    int kind = GetWindowRgnBox(window, &box);

    for (i = 0; i < COUNT(at); i++)
        color[i] = GetPixel(screen, x + at[i][0], y + at[i][1]);
    ReleaseDC(0, screen);
    DbgPrint("[theme] %s: region %d %ld,%ld-%ld,%ld, pixels %06lx %06lx %06lx %06lx %06lx\n", step, kind, box.left,
             box.top, box.right, box.bottom, color[0], color[1], color[2], color[3], color[4]);
}

/* What the Display panel does after ApplyTheme: the sizes of the windows. */
static void sizes_again(void)
{
    NONCLIENTMETRICSW metrics;

    memset(&metrics, 0, sizeof metrics);
    metrics.cbSize = sizeof metrics;
    if (!SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0) ||
        !SystemParametersInfoW(SPI_SETNONCLIENTMETRICS, sizeof metrics, &metrics, 0))
        DbgPrint("[theme] the sizes: error %lu\n", GetLastError());
    pump(1500);
}

static HMENU menu_bar(void)
{
    HMENU menu = CreateMenu();
    AppendMenuW(menu, MF_STRING, 1, L"Menu");
    return menu;
}

void __stdcall GuiStartup(void)
{
    static const USERAPIHOOKINFO hook = {sizeof hook, L"uxtheme.dll", L"ThemeInitApiHook", 0, 0};
    WNDCLASSEXW class_info = {sizeof class_info, 0, procedure, 0, 0, 0, 0, 0, 0, 0, L"Theme1", 0};
    HINSTANCE uxtheme;
    HWND window, another;
    void *file = 0;
    long opened, applied;
    BOOL done;

    if (!take_a_desktop())
        ExitProcess(1);
    class_info.hInstance = GetModuleHandleW(0);
    class_info.hbrBackground = CreateSolidBrush(0xFFFFFF);
    RegisterClassExW(&class_info);
    window = CreateWindowExW(0, L"Theme1", L"A themed window", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 300, 200, 0,
                             menu_bar(), class_info.hInstance, 0);
    pump(100);
    show("classic", window, 100, 100);
    done = RegisterUserApiHook(&hook);
    DbgPrint("[theme] RegisterUserApiHook: %d\n", done);
    SetLastError(0);
    done = RegisterUserApiHook(&hook);
    DbgPrint("[theme] a second time: %d (%lu)\n", done, GetLastError());
    pump(500);
    uxtheme = GetModuleHandleW(L"uxtheme.dll");
    DbgPrint("[theme] uxtheme.dll in this process: %d\n", uxtheme != 0);
    show("hooked", window, 100, 100);
    if (!uxtheme)
        ExitProcess(2);

    opened = ((OPEN_THEME_FILE)GetProcAddress(uxtheme, (const char *)2))(
        L"C:\\WINDOWS\\Resources\\Themes\\Lautus\\lautus.msstyles", 0, 0, &file, 0);
    DbgPrint("[theme] OpenThemeFile: %08lx, a file %d\n", opened, file != 0);
    applied = ((APPLY_THEME)GetProcAddress(uxtheme, (const char *)4))(file, 0, 0);
    DbgPrint("[theme] ApplyTheme: %08lx, active %d\n", applied,
             ((IS_THEME_ACTIVE)GetProcAddress(uxtheme, "IsThemeActive"))());
    sizes_again();
    show("themed", window, 100, 100);
    another = CreateWindowExW(0, L"Theme1", L"Another", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 450, 150, 300, 200, 0,
                              menu_bar(), class_info.hInstance, 0);
    pump(1500);
    show("inactive", window, 100, 100);
    show("created themed", another, 450, 150);
    DbgPrint("[theme] ready\n");
    pump(4000);

    applied = ((APPLY_THEME)GetProcAddress(uxtheme, (const char *)4))(0, 0, 0);
    DbgPrint("[theme] ApplyTheme of no file: %08lx, active %d\n", applied,
             ((IS_THEME_ACTIVE)GetProcAddress(uxtheme, "IsThemeActive"))());
    sizes_again();
    DestroyWindow(another);
    pump(500);
    show("classic again", window, 100, 100);
    done = UnregisterUserApiHook();
    DbgPrint("[theme] UnregisterUserApiHook: %d, again %d\n", done, UnregisterUserApiHook());
    pump(500);
    DbgPrint("[theme] uxtheme.dll in this process: %d\n", GetModuleHandleW(L"uxtheme.dll") != 0);
    sizes_again();
    show("without the hook", window, 100, 100);
    DbgPrint("[theme] done\n");
    ExitProcess(EXIT_STATUS);
}

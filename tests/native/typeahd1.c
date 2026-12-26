/*
 * M7: keys typed while a program is busy (type-ahead). A Win32 program
 * (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32
 * and user32, which the scenario `type-ahead` puts on the boot disk in the
 * place of winlogon.exe (like `keyboard`, see keys1.c).
 *
 * A key belongs to the input of a thread until the thread takes it out of
 * its queue: only then does it get a window, the one that has the keyboard
 * at that time. The program shows it four times. Each time it stops
 * pumping messages, says it is busy, and the scenario types a word and Enter
 * through QEMU's monitor; GetAsyncKeyState, which does not depend on the
 * queue, tells when Enter has come and gone. Then the program moves the
 * keyboard and pumps:
 *   1. from one Edit to another: the word is in the second one;
 *   2. the Edit that had the keyboard destroyed, another one takes it: the
 *      word is there (typed ahead while a dialog closes);
 *   3. no window had the keyboard, an Edit takes it: plain keys, not system
 *      keys, and the word is there;
 *   4. an Edit had the keyboard, no window has it any more: system keys
 *      (WM_SYSKEYDOWN) for the active window, and no character.
 * Notepad++'s Replace dialog is the first case: Tab moves the keyboard to the
 * next Edit once the program takes it, and on a slow host what was typed after
 * Tab still went to the first Edit (the scenario `app-notepadpp`).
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
typedef short SHORT;
typedef void *HANDLE;
typedef void *HWND;
typedef void *HINSTANCE;
typedef void *HMENU;
typedef void *HICON;
typedef void *HBRUSH;
typedef void *HKL;
typedef void *HWINSTA;
typedef void *HDESK;
typedef unsigned int WPARAM;
typedef long LPARAM;
typedef long LRESULT;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct {
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HICON hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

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

#define WS_OVERLAPPED 0x00000000
#define WS_CAPTION 0x00C00000
#define WS_SYSMENU 0x00080000
#define WS_VISIBLE 0x10000000
#define WS_CHILD 0x40000000
#define WS_BORDER 0x00800000
#define WM_KEYDOWN 0x0100
#define WM_KEYUP 0x0101
#define WM_SYSKEYDOWN 0x0104
#define WM_SYSKEYUP 0x0105
#define COLOR_WINDOW 5
#define MAXIMUM_ALLOWED 0x02000000
#define KLF_ACTIVATE 0x00000001
#define VK_RETURN 0x0D
#define PM_REMOVE 0x0001
#define EXIT_STATUS 0x600D

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) void __stdcall Sleep(DWORD ms);

__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) BOOL __stdcall DestroyWindow(HWND window);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) SHORT __stdcall GetAsyncKeyState(int key);
__declspec(dllimport) HWND __stdcall GetFocus(void);
__declspec(dllimport) int __stdcall GetWindowTextW(HWND window, WCHAR *text, int size);
__declspec(dllimport) HKL __stdcall LoadKeyboardLayoutW(const WCHAR *klid, UINT flags);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) HWND __stdcall SetFocus(HWND window);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SetWindowTextW(HWND window, const WCHAR *text);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall TranslateMessage(const MSG *message);

static const WCHAR CLASS_NAME[] = L"MinoTypeAhead";
static HWND window;
/* What pump() took out of the queue: the key messages, down and up, the
   system ones among them, and those for the top-level window. */
static unsigned keys, system_keys, window_keys;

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
    DbgPrint("[ahead] on WinSta0\\Default\n");
    return 1;
}

/* Pumps every message there is; stops 200 ms after the last one. */
static void pump(void)
{
    MSG message;
    DWORD last = GetTickCount();

    keys = system_keys = window_keys = 0;
    while (GetTickCount() - last < 200) {
        if (!PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) {
            Sleep(10);
            continue;
        }
        last = GetTickCount();
        if (message.message == WM_KEYDOWN || message.message == WM_KEYUP || message.message == WM_SYSKEYDOWN
            || message.message == WM_SYSKEYUP) {
            ++keys;
            system_keys += message.message >= WM_SYSKEYDOWN;
            window_keys += message.hwnd == window;
        }
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
}

/* Busy: takes no message until Enter was typed and released. */
static void be_busy(int step)
{
    DWORD start = GetTickCount();
    BOOL pressed = 0;

    /* What an earlier step left of Enter (the low bit: pressed since the last
       call). */
    GetAsyncKeyState(VK_RETURN);
    DbgPrint("[ahead] busy %d\n", step);
    for (;;) {
        SHORT enter = GetAsyncKeyState(VK_RETURN);
        if (enter)
            pressed = 1;
        if (pressed && !(enter & 0x8000))
            return;
        if (GetTickCount() - start > 60000) {
            DbgPrint("[ahead] step %d: Enter did not come\n", step);
            ExitProcess(4);
        }
        Sleep(20);
    }
}

static const char *text_of(HWND edit)
{
    static char texts[2][32];
    static int turn;
    WCHAR wide[32];
    char *narrow = texts[turn ^= 1];
    int count = GetWindowTextW(edit, wide, 32), i;

    for (i = 0; i < count; ++i)
        narrow[i] = (char)wide[i];
    narrow[count] = 0;
    return narrow;
}

static HWND edit_at(int y)
{
    return CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 10, y, 200, 24, window, 0,
                           GetModuleHandleW(0), 0);
}

DWORD __stdcall GuiStartup(void)
{
    WNDCLASSEXW class_info;
    HWND first, second, third;

    if (!take_a_desktop())
        ExitProcess(1);
    LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE);
    memset(&class_info, 0, sizeof class_info);
    class_info.cbSize = sizeof class_info;
    class_info.lpfnWndProc = DefWindowProcW;
    class_info.hInstance = GetModuleHandleW(0);
    class_info.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    class_info.lpszClassName = CLASS_NAME;
    if (!RegisterClassExW(&class_info))
        ExitProcess(2);
    window = CreateWindowExW(0, CLASS_NAME, L"Type-ahead", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE, 200,
                             150, 260, 160, 0, 0, class_info.hInstance, 0);
    if (!window)
        ExitProcess(3);
    first = edit_at(10);
    second = edit_at(40);
    third = edit_at(70);
    SetFocus(first);
    pump();

    be_busy(1);
    SetFocus(second);
    pump();
    DbgPrint("[ahead] another Edit has the keyboard: '%s' then '%s'; %u keys, %u system\n", text_of(first),
             text_of(second), keys, system_keys);

    SetWindowTextW(second, L"");
    be_busy(2);
    DestroyWindow(second);
    SetFocus(first);
    pump();
    DbgPrint("[ahead] its Edit destroyed: '%s'; %u keys, %u system\n", text_of(first), keys, system_keys);

    SetWindowTextW(first, L"");
    SetFocus(0);
    be_busy(3);
    SetFocus(third);
    pump();
    DbgPrint("[ahead] no window had the keyboard: '%s'; %u keys, %u system\n", text_of(third), keys, system_keys);

    SetWindowTextW(third, L"");
    be_busy(4);
    SetFocus(0);
    pump();
    DbgPrint("[ahead] no window has the keyboard: '%s'; %u keys, %u system, %u for the window; focus %s\n",
             text_of(third), keys, system_keys, window_keys, GetFocus() ? "WRONG" : "none");

    DbgPrint("[ahead] done\n");
    ExitProcess(EXIT_STATUS);
    return 0;
}

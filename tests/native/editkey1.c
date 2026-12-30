/*
 * Ctrl and a letter in an edit control: a Win32 program (subsystem WINDOWS),
 * compiled with MinGW and linked to ReactOS's kernel32 and user32, which the
 * scenario `edit-keys` puts on the boot disk in the place of winlogon.exe
 * (like keys1.c). It takes WinSta0\Default and the US keyboard layout, and
 * opens a window whose child is an EDIT control of user32, which has the
 * keyboard. The program has no accelerators: the control copies, pastes,
 * cuts and undoes on the control characters that TranslateMessage makes of
 * Ctrl and a letter (WM_CHAR 3, 0x16, 0x18 and 0x1A; EDIT_WM_Char), which
 * the layout's tables do not have.
 *
 * QEMU types "abc", selects it (Shift+Home) and types the shortcuts. The
 * message loop says each control character that the control gets, and on each
 * F2 what the control holds, compared with what it must hold: a shortcut
 * that did nothing, or that worked twice, gives FAILED, which ends the run.
 * One line of the debug port (DbgPrint) for each; the program ends with
 * EXIT_STATUS after the last F2.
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
#define WS_BORDER 0x00800000
#define WS_CHILD 0x40000000
#define WS_VISIBLE 0x10000000
#define ES_AUTOHSCROLL 0x0080
#define WM_KEYDOWN 0x0100
#define WM_CHAR 0x0102
#define VK_F2 0x71
#define COLOR_WINDOW 5
#define MAXIMUM_ALLOWED 0x02000000
#define KLF_ACTIVATE 0x00000001
#define EXIT_STATUS 0x6061

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);

__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) HWND __stdcall GetFocus(void);
__declspec(dllimport) BOOL __stdcall GetMessageW(MSG *message, HWND window, UINT min, UINT max);
__declspec(dllimport) int __stdcall GetWindowTextW(HWND window, WCHAR *text, int max);
__declspec(dllimport) HKL __stdcall LoadKeyboardLayoutW(const WCHAR *klid, UINT flags);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) HWND __stdcall SetFocus(HWND window);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall TranslateMessage(const MSG *message);
__declspec(dllimport) BOOL __stdcall UpdateWindow(HWND window);

static const WCHAR CLASS_NAME[] = L"MinoEditKeys";

/* What the control must hold at each F2, and what was typed before it. */
static const struct {
    const char *typed;
    const char *text;
} STEPS[] = {
    {"Ctrl+C, End, Ctrl+V", "abcabc"},
    {"Ctrl+X", ""},
    {"Ctrl+Z", "abcabc"},
    {"Ctrl+X, Ctrl+V with Caps Lock", "abcabc"},
};
#define STEP_COUNT (sizeof STEPS / sizeof STEPS[0])

void *memset(void *destination, int value, unsigned int count)
{
    unsigned char *bytes = destination;
    while (count--)
        *bytes++ = (unsigned char)value;
    return destination;
}

/* Like winlogon: the logon process, WinSta0, a desktop, on it, and the
 * keyboard layout. */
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
    return LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE) != 0;
}

/* The control's text at step `step`, and whether it is the expected one. */
static void check(HWND edit, unsigned step)
{
    WCHAR wide[32];
    char text[32];
    const char *expected = STEPS[step].text;
    unsigned i;

    memset(wide, 0, sizeof wide);
    GetWindowTextW(edit, wide, 32);
    for (i = 0; i < 31 && wide[i]; i++)
        text[i] = (char)wide[i];
    text[i] = 0;
    for (i = 0; text[i] && text[i] == expected[i]; i++)
        ;
    if (text[i] != expected[i])
        DbgPrint("[editkey] FAILED: \"%s\" expected\n", expected);
    DbgPrint("[editkey] %s: \"%s\"\n", STEPS[step].typed, text);
}

DWORD __stdcall GuiStartup(void)
{
    WNDCLASSEXW class_info;
    HINSTANCE instance = GetModuleHandleW(0);
    HWND window, edit;
    MSG message;
    unsigned step = 0;

    if (!take_a_desktop())
        ExitProcess(1);
    memset(&class_info, 0, sizeof class_info);
    class_info.cbSize = sizeof class_info;
    class_info.lpfnWndProc = DefWindowProcW;
    class_info.hInstance = instance;
    class_info.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    class_info.lpszClassName = CLASS_NAME;
    if (!RegisterClassExW(&class_info))
        ExitProcess(2);
    window = CreateWindowExW(0, CLASS_NAME, L"Edit keys", WS_OVERLAPPED | WS_CAPTION | WS_VISIBLE, 200, 200, 300, 100,
                             0, 0, instance, 0);
    if (!window)
        ExitProcess(3);
    edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 10, 10, 250, 24,
                           window, 0, instance, 0);
    if (!edit)
        ExitProcess(4);
    UpdateWindow(window);
    SetFocus(edit);
    DbgPrint("[editkey] %s\n", GetFocus() == edit ? "the edit control has the keyboard" : "FAILED: no keyboard");
    DbgPrint("[editkey] waiting\n");
    while (step < STEP_COUNT && GetMessageW(&message, 0, 0, 0) > 0) {
        if (message.message == WM_CHAR && message.wParam < ' ')
            DbgPrint("[editkey] %s %02x %08lx\n", message.hwnd == edit ? "char" : "FAILED: another window's char",
                     message.wParam, message.lParam);
        if (message.message == WM_KEYDOWN && message.wParam == VK_F2)
            check(edit, step++);
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    DbgPrint("[editkey] done\n");
    ExitProcess(EXIT_STATUS);
    return 0;
}

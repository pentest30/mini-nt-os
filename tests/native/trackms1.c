/*
 * TrackMouseEvent: a Win32 program (subsystem WINDOWS), compiled with MinGW and
 * linked to ReactOS's kernel32 and user32, which the scenario `track-mouse`
 * puts on the boot disk in the place of winlogon.exe (like `window-region`, see
 * winrgn1.c). On WinSta0\Default, one window of 200 x 200 at 100, 100, with a
 * caption; the mouse of QEMU starts in the middle of the screen, away from it.
 * - The errors, a query, and what a window asks while the mouse is elsewhere:
 *   WM_MOUSELEAVE or WM_NCMOUSELEAVE is posted at once. What Windows 11 answers
 *   to the same calls was measured on 2026-12-30: the scenario says the same.
 * - The mouse stops in the client area: WM_MOUSEHOVER, once, where it is; the
 *   query then tells what is left. It moves inside: nothing. It leaves:
 *   WM_MOUSELEAVE, once.
 * - The same on the caption: WM_NCMOUSEHOVER with the hit test, and
 *   WM_NCMOUSELEAVE when the mouse goes from the caption to the client area.
 * - What was asked is cancelled: the mouse leaves without a message.
 * Each step goes to the debug port (DbgPrint); the program ends with
 * EXIT_STATUS.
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
    DWORD cbSize;
    DWORD dwFlags;
    HWND hwndTrack;
    DWORD dwHoverTime;
} TRACKMOUSEEVENT;

#define TME_HOVER 0x00000001
#define TME_LEAVE 0x00000002
#define TME_NONCLIENT 0x00000010
#define TME_QUERY 0x40000000
#define TME_CANCEL 0x80000000
#define WS_POPUP 0x80000000
#define WS_CAPTION 0x00C00000
#define WS_VISIBLE 0x10000000
#define PM_REMOVE 1
#define WM_NCMOUSEMOVE 0x00A0
#define WM_MOUSEMOVE 0x0200
#define WM_NCMOUSEHOVER 0x02A0
#define WM_MOUSEHOVER 0x02A1
#define WM_NCMOUSELEAVE 0x02A2
#define WM_MOUSELEAVE 0x02A3
#define MAXIMUM_ALLOWED 0x02000000
#define EXIT_STATUS 0x7171

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) void __stdcall SetLastError(DWORD error);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);

__declspec(dllimport) BOOL __stdcall ClientToScreen(HWND window, POINT *point);
__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall TrackMouseEvent(TRACKMOUSEEVENT *event);

static HWND window;
/* The messages of the mouse the window got, by number from WM_NCMOUSEHOVER, and
 * the last one of each. */
static int count[4];
static WPARAM last_w[4];
static LPARAM last_l[4];
/* The last WM_MOUSEMOVE or WM_NCMOUSEMOVE, 0 if none. */
static UINT moved;

void *memset(void *destination, int value, unsigned int size)
{
    unsigned char *bytes = destination;
    while (size--)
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
    DbgPrint("[track] on WinSta0\\Default\n");
    return 1;
}

static LRESULT __stdcall procedure(HWND hwnd, UINT message, WPARAM w, LPARAM l)
{
    if (message >= WM_NCMOUSEHOVER && message <= WM_MOUSELEAVE) {
        count[message - WM_NCMOUSEHOVER]++;
        last_w[message - WM_NCMOUSEHOVER] = w;
        last_l[message - WM_NCMOUSEHOVER] = l;
    }
    if (message == WM_MOUSEMOVE || message == WM_NCMOUSEMOVE)
        moved = message;
    return DefWindowProcW(hwnd, message, w, l);
}

/* The messages of `milliseconds`; at once when `*until` becomes `value`. */
static void pump(DWORD milliseconds, const volatile int *until, int value)
{
    MSG message;
    DWORD start = GetTickCount();
    do {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
            DispatchMessageW(&message);
        if (until && *until == value)
            return;
        Sleep(5);
    } while (GetTickCount() - start < milliseconds);
}

static BOOL track(DWORD flags, HWND hwnd, DWORD time)
{
    TRACKMOUSEEVENT event = {sizeof event, flags, hwnd, time};
    return TrackMouseEvent(&event);
}

static void error(const char *what, DWORD size, DWORD flags, HWND hwnd)
{
    TRACKMOUSEEVENT event = {size, flags, hwnd, 0};
    BOOL done;
    SetLastError(0);
    done = TrackMouseEvent(&event);
    DbgPrint("[track] %s: %d (%lu)\n", what, done, GetLastError());
}

static void query(const char *when)
{
    TRACKMOUSEEVENT event = {sizeof event, TME_QUERY, 0, 7};
    BOOL done = TrackMouseEvent(&event);
    DbgPrint("[track] query %s: %d, size %lu, flags %lx, the window %d, time %lu\n", when, done, event.cbSize,
             event.dwFlags, event.hwndTrack == window, event.dwHoverTime);
}

/* NCHOVER, HOVER, NCLEAVE, LEAVE, then none. */
static void counts(const char *when)
{
    DbgPrint("[track] %s: %d %d %d %d\n", when, count[0], count[1], count[2], count[3]);
    memset(count, 0, sizeof count);
}

/* Asks for a movement of the mouse, waits for the message `message`. */
static void wait_for_a_move(const char *what, UINT message)
{
    moved = 0;
    DbgPrint("[track] %s\n", what);
    pump(20000, (const volatile int *)&moved, (int)message);
}

void __stdcall GuiStartup(void)
{
    WNDCLASSEXW class_info = {sizeof class_info, 0, procedure, 0, 0, 0, 0, 0, 0, 0, L"Track1", 0};
    POINT point;

    if (!take_a_desktop())
        ExitProcess(1);
    class_info.hInstance = GetModuleHandleW(0);
    RegisterClassExW(&class_info);
    window = CreateWindowExW(0, L"Track1", L"Track", WS_POPUP | WS_CAPTION | WS_VISIBLE, 100, 100, 200, 200, 0, 0,
                             class_info.hInstance, 0);
    pump(200, 0, 0);

    error("size 0", 0, TME_LEAVE, window);
    error("a larger size", sizeof(TRACKMOUSEEVENT) + 4, TME_LEAVE, window);
    error("an unknown flag", sizeof(TRACKMOUSEEVENT), 0x20, window);
    error("a query with it", sizeof(TRACKMOUSEEVENT), TME_QUERY | 0x20, window);
    error("no window", sizeof(TRACKMOUSEEVENT), TME_LEAVE, 0);
    error("another handle", sizeof(TRACKMOUSEEVENT), TME_LEAVE, (HWND)0x1234);
    DbgPrint("[track] an address nobody has: %d\n", TrackMouseEvent((TRACKMOUSEEVENT *)0x10));
    query("before anything");
    memset(count, 0, sizeof count);
    error("leave, the mouse away", sizeof(TRACKMOUSEEVENT), TME_LEAVE, window);
    pump(50, 0, 0);
    counts("its messages");
    error("leave the frame, the mouse away", sizeof(TRACKMOUSEEVENT), TME_LEAVE | TME_NONCLIENT, window);
    pump(50, 0, 0);
    counts("its messages");
    error("hover, the mouse away", sizeof(TRACKMOUSEEVENT), TME_HOVER, window);
    error("cancel, the mouse away", sizeof(TRACKMOUSEEVENT), TME_LEAVE | TME_CANCEL, window);
    pump(600, 0, 0);
    counts("their messages");

    wait_for_a_move("move into the client area", WM_MOUSEMOVE);
    DbgPrint("[track] leave and hover: %d\n", track(TME_LEAVE | TME_HOVER, window, 200));
    query("while it waits");
    pump(5000, &count[1], 1);
    point.x = (short)last_l[1];
    point.y = (short)(last_l[1] >> 16);
    ClientToScreen(window, &point);
    DbgPrint("[track] it hovers at %ld, %ld, buttons %x\n", point.x, point.y, last_w[1]);
    pump(500, 0, 0);
    counts("hovered once");
    query("after the hover");
    wait_for_a_move("move inside", WM_MOUSEMOVE);
    pump(500, 0, 0);
    counts("inside");
    DbgPrint("[track] move away\n");
    pump(20000, &count[3], 1);
    pump(300, 0, 0);
    counts("left once");
    query("once left");

    wait_for_a_move("move onto the caption", WM_NCMOUSEMOVE);
    DbgPrint("[track] leave and hover, the frame: %d\n", track(TME_LEAVE | TME_HOVER | TME_NONCLIENT, window, 0));
    query("on the caption");
    pump(5000, &count[0], 1);
    DbgPrint("[track] it hovers at %d, %d, hit test %u\n", (short)last_l[0], (short)(last_l[0] >> 16), last_w[0]);
    wait_for_a_move("move down into the client area", WM_MOUSEMOVE);
    pump(300, 0, 0);
    counts("the frame left");

    DbgPrint("[track] leave: %d\n", track(TME_LEAVE, window, 0));
    DbgPrint("[track] cancelled: %d\n", track(TME_LEAVE | TME_CANCEL, window, 0));
    query("once cancelled");
    DbgPrint("[track] move away again\n");
    pump(4000, 0, 0);
    counts("nobody asked");
    DbgPrint("[track] done\n");
    ExitProcess(EXIT_STATUS);
}

/*
 * "Show desktop" in explorer: a Win32 program (subsystem WINDOWS), compiled
 * with MinGW and linked to ReactOS's user32, which the scenario
 * `show-desktop` starts from explorer's Run box (Win+R), in the user's
 * session. Explorer looks for its own taskbar and desktop by FindWindow, to
 * leave them out when it minimizes every window (the button at the end of the
 * taskbar, Win+D). It found nothing: the taskbar became a small title bar at
 * the bottom left of the screen, and a second press did not bring the windows
 * back.
 *
 * The program shows a window, and says what to type; QEMU types it:
 * 1. FindWindow gives the taskbar and the desktop that EnumWindows sees;
 * 2. Win+D minimizes the program's window, and leaves the taskbar where it
 *    is;
 * 3. Win+D again gives the window its place back.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime.
 */
#include "app_probe.h"

#define TAG "[showdsk] "
#define LIMIT 30000 /* in ms */

static BOOL same(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

struct search { const WCHAR *class_name; HWND window; };
static BOOL CALLBACK of_class(HWND window, LPARAM argument)
{
    struct search *search = (struct search *)argument;
    WCHAR name[32] = {0};
    GetClassNameW(window, name, 32);
    if (!same(name, search->class_name)) return TRUE;
    search->window = window;
    return FALSE;
}

static HWND listed(const WCHAR *class_name)
{
    struct search search = {class_name, 0};
    EnumWindows(of_class, (LPARAM)&search);
    return search.window;
}

/* This thread's messages taken for `milliseconds`. */
static void pump(DWORD milliseconds)
{
    DWORD start = GetTickCount();
    MSG message;
    do {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        Sleep(20);
    } while (GetTickCount() - start < milliseconds);
}

/* Waits until `window` is minimized, or is not; whether it is so. */
static BOOL wait_iconic(HWND window, BOOL iconic)
{
    DWORD start = GetTickCount();
    while (!!IsIconic(window) != iconic) {
        if (GetTickCount() - start > LIMIT) return FALSE;
        pump(100);
    }
    return TRUE;
}

static BOOL at(HWND window, const RECT *place)
{
    RECT now;
    GetWindowRect(window, &now);
    return now.left == place->left && now.top == place->top && now.right == place->right
           && now.bottom == place->bottom;
}

DWORD WINAPI GuiStartup(void)
{
    static const WCHAR program[] = L"ShowDesktopTest";
    WNDCLASSW wc = {0};
    RECT place, bar_place;

    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(0);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = program;
    app_check(RegisterClassW(&wc) != 0, "RegisterClassW");
    HWND window = CreateWindowExW(0, program, L"Show desktop", WS_OVERLAPPEDWINDOW, 300, 200, 300, 200, 0, 0,
                                  wc.hInstance, 0);
    app_check(window != 0, "CreateWindowExW");
    ShowWindow(window, SW_SHOW);
    SetForegroundWindow(window);
    pump(2000);
    GetWindowRect(window, &place);

    HWND bar = listed(L"Shell_TrayWnd"), desktop = listed(L"Progman");
    app_check(bar && desktop, "explorer's windows");
    GetWindowRect(bar, &bar_place);
    DbgPrint(TAG "the taskbar: found %d, %ld pixels wide, topmost %d\n", FindWindowW(L"Shell_TrayWnd", 0) == bar,
             bar_place.right - bar_place.left, !!(GetWindowLongW(bar, GWL_EXSTYLE) & WS_EX_TOPMOST));
    DbgPrint(TAG "the desktop: found %d\n", FindWindowW(L"Progman", 0) == desktop);

    DbgPrint(TAG "type 1\n");
    BOOL minimized = wait_iconic(window, TRUE);
    /* The windows after this one in the list have their time too. */
    pump(3000);
    DbgPrint(TAG "Win+D: the window minimized %d, the taskbar minimized %d, in its place %d, the desktop minimized %d\n",
             minimized, !!IsIconic(bar), at(bar, &bar_place), !!IsIconic(desktop));

    DbgPrint(TAG "type 2\n");
    BOOL back = minimized && wait_iconic(window, FALSE);
    pump(1000);
    DbgPrint(TAG "Win+D again: the window back %d, in its place %d, the taskbar in its place %d\n", back,
             back && at(window, &place), at(bar, &bar_place));
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

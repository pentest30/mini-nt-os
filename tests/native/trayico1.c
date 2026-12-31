/*
 * An icon near the clock (Shell_NotifyIcon): a Win32 program (subsystem
 * WINDOWS), compiled with MinGW and linked to ReactOS's user32 and gdi32,
 * which the scenario `tray-icon` starts from explorer's Run box (Win+R), in
 * the user's session. shell32 finds the taskbar and sends it the icon by
 * WM_COPYDATA, which win32k refused to take to another process.
 *
 * The program makes its icons itself, each of one colour, and counts the
 * pixels of that colour near the clock, on the screen:
 * 1. an icon added is there;
 * 2. the buttons pressed on it by QEMU's mouse come back to the program's
 *    window, by the message and the number it gave (uCallbackMessage, uID);
 * 3. changed, it has the new colour, and nothing is left of the first;
 * 4. removed, it is gone, and explorer has nothing to remove any more;
 * 5. that of another program, which is killed, goes away by itself: explorer
 *    waits for the end of the process, then sends itself WM_COPYDATA from
 *    another of its threads;
 * 6. a last one stays, for the scenario to look at the screen.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime.
 */
#include "app_probe.h"
#include <shellapi.h>

#define TAG "[trayicon] "
#define LIMIT 20000 /* in ms */
#define SIDE 16
#define WM_ICON (WM_APP + 7)
#define ICON_ID 0x51
#define RED RGB(0xE0, 0x20, 0x20)
#define GREEN RGB(0x20, 0xA0, 0x40)
#define BLUE RGB(0x20, 0x40, 0xE0)
#define PURPLE RGB(0xC0, 0x20, 0xC0)

typedef BOOL(WINAPI *NOTIFY_ICON)(DWORD, NOTIFYICONDATAW *);
static NOTIFY_ICON notify_icon;
static HWND window, tray;
static int left_down, left_up, right_down, right_up, wrong_id;
static BOOL failed;

static LRESULT CALLBACK procedure(HWND to, UINT message, WPARAM w, LPARAM l)
{
    if (message != WM_ICON) return DefWindowProcW(to, message, w, l);
    if (w != ICON_ID) ++wrong_id;
    left_down += l == WM_LBUTTONDOWN;
    left_up += l == WM_LBUTTONUP;
    right_down += l == WM_RBUTTONDOWN;
    right_up += l == WM_RBUTTONUP;
    return 0;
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

/* An icon of one colour, without an alpha channel. */
static HICON icon_of(COLORREF colour)
{
    static DWORD pixels[SIDE * SIDE];
    static const BYTE opaque[SIDE * SIDE / 8];
    ICONINFO info = {TRUE, 0, 0, 0, 0};
    for (int i = 0; i < SIDE * SIDE; ++i)
        pixels[i] = (DWORD)GetRValue(colour) << 16 | (DWORD)GetGValue(colour) << 8 | GetBValue(colour);
    info.hbmMask = CreateBitmap(SIDE, SIDE, 1, 1, opaque);
    info.hbmColor = CreateBitmap(SIDE, SIDE, 1, 32, pixels);
    HICON icon = CreateIconIndirect(&info);
    app_check(icon != 0, "CreateIconIndirect");
    DeleteObject(info.hbmMask);
    DeleteObject(info.hbmColor);
    return icon;
}

/* The pixels of `colour` near the clock, on the screen; the middle of what
   they cover in `*middle`. */
static int pixels_of(COLORREF colour, POINT *middle)
{
    RECT place, found = {0x7FFF, 0x7FFF, 0, 0};
    int count = 0;
    HDC screen = GetDC(0);
    GetWindowRect(tray, &place);
    for (int y = place.top; y < place.bottom; ++y)
        for (int x = place.left; x < place.right; ++x) {
            if (GetPixel(screen, x, y) != colour) continue;
            ++count;
            if (x < found.left) found.left = x;
            if (y < found.top) found.top = y;
            if (x > found.right) found.right = x;
            if (y > found.bottom) found.bottom = y;
        }
    ReleaseDC(0, screen);
    if (middle) {
        middle->x = (found.left + found.right + 1) / 2;
        middle->y = (found.top + found.bottom + 1) / 2;
    }
    return count;
}

/* Waits until there are pixels of `colour`, or none any more; how many, once
   explorer has had the time to finish. */
static int wait_pixels(COLORREF colour, BOOL some, POINT *middle)
{
    DWORD start = GetTickCount();
    while (!!pixels_of(colour, 0) != some && GetTickCount() - start < LIMIT) pump(200);
    pump(500);
    return pixels_of(colour, middle);
}

static BOOL ask(DWORD what, COLORREF colour)
{
    NOTIFYICONDATAW data;
    memset(&data, 0, sizeof(data));
    data.cbSize = sizeof(data);
    data.hWnd = window;
    data.uID = ICON_ID;
    if (what != NIM_DELETE) {
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = WM_ICON;
        data.hIcon = icon_of(colour);
        lstrcpyW(data.szTip, L"Tray icon test");
    }
    return notify_icon(what, &data);
}

static void expect(BOOL ok, const char *what)
{
    if (ok) return;
    failed = TRUE;
    DbgPrint(TAG "FAIL: %s\n", what);
}

/* Waits until QEMU's mouse is on the icon whose middle is `at`, or has left
   it: the place of the icon follows the width of the clock, which has one or
   two digits for the hour. */
static BOOL wait_mouse(POINT at, BOOL on)
{
    DWORD start = GetTickCount();
    do {
        POINT mouse;
        GetCursorPos(&mouse);
        LONG x = mouse.x - at.x, y = mouse.y - at.y;
        BOOL there = x > -SIDE / 2 && x < SIDE / 2 && y > -SIDE / 2 && y < SIDE / 2;
        if (there == on) return TRUE;
        pump(100);
    } while (GetTickCount() - start < LIMIT);
    return FALSE;
}

/* QEMU presses and releases a button on the icon. */
static void click(const char *button, const int *released)
{
    DWORD start = GetTickCount();
    pump(500);
    DbgPrint(TAG "press the %s button\n", button);
    while (!*released && GetTickCount() - start < LIMIT) pump(50);
}

DWORD WINAPI GuiStartup(void)
{
    static const WCHAR program[] = L"TrayIconTest";
    WNDCLASSW wc = {0};
    POINT middle;
    int count, other;

    wc.lpfnWndProc = procedure;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = program;
    app_check(RegisterClassW(&wc) != 0, "RegisterClassW");
    window = CreateWindowExW(0, program, L"Tray icon", WS_OVERLAPPED, 10, 20, 200, 100, 0, 0, wc.hInstance, 0);
    app_check(window != 0, "CreateWindowExW");
    HMODULE shell = LoadLibraryW(L"shell32.dll");
    notify_icon = shell ? (NOTIFY_ICON)(void *)GetProcAddress(shell, "Shell_NotifyIconW") : 0;
    app_check(notify_icon != 0, "Shell_NotifyIconW");
    tray = FindWindowExW(FindWindowW(L"Shell_TrayWnd", 0), 0, L"TrayNotifyWnd", 0);
    app_check(tray != 0, "the notification area");

    const WCHAR *line = GetCommandLineW();
    if (line[lstrlenW(line) - 1] == L'r') { /* the other program */
        expect(ask(NIM_ADD, BLUE), "another program's icon");
        for (;;) pump(1000);
    }

    BOOL done = ask(NIM_ADD, RED);
    count = wait_pixels(RED, done, &middle);
    DbgPrint(TAG "added: %d, %d red pixels around %ld %ld\n", done, count, middle.x, middle.y);
    expect(done && count == SIDE * SIDE, "the icon added");
    if (failed) ExitProcess(1);

    expect(wait_mouse(middle, TRUE), "the mouse on the icon");
    click("left", &left_up);
    click("right", &right_up);
    DbgPrint(TAG "from the icon: left %d down %d up, right %d down %d up, %d of another icon\n", left_down, left_up,
             right_down, right_up, wrong_id);
    expect(left_down == 1 && left_up == 1 && right_down == 1 && right_up == 1 && !wrong_id, "the buttons");
    expect(wait_mouse(middle, FALSE), "the mouse away");

    done = ask(NIM_MODIFY, GREEN);
    count = wait_pixels(GREEN, done, 0);
    other = pixels_of(RED, 0);
    DbgPrint(TAG "changed: %d, %d green pixels, %d red ones\n", done, count, other);
    expect(done && count == SIDE * SIDE && !other, "the icon changed");

    done = ask(NIM_DELETE, 0);
    count = wait_pixels(GREEN, FALSE, 0);
    other = ask(NIM_DELETE, 0);
    DbgPrint(TAG "removed: %d, %d green pixels; removed again: %d\n", done, count, other);
    expect(done && !count && !other, "the icon removed");

    WCHAR path[MAX_PATH], command[] = L"trayico1 other";
    app_check(GetModuleFileNameW(0, path, MAX_PATH) != 0, "GetModuleFileNameW");
    PROCESS_INFORMATION process = app_start(path, command);
    count = wait_pixels(BLUE, TRUE, 0);
    TerminateProcess(process.hProcess, 0);
    other = wait_pixels(BLUE, FALSE, 0);
    DbgPrint(TAG "another program's: %d blue pixels, %d once it is killed\n", count, other);
    expect(count == SIDE * SIDE && !other, "another program's icon");

    done = ask(NIM_ADD, PURPLE);
    count = wait_pixels(PURPLE, TRUE, &middle);
    DbgPrint(TAG "a last one: %d, %d purple pixels around %ld %ld\n", done, count, middle.x, middle.y);
    expect(done && count == SIDE * SIDE, "the last icon");
    if (!failed) DbgPrint(TAG "done\n");
    for (;;) pump(1000);
}

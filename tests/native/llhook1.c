/*
 * The low-level hooks (M8, DirectInput's ground): WH_KEYBOARD_LL and
 * WH_MOUSE_LL, which the raw input thread calls for each key and each mouse
 * input, in the thread that set them (through its queue, like a sent
 * message), before the input goes to a window. A Win32 program (subsystem
 * WINDOWS), compiled with MinGW and linked to ReactOS's kernel32 and user32,
 * which the scenario `ll-hooks` puts on the boot disk in the place of
 * winlogon.exe (like `keyboard`, see keys1.c). On WinSta0\Default, its window
 * covers the screen (its client area is the screen) and has the keyboard:
 * - a second thread sets both hooks and pumps its messages; QEMU types A, X
 *   and B: the keyboard hook sees each key going down and up (wParam
 *   WM_KEYDOWN or WM_KEYUP, the virtual key, the scan code, LLKHF_UP), in
 *   that thread, and swallows X (it returns 1): the window gets A and B
 *   only;
 * - QEMU moves the mouse, clicks and turns the wheel: the mouse hook sees the
 *   new point while GetCursorPos still gives the old one (Wine's DirectInput
 *   takes a move's delta from the two), then the button and the wheel
 *   (mouseData); it swallows the left button: the window gets the move and
 *   the wheel only;
 * - the thread unhooks and ends; a third thread sets a keyboard hook and
 *   sleeps without taking its messages: QEMU types C, which reaches the
 *   window while that thread sleeps (the hook's call times out), and the
 *   hook is never called for it.
 * The hooks record what they see; the main thread writes it to the debug
 * port (DbgPrint) once each part is over, so the lines keep their order.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */
#include "app_probe.h"

#define TAG "[llhook] "
#define MAX_EVENTS 32
/* The hook thread's order to unhook and end. */
#define WM_UNHOOK (WM_APP + 1)

typedef struct {
    WPARAM message;
    DWORD vk, scan, flags, time, thread;
} KeyEvent;

typedef struct {
    WPARAM message;
    POINT pt, cursor;
    DWORD data, flags, time, thread;
} MouseEvent;

typedef struct {
    UINT message;
    WPARAM wparam;
    LPARAM lparam;
} WindowEvent;

static KeyEvent key_events[MAX_EVENTS];
static volatile LONG key_count;
static MouseEvent mouse_events[MAX_EVENTS];
static volatile LONG mouse_count;
static WindowEvent window_events[MAX_EVENTS];
static volatile LONG window_count;
/* The stalled thread's hook calls, and whether it woke up. */
static volatile LONG stalled_calls, stalled_awake;

static LRESULT CALLBACK keyboard_hook(int code, WPARAM wparam, LPARAM lparam)
{
    const KBDLLHOOKSTRUCT *key = (const KBDLLHOOKSTRUCT *)lparam;
    if (code == HC_ACTION) {
        LONG n = key_count;
        if (n < MAX_EVENTS) {
            KeyEvent event = {wparam, key->vkCode, key->scanCode, key->flags, key->time, GetCurrentThreadId()};
            key_events[n] = event;
            key_count = n + 1;
        }
        if (key->vkCode == 'X') return 1;
    }
    return CallNextHookEx(0, code, wparam, lparam);
}

static LRESULT CALLBACK mouse_hook(int code, WPARAM wparam, LPARAM lparam)
{
    const MSLLHOOKSTRUCT *mouse = (const MSLLHOOKSTRUCT *)lparam;
    if (code == HC_ACTION) {
        LONG n = mouse_count;
        if (n < MAX_EVENTS) {
            MouseEvent event = {wparam, mouse->pt, {0, 0}, mouse->mouseData, mouse->flags, mouse->time,
                                GetCurrentThreadId()};
            GetCursorPos(&event.cursor);
            mouse_events[n] = event;
            mouse_count = n + 1;
        }
        if (wparam == WM_LBUTTONDOWN || wparam == WM_LBUTTONUP) return 1;
    }
    return CallNextHookEx(0, code, wparam, lparam);
}

static LRESULT CALLBACK stalled_hook(int code, WPARAM wparam, LPARAM lparam)
{
    if (code == HC_ACTION) InterlockedIncrement((LONG *)&stalled_calls);
    return CallNextHookEx(0, code, wparam, lparam);
}

/* Sets both hooks, says so, and takes its messages until told to unhook. */
static DWORD WINAPI hook_thread(void *ready)
{
    MSG msg;
    HHOOK keyboard, mouse;
    PeekMessageW(&msg, 0, 0, 0, PM_NOREMOVE);
    keyboard = SetWindowsHookExW(WH_KEYBOARD_LL, keyboard_hook, GetModuleHandleW(0), 0);
    mouse = SetWindowsHookExW(WH_MOUSE_LL, mouse_hook, GetModuleHandleW(0), 0);
    DbgPrint(TAG "hooks set: keyboard %d, mouse %d\n", keyboard != 0, mouse != 0);
    SetEvent(ready);
    while (GetMessageW(&msg, 0, 0, 0) > 0) {
        if (msg.message == WM_UNHOOK) {
            DbgPrint(TAG "unhooked: %d %d\n", UnhookWindowsHookEx(keyboard), UnhookWindowsHookEx(mouse));
            break;
        }
    }
    return 0;
}

/* Sets a keyboard hook, then sleeps without taking its messages. */
static DWORD WINAPI stalled_thread(void *ready)
{
    MSG msg;
    PeekMessageW(&msg, 0, 0, 0, PM_NOREMOVE);
    DbgPrint(TAG "stalled hook set: %d\n",
             SetWindowsHookExW(WH_KEYBOARD_LL, stalled_hook, GetModuleHandleW(0), 0) != 0);
    SetEvent(ready);
    Sleep(6000);
    stalled_awake = 1;
    /* What was sent to it while it slept was withdrawn at the timeout. */
    while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) {
    }
    return 0;
}

static LRESULT CALLBACK proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_KEYDOWN:
    case WM_KEYUP:
    case WM_MOUSEMOVE:
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
    case WM_MOUSEWHEEL: {
        LONG n = window_count;
        if (n < MAX_EVENTS) {
            WindowEvent event = {message, wparam, lparam};
            window_events[n] = event;
            window_count = n + 1;
        }
        return 0;
    }
    }
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

/* Takes the window's messages until it gets `message` with `wparam` (any
   wParam if `wparam` is -1), at most `ms` milliseconds; whether it did. */
static BOOL pump_until(UINT message, WPARAM wparam, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    LONG seen = 0;
    MSG msg;
    while ((LONG)(GetTickCount() - end) < 0) {
        while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        for (; seen < window_count; ++seen) {
            if (window_events[seen].message == message && (wparam == (WPARAM)-1 || window_events[seen].wparam == wparam))
                return TRUE;
        }
        MsgWaitForMultipleObjects(0, 0, FALSE, 20, QS_ALLINPUT);
    }
    return FALSE;
}

static void window_keys(LONG from)
{
    char line[160];
    int at = 0;
    LONG i;
    for (i = from; i < window_count && at < 140; ++i) {
        const WindowEvent *event = &window_events[i];
        const char *what = event->message == WM_KEYDOWN ? "down" : event->message == WM_KEYUP ? "up" : 0;
        int digit;
        if (!what) continue;
        if (at) {
            line[at++] = ',';
            line[at++] = ' ';
        }
        while (*what) line[at++] = *what++;
        line[at++] = ' ';
        digit = (event->wparam >> 4) & 15;
        line[at++] = (char)(digit < 10 ? '0' + digit : 'a' + digit - 10);
        digit = event->wparam & 15;
        line[at++] = (char)(digit < 10 ? '0' + digit : 'a' + digit - 10);
    }
    line[at] = 0;
    DbgPrint(TAG "window: %s\n", line);
}

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW wc = {0};
    HWND hwnd;
    HANDLE ready, thread, stalled;
    DWORD thread_id, start;
    LONG i, keys_from, ordered = 1, own_thread = 1;

    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = L"MinoLlHook";
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassW(&wc)) ExitProcess(1);
    hwnd = CreateWindowExW(0, L"MinoLlHook", L"Low-level hooks", WS_POPUP | WS_VISIBLE, 0, 0,
                           GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), 0, 0, wc.hInstance, 0);
    if (!hwnd) ExitProcess(2);
    SetForegroundWindow(hwnd);
    SetFocus(hwnd);
    UpdateWindow(hwnd);

    ready = CreateEventW(0, FALSE, FALSE, 0);
    thread = CreateThread(0, 0, hook_thread, ready, 0, &thread_id);
    WaitForSingleObject(ready, INFINITE);

    /* The keyboard: A, X (swallowed by the hook), B. */
    start = GetTickCount();
    DbgPrint(TAG "waiting for keys\n");
    if (!pump_until(WM_KEYUP, 'B', 20000)) DbgPrint(TAG "FAIL: no B in the window\n");
    for (i = 0; i < key_count; ++i) {
        const KeyEvent *event = &key_events[i];
        DbgPrint(TAG "keyboard hook: %03x %02lx %02lx %02lx\n", event->message, event->vk, event->scan, event->flags);
        if (event->thread != thread_id) own_thread = 0;
        if (event->time < start || (i && event->time < key_events[i - 1].time)) ordered = 0;
    }
    DbgPrint(TAG "keyboard hook: %ld calls, in its thread %ld, times in order %ld\n", key_count, own_thread, ordered);
    window_keys(0);

    /* The mouse: a move, a left click (swallowed by the hook), the wheel. */
    DbgPrint(TAG "waiting for the mouse\n");
    if (!pump_until(WM_MOUSEWHEEL, (WPARAM)-1, 20000)) DbgPrint(TAG "FAIL: no wheel in the window\n");
    own_thread = 1;
    for (i = 0; i < mouse_count; ++i) {
        const MouseEvent *event = &mouse_events[i];
        DbgPrint(TAG "mouse hook: %03x at %ld,%ld, cursor %ld,%ld, data %08lx flags %lx\n", event->message,
                 event->pt.x, event->pt.y, event->cursor.x, event->cursor.y, event->data, event->flags);
        if (event->thread != thread_id) own_thread = 0;
    }
    DbgPrint(TAG "mouse hook: %ld calls, in its thread %ld\n", mouse_count, own_thread);
    for (i = 0; i < window_count; ++i) {
        const WindowEvent *event = &window_events[i];
        if (event->message == WM_KEYDOWN || event->message == WM_KEYUP) continue;
        DbgPrint(TAG "window: %03x at %d,%d\n", event->message, (short)LOWORD(event->lparam),
                 (short)HIWORD(event->lparam));
    }

    /* Unhooked, then a hook whose thread does not take its messages. */
    PostThreadMessageW(thread_id, WM_UNHOOK, 0, 0);
    WaitForSingleObject(thread, INFINITE);
    stalled = CreateThread(0, 0, stalled_thread, ready, 0, &thread_id);
    WaitForSingleObject(ready, INFINITE);
    keys_from = window_count;
    i = key_count;
    DbgPrint(TAG "waiting for C\n");
    if (!pump_until(WM_KEYUP, 'C', 20000)) DbgPrint(TAG "FAIL: no C in the window\n");
    DbgPrint(TAG "C while the stalled thread slept: %ld; its hook called %ld times; the first hook %ld more\n",
             !stalled_awake, stalled_calls, key_count - i);
    window_keys(keys_from);
    WaitForSingleObject(stalled, INFINITE);
    DbgPrint(TAG "the stalled thread ended; its hook called %ld times\n", stalled_calls);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

/*
 * WH_CALLWNDPROC and WH_CALLWNDPROCRET (M8: DirectInput's DISCL_FOREGROUND,
 * whose Wine dinput lets a device go when its window loses the foreground,
 * seen from a WH_CALLWNDPROC hook). A Win32 program (subsystem WINDOWS),
 * compiled with MinGW and linked to ReactOS's kernel32 and user32, which
 * the scenario `callwndproc` puts on the boot disk in the place of
 * winlogon.exe. On WinSta0\Default, hooks of the program's thread:
 * - SendMessage to the thread's window: the hook sees the message (code
 *   HC_ACTION, wParam 1: sent by this thread) before the procedure;
 *   WM_SETTEXT's text, through lParam;
 * - CreateWindowEx: WM_NCCREATE and WM_CREATE with the window's name and
 *   class in their CREATESTRUCT;
 * - WH_CALLWNDPROCRET: after the procedure, with what it returned;
 * - two hooks of each type: the last set first, CallNextHookEx calling the
 *   other (user32 goes through NtUserMessageCall, FNID_CALLWNDPROC and
 *   FNID_CALLWNDPROCRET), the second RET hook seeing the result too;
 * - a message sent by another thread: the hooks run in the window's thread;
 * - a posted message (DispatchMessage) is not seen;
 * - the activation's WM_ACTIVATE, which win32k sends itself;
 * - a hook that destroys the window: the message goes no further, neither
 *   to the procedure nor to the WH_CALLWNDPROCRET hook (SendMessage gives 0);
 * - unhooked, nothing is seen.
 * Each step goes to the debug port (DbgPrint).
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */
#include "app_probe.h"

#define TAG "[cwp] "

static HWND main_window, second_window, doomed_window;
static DWORD main_thread;
/* The hooks and the procedure that saw the watched message, in order. */
static char calls[32];
static int ncalls;
static UINT watched;
static struct {
    int code;
    WPARAM sent_by_this_thread;
    UINT message;
    WPARAM wparam;
    LPARAM lparam;
    HWND hwnd;
    DWORD thread;
} seen;
static struct {
    LRESULT result;
    UINT message;
    WPARAM wparam;
    LPARAM lparam;
} seen_ret;
static char text[32];
static BOOL record_create, record_activate;
static char creates[160], activations[32];

static void mark(char c)
{
    if (ncalls < (int)sizeof calls - 1) calls[ncalls++] = c;
    calls[ncalls] = 0;
}

static void reset(UINT message)
{
    ncalls = 0;
    calls[0] = 0;
    watched = message;
    memset(&seen, 0, sizeof seen);
    memset(&seen_ret, 0, sizeof seen_ret);
}

/* `in` in ASCII, "(null)" or "#atom" for what is not a string. */
static void ascii(char *out, int size, const WCHAR *in)
{
    int i;
    if (!in) {
        lstrcpynA(out, "(null)", size);
        return;
    }
    if (IS_INTRESOURCE(in)) {
        wsprintfA(out, "#%u", (unsigned)(ULONG_PTR)in);
        return;
    }
    for (i = 0; i < size - 1 && in[i]; ++i)
        out[i] = (char)in[i];
    out[i] = 0;
}

static void append(char *out, int size, const char *what)
{
    int length = lstrlenA(out);
    lstrcpynA(out + length, what, size - length);
}

static LRESULT CALLBACK hook_a(int code, WPARAM wparam, LPARAM lparam)
{
    CWPSTRUCT *cwp = (CWPSTRUCT *)lparam;

    if (cwp->message == watched) {
        mark('a');
        seen.code = code;
        seen.sent_by_this_thread = wparam;
        seen.message = cwp->message;
        seen.wparam = cwp->wParam;
        seen.lparam = cwp->lParam;
        seen.hwnd = cwp->hwnd;
        seen.thread = GetCurrentThreadId();
        if (cwp->message == WM_SETTEXT) ascii(text, sizeof text, (const WCHAR *)cwp->lParam);
        if (cwp->hwnd == doomed_window) DestroyWindow(cwp->hwnd);
    }
    if (record_create && (cwp->message == WM_NCCREATE || cwp->message == WM_CREATE)) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)cwp->lParam;
        char name[32], class_name[32], line[96];
        ascii(name, sizeof name, cs->lpszName);
        ascii(class_name, sizeof class_name, cs->lpszClass);
        wsprintfA(line, "%s%s '%s' '%s' %dx%d", creates[0] ? ", " : "",
                  cwp->message == WM_NCCREATE ? "WM_NCCREATE" : "WM_CREATE", name, class_name, cs->cx, cs->cy);
        append(creates, sizeof creates, line);
    }
    if (record_activate && cwp->message == WM_ACTIVATE) {
        char line[8];
        wsprintfA(line, "%s%c%u", activations[0] ? " " : "",
                  cwp->hwnd == main_window ? 'm' : cwp->hwnd == second_window ? 's' : 'o',
                  (unsigned)LOWORD(cwp->wParam));
        append(activations, sizeof activations, line);
    }
    return CallNextHookEx(0, code, wparam, lparam);
}

static LRESULT CALLBACK hook_b(int code, WPARAM wparam, LPARAM lparam)
{
    if (((CWPSTRUCT *)lparam)->message == watched) mark('b');
    return CallNextHookEx(0, code, wparam, lparam);
}

static LRESULT CALLBACK hook_r(int code, WPARAM wparam, LPARAM lparam)
{
    CWPRETSTRUCT *cwpr = (CWPRETSTRUCT *)lparam;

    if (cwpr->message == watched) {
        mark('r');
        seen_ret.result = cwpr->lResult;
        seen_ret.message = cwpr->message;
        seen_ret.wparam = cwpr->wParam;
        seen_ret.lparam = cwpr->lParam;
    }
    return CallNextHookEx(0, code, wparam, lparam);
}

static LRESULT CALLBACK hook_s(int code, WPARAM wparam, LPARAM lparam)
{
    if (((CWPRETSTRUCT *)lparam)->message == watched) mark('s');
    return CallNextHookEx(0, code, wparam, lparam);
}

static LRESULT CALLBACK proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == watched) mark('p');
    switch (message) {
    case WM_APP + 1:
        return 42;
    case WM_APP + 2:
        return 0x55;
    case WM_APP + 3:
        return 0x66;
    case WM_APP + 7:
        return 0x77;
    }
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

static void pump(void)
{
    MSG msg;
    while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void wait(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(GetTickCount() - end) < 0) {
        pump();
        Sleep(10);
    }
}

static HHOOK hook(int id, HOOKPROC procedure)
{
    HHOOK hook = SetWindowsHookExW(id, procedure, 0, main_thread);
    if (!hook) {
        DbgPrint(TAG "FAIL: SetWindowsHookExW(%d): %lu\n", id, GetLastError());
        DbgPrint(TAG "done\n");
        ExitProcess(1);
    }
    return hook;
}

static DWORD WINAPI sender(void *argument)
{
    (void)argument;
    SendMessageW(main_window, WM_APP + 4, 3, 4);
    return 0;
}

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW wc = {0};
    HINSTANCE instance = GetModuleHandleW(0);
    HHOOK a, b, r, s;
    HWND child;
    HANDLE thread;
    LRESULT result;

    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    main_thread = GetCurrentThreadId();
    wc.lpfnWndProc = proc;
    wc.hInstance = instance;
    wc.lpszClassName = L"MinoCwp";
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassW(&wc)) ExitProcess(1);
    main_window = CreateWindowExW(0, L"MinoCwp", L"Main", WS_POPUP | WS_VISIBLE, 0, 0, 400, 300, 0, 0, instance, 0);
    if (!main_window) ExitProcess(2);
    SetForegroundWindow(main_window);
    wait(200);

    a = hook(WH_CALLWNDPROC, hook_a);
    reset(WM_APP + 1);
    result = SendMessageW(main_window, WM_APP + 1, 7, 9);
    DbgPrint(TAG "SendMessage: the hook saw code %d, sent by this thread %u, message %x wParam %u lParam %ld, "
                 "its window %d; called %s, result %ld\n",
             seen.code, (unsigned)seen.sent_by_this_thread, seen.message, (unsigned)seen.wparam, (long)seen.lparam,
             seen.hwnd == main_window, calls, (long)result);

    reset(WM_SETTEXT);
    lstrcpynA(text, "(not seen)", sizeof text);
    SendMessageW(main_window, WM_SETTEXT, 0, (LPARAM)L"Mino");
    DbgPrint(TAG "WM_SETTEXT: the hook read '%s'; called %s\n", text, calls);

    record_create = TRUE;
    child = CreateWindowExW(0, L"MinoCwp", L"Child", WS_POPUP, 10, 20, 50, 40, main_window, 0, instance, 0);
    record_create = FALSE;
    DbgPrint(TAG "CreateWindowEx: %s\n", creates[0] ? creates : "(nothing seen)");
    DestroyWindow(child);

    r = hook(WH_CALLWNDPROCRET, hook_r);
    reset(WM_APP + 2);
    result = SendMessageW(main_window, WM_APP + 2, 5, 6);
    DbgPrint(TAG "WH_CALLWNDPROCRET: called %s; it saw lResult %lx, message %x wParam %u lParam %ld\n", calls,
             (long)seen_ret.result, seen_ret.message, (unsigned)seen_ret.wparam, (long)seen_ret.lparam);

    b = hook(WH_CALLWNDPROC, hook_b);
    s = hook(WH_CALLWNDPROCRET, hook_s);
    reset(WM_APP + 3);
    result = SendMessageW(main_window, WM_APP + 3, 0, 0);
    DbgPrint(TAG "two hooks of each type: called %s; the second RET hook saw lResult %lx, wParam %u\n", calls,
             (long)seen_ret.result, (unsigned)seen_ret.wparam);
    UnhookWindowsHookEx(b);
    UnhookWindowsHookEx(s);

    reset(WM_APP + 4);
    thread = CreateThread(0, 0, sender, 0, 0, 0);
    while (thread && MsgWaitForMultipleObjects(1, &thread, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1)
        pump();
    DbgPrint(TAG "from another thread: called %s; the hook ran in the window's thread %d, wParam %u\n", calls,
             seen.thread == main_thread, (unsigned)seen.sent_by_this_thread);
    if (thread) CloseHandle(thread);

    reset(WM_APP + 5);
    PostMessageW(main_window, WM_APP + 5, 0, 0);
    pump();
    DbgPrint(TAG "a posted message: called %s\n", calls);

    second_window = CreateWindowExW(0, L"MinoCwp", L"Second", WS_POPUP, 450, 0, 100, 100, 0, 0, instance, 0);
    record_activate = TRUE;
    ShowWindow(second_window, SW_SHOW);
    record_activate = FALSE;
    DbgPrint(TAG "activation: WM_ACTIVATE %s\n", activations[0] ? activations : "(nothing seen)");

    doomed_window = CreateWindowExW(0, L"MinoCwp", L"Doomed", WS_POPUP, 0, 0, 50, 50, 0, 0, instance, 0);
    reset(WM_APP + 7);
    result = SendMessageW(doomed_window, WM_APP + 7, 0, 0);
    DbgPrint(TAG "a hook that destroys the window: called %s, result %lx, the window %s\n", calls, (long)result,
             IsWindow(doomed_window) ? "lives" : "is gone");

    UnhookWindowsHookEx(a);
    UnhookWindowsHookEx(r);
    reset(WM_APP + 6);
    SendMessageW(main_window, WM_APP + 6, 0, 0);
    DbgPrint(TAG "unhooked: called %s\n", calls);

    DestroyWindow(second_window);
    DestroyWindow(main_window);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

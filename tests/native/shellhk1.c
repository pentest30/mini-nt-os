/*
 * The shell hooks and the minimized windows of a shell: a Win32 program
 * (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's user32,
 * which the scenario `shell-hooks` puts on the boot disk in the place of
 * winlogon.exe. Explorer's taskbar showed no button: its task list
 * registers for the shell hooks (RegisterShellHookWindow, then the
 * registered message "SHELLHOOK" on each top-level window shown, activated,
 * renamed, hidden or destroyed), and win32k had none. A minimized window
 * went to the bottom left of the screen, under the taskbar: explorer asks
 * for ARW_HIDE (SPI_SETMINIMIZEDMETRICS), which win32k did not take. As
 * ReactOS (desktop.c: IntRegisterShellHookWindow, co_IntShellHookNotify;
 * winpos.c, window.c, focus.c: UpdateShellHook; simplecall.c; sysparams.c):
 * 1. RegisterShellHookWindow for a window of another thread; SetTaskmanWindow,
 *    read back by GetTaskmanWindow;
 * 2. an application window shown: HSHELL_WINDOWCREATED and
 *    HSHELL_WINDOWACTIVATED for it;
 * 3. its title changed: HSHELL_REDRAW;
 * 4. hidden: HSHELL_WINDOWDESTROYED;
 * 5. a tool window and an owned window shown: nothing for them;
 * 6. destroyed: HSHELL_WINDOWDESTROYED;
 * 7. once deregistered, nothing more;
 * 8. SPI_GETMINIMIZEDMETRICS and SPI_SETMINIMIZEDMETRICS (SM_ARRANGE follows);
 *    with ARW_HIDE, a minimized window goes to (-32000, -32000);
 * 9. SwitchToThisWindow(TRUE), what a taskbar's button calls (ReactOS
 *    explorer: HandleTaskItemClick): the minimized window is restored, on
 *    the screen again;
 * 10. ShowWindowAsync of another thread's window, what a taskbar's button
 *    does to minimize the active window: minimized, then restored
 *    (WM_ASYNC_SHOWWINDOW, handled by win32k in the window's thread).
 * Then the keys of the Start menu (hotkey.c: co_UserProcessHotKeys), which
 * neither Ctrl+Esc nor the Windows key opened: explorer's taskbar opens it
 * on HSHELL_TASKMAN, which win32k never sent. With a shell window
 * (SetShellWindow) and another window in front, the scenario types, each
 * time followed by Space:
 * 11. Ctrl+Esc: HSHELL_TASKMAN, SC_TASKLIST to the shell window, no Esc key
 *    in front;
 * 12. the Windows key alone: the same, and its release still a key in front;
 *    it is a hot key of the system, which RegisterHotKey refuses;
 * 13. Win+R, a hot key of the window in front: only that;
 * 14. the Windows key and Esc eaten by a low-level keyboard hook, as a
 *    full-screen game does: nothing for either;
 * 15. the shell window destroyed: nothing but the key;
 * 16. another shell window (explorer started again): the Windows key as in 12.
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
typedef void *HWND;
typedef void *HWINSTA;
typedef void *HDESK;
typedef unsigned int WPARAM;
typedef long LPARAM;
typedef long LRESULT;
typedef unsigned short WCHAR;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT(__stdcall *HOOKPROC)(int, WPARAM, LPARAM);

typedef struct {
    LONG left, top, right, bottom;
} RECT;

typedef struct {
    LONG x, y;
} POINT;

typedef struct {
    UINT style;
    WNDPROC proc;
    int class_extra, window_extra;
    HANDLE instance, icon, cursor, background;
    const WCHAR *menu, *name;
} WNDCLASSW;

typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;

typedef struct {
    UINT cbSize;
    int iWidth, iHorzGap, iVertGap, iArrange;
} MINIMIZEDMETRICS;

typedef struct {
    DWORD vkCode, scanCode, flags, time;
    UINT dwExtraInfo;
} KBDLLHOOKSTRUCT;

#define HSHELL_WINDOWCREATED 1
#define HSHELL_WINDOWDESTROYED 2
#define HSHELL_WINDOWACTIVATED 4
#define HSHELL_REDRAW 6
#define HSHELL_TASKMAN 7
#define SPI_GETMINIMIZEDMETRICS 0x002B
#define SPI_SETMINIMIZEDMETRICS 0x002C
#define SM_ARRANGE 56
#define ARW_HIDE 0x0008
#define SW_HIDE 0
#define SW_SHOW 5
#define SW_MINIMIZE 6
#define SW_RESTORE 9
#define WM_DESTROY 0x0002
#define WM_CLOSE 0x0010
#define WM_KEYDOWN 0x0100
#define WM_KEYUP 0x0101
#define WM_SYSCOMMAND 0x0112
#define WM_HOTKEY 0x0312
#define SC_TASKLIST 0xF130
#define VK_ESCAPE 0x1B
#define VK_SPACE 0x20
#define VK_LWIN 0x5B
#define MOD_WIN 0x0008
#define WH_KEYBOARD_LL 13
#define HC_ACTION 0
#define KLF_ACTIVATE 0x00000001
#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_POPUP 0x80000000
#define WS_EX_TOOLWINDOW 0x00000080
#define INFINITE 0xFFFFFFFF
#define MAXIMUM_ALLOWED 0x02000000
#define EVENTS 64
#define PM_REMOVE 0x0001

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) HANDLE __stdcall CreateEventW(void *attributes, BOOL manual, BOOL initial, const void *name);
__declspec(dllimport) HANDLE __stdcall CreateThread(void *attributes, DWORD stack, DWORD(__stdcall *start)(void *),
                                                    void *parameter, DWORD flags, DWORD *id);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) BOOL __stdcall SetEvent(HANDLE event);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE handle, DWORD milliseconds);

__declspec(dllimport) LRESULT __stdcall CallNextHookEx(HANDLE hook, int code, WPARAM w, LPARAM l);
__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                    DWORD access, void *attributes);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                         void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HANDLE menu, HANDLE instance, void *parameter);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) BOOL __stdcall DeregisterShellHookWindow(HWND window);
__declspec(dllimport) BOOL __stdcall DestroyWindow(HWND window);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) BOOL __stdcall GetMessageW(MSG *message, HWND window, UINT min, UINT max);
__declspec(dllimport) int __stdcall GetSystemMetrics(int index);
__declspec(dllimport) HWND __stdcall GetTaskmanWindow(void);
__declspec(dllimport) BOOL __stdcall GetWindowRect(HWND window, RECT *rect);
__declspec(dllimport) BOOL __stdcall IsIconic(HWND window);
__declspec(dllimport) HANDLE __stdcall LoadKeyboardLayoutW(const WCHAR *klid, UINT flags);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) void __stdcall SwitchToThisWindow(HWND window, BOOL alt_tab);
__declspec(dllimport) BOOL __stdcall PostMessageW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) void __stdcall PostQuitMessage(int code);
__declspec(dllimport) unsigned short __stdcall RegisterClassW(const WNDCLASSW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterHotKey(HWND window, int id, UINT modifiers, UINT vk);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) BOOL __stdcall RegisterShellHookWindow(HWND window);
__declspec(dllimport) UINT __stdcall RegisterWindowMessageW(const WCHAR *name);
__declspec(dllimport) HWND __stdcall GetForegroundWindow(void);
__declspec(dllimport) HWND __stdcall GetFocus(void);
__declspec(dllimport) BOOL __stdcall SetForegroundWindow(HWND window);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetShellWindow(HWND window);
__declspec(dllimport) BOOL __stdcall SetTaskmanWindow(HWND window);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) HANDLE __stdcall SetWindowsHookExW(int id, HOOKPROC procedure, HANDLE module, DWORD thread);
__declspec(dllimport) BOOL __stdcall SetWindowTextW(HWND window, const WCHAR *text);
__declspec(dllimport) BOOL __stdcall ShowWindow(HWND window, int command);
__declspec(dllimport) BOOL __stdcall ShowWindowAsync(HWND window, int command);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void *pv, UINT win_ini);
__declspec(dllimport) BOOL __stdcall UnhookWindowsHookEx(HANDLE hook);

static HDESK desktop;
static HANDLE instance, listener_ready;
static HWND listener, other;
static UINT shell_message;
static BOOL registered, taskman_set;

/* What the shell hook window received: HSHELL_* code and window. */
static volatile LONG event_count;
static volatile LONG event_code[EVENTS];
static volatile LONG event_window[EVENTS];

static LRESULT __stdcall listener_proc(HWND window, UINT message, WPARAM w, LPARAM l)
{
    if (shell_message && message == shell_message) {
        LONG at = event_count;
        if (at < EVENTS) {
            event_code[at] = (LONG)w;
            event_window[at] = l;
            event_count = at + 1;
        }
        return 0;
    }
    if (message == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, w, l);
}

static LRESULT __stdcall plain_proc(HWND window, UINT message, WPARAM w, LPARAM l)
{
    return DefWindowProcW(window, message, w, l);
}

/* What the keys of a step gave this thread: WM_SYSCOMMAND SC_TASKLIST to the
   shell window; WM_HOTKEY, Esc pressed and the Windows key released to the
   window in front; Space, the last key of each step. */
static int task_lists, hotkeys, escapes, windows_keys;
static BOOL space;

static LRESULT __stdcall shell_proc(HWND window, UINT message, WPARAM w, LPARAM l)
{
    if (message == WM_SYSCOMMAND && (w & 0xFFF0) == SC_TASKLIST) {
        task_lists++;
        return 0;
    }
    return DefWindowProcW(window, message, w, l);
}

static LRESULT __stdcall front_proc(HWND window, UINT message, WPARAM w, LPARAM l)
{
    switch (message) {
    case WM_HOTKEY:
        hotkeys++;
        return 0;
    case WM_KEYDOWN:
        escapes += w == VK_ESCAPE;
        space |= w == VK_SPACE;
        return 0;
    case WM_KEYUP:
        windows_keys += w == VK_LWIN;
        return 0;
    }
    return DefWindowProcW(window, message, w, l);
}

/* Like a full-screen game: the Windows key and Esc go no further. */
static LRESULT __stdcall no_menu_keys(int code, WPARAM w, LPARAM l)
{
    if (code == HC_ACTION) {
        DWORD key = ((const KBDLLHOOKSTRUCT *)l)->vkCode;
        if (key == VK_LWIN || key == VK_ESCAPE)
            return 1;
    }
    return CallNextHookEx(0, code, w, l);
}

static DWORD __stdcall listener_thread(void *parameter)
{
    MSG message;
    (void)parameter;
    SetThreadDesktop(desktop);
    listener = CreateWindowExW(0, L"ShellHookListener", L"listener", WS_POPUP, 0, 0, 10, 10, 0, 0, instance, 0);
    if (listener) {
        registered = RegisterShellHookWindow(listener);
        taskman_set = SetTaskmanWindow(listener) != 0;
    }
    other = CreateWindowExW(0, L"ShellHookPlain", L"Other thread", WS_OVERLAPPEDWINDOW, 500, 300, 200, 150, 0, 0,
                            instance, 0);
    ShowWindow(other, SW_SHOW);
    SetEvent(listener_ready);
    if (!listener)
        return 1;
    while (GetMessageW(&message, 0, 0, 0) > 0)
        DispatchMessageW(&message);
    return 0;
}

/* Like winlogon: the logon process, WinSta0, a desktop, on it. */
static BOOL take_a_desktop(void)
{
    HWINSTA station;

    if (!RegisterLogonProcess(GetCurrentProcessId(), 1))
        return 0;
    station = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, 0);
    if (!station || !SetProcessWindowStation(station))
        return 0;
    desktop = CreateDesktopW(L"Default", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    return desktop && SetThreadDesktop(desktop) && SwitchDesktop(desktop);
}

/* The listener had time to take what was posted to it. */
static void settle(void)
{
    Sleep(300);
}

/* How many events `code` it received for `window` since `from`. */
static int seen(LONG from, LONG code, HWND window)
{
    int found = 0;
    LONG i;
    for (i = from; i < event_count; i++)
        found += event_code[i] == code && event_window[i] == (LONG)window;
    return found;
}

/* This thread takes what waits in its queue, events included. */
static void drain(void)
{
    MSG message;
    while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
        DispatchMessageW(&message);
}

/* The scenario types the keys of `step`, then Space; what they gave. */
static void type_keys(int step, const char *what)
{
    LONG from = event_count;
    MSG message;

    task_lists = hotkeys = escapes = windows_keys = 0;
    space = 0;
    DbgPrint("[shellhook] type %d\n", step);
    while (!space && GetMessageW(&message, 0, 0, 0) > 0)
        DispatchMessageW(&message);
    settle();
    DbgPrint("[shellhook] step %d: %s: HSHELL_TASKMAN %d, SC_TASKLIST %d; in front: WM_HOTKEY %d, Esc %d, the Windows "
             "key released %d\n",
             step, what, seen(from, HSHELL_TASKMAN, 0), task_lists, hotkeys, escapes, windows_keys);
}

static HWND create_shell(void)
{
    return CreateWindowExW(0, L"ShellHookShell", L"Shell", WS_POPUP, 0, 0, 640, 480, 0, 0, instance, 0);
}

static HWND create(DWORD ex_style, DWORD style, HWND owner, const WCHAR *title)
{
    return CreateWindowExW(ex_style, L"ShellHookPlain", title, style, 100, 100, 300, 200, owner, 0, instance, 0);
}

DWORD __stdcall GuiStartup(void)
{
    WNDCLASSW listener_class = {0}, plain_class = {0}, shell_class = {0}, front_class = {0};
    MINIMIZEDMETRICS metrics = {0}, read_back = {0};
    HANDLE thread;
    HANDLE hook;
    HWND app, tool, owned, late, shell, front;
    RECT rect = {0, 0, 0, 0};
    LONG from;
    BOOL got, set, again, claimed, hotkey;
    DWORD error;
    int arrange_before;

    if (!take_a_desktop()) {
        DbgPrint("[shellhook] no desktop\n");
        ExitProcess(1);
    }
    instance = GetModuleHandleW(0);
    shell_message = RegisterWindowMessageW(L"SHELLHOOK");
    listener_class.proc = listener_proc;
    listener_class.instance = instance;
    listener_class.name = L"ShellHookListener";
    plain_class.proc = plain_proc;
    plain_class.instance = instance;
    plain_class.name = L"ShellHookPlain";
    shell_class.proc = shell_proc;
    shell_class.instance = instance;
    shell_class.name = L"ShellHookShell";
    front_class.proc = front_proc;
    front_class.instance = instance;
    front_class.name = L"ShellHookFront";
    if (!shell_message || !RegisterClassW(&listener_class) || !RegisterClassW(&plain_class) ||
        !RegisterClassW(&shell_class) || !RegisterClassW(&front_class) ||
        !LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE)) {
        DbgPrint("[shellhook] setup failed (error %lu)\n", GetLastError());
        ExitProcess(1);
    }
    DbgPrint("[shellhook] ready\n");

    /* 1. The listener, in another thread. */
    listener_ready = CreateEventW(0, 1, 0, 0);
    thread = CreateThread(0, 0, listener_thread, 0, 0, 0);
    if (!listener_ready || !thread)
        ExitProcess(1);
    WaitForSingleObject(listener_ready, INFINITE);
    DbgPrint("[shellhook] step 1: RegisterShellHookWindow %d, SetTaskmanWindow %d, GetTaskmanWindow the listener %d\n",
             registered, taskman_set, listener && GetTaskmanWindow() == listener);

    /* 2. An application window shown. */
    from = event_count;
    app = create(0, WS_OVERLAPPEDWINDOW, 0, L"Application");
    ShowWindow(app, SW_SHOW);
    settle();
    DbgPrint("[shellhook] step 2: shown: created %d, activated %d\n", seen(from, HSHELL_WINDOWCREATED, app) > 0,
             seen(from, HSHELL_WINDOWACTIVATED, app) > 0);

    /* 3. Its title. */
    from = event_count;
    SetWindowTextW(app, L"Renamed");
    settle();
    DbgPrint("[shellhook] step 3: SetWindowText: redraw %d\n", seen(from, HSHELL_REDRAW, app) > 0);

    /* 4. Hidden. */
    from = event_count;
    ShowWindow(app, SW_HIDE);
    settle();
    DbgPrint("[shellhook] step 4: hidden: destroyed %d\n", seen(from, HSHELL_WINDOWDESTROYED, app) > 0);

    /* 5. Not in a taskbar: a tool window, a window with an owner. */
    from = event_count;
    ShowWindow(app, SW_SHOW);
    tool = create(WS_EX_TOOLWINDOW, WS_OVERLAPPEDWINDOW, 0, L"Tool");
    owned = create(0, WS_OVERLAPPEDWINDOW, app, L"Owned");
    ShowWindow(tool, SW_SHOW);
    ShowWindow(owned, SW_SHOW);
    settle();
    DbgPrint("[shellhook] step 5: a tool window %d, an owned window %d\n", seen(from, HSHELL_WINDOWCREATED, tool),
             seen(from, HSHELL_WINDOWCREATED, owned));
    DestroyWindow(owned);
    DestroyWindow(tool);

    /* 6. Destroyed. */
    from = event_count;
    DestroyWindow(app);
    settle();
    DbgPrint("[shellhook] step 6: DestroyWindow: destroyed %d\n", seen(from, HSHELL_WINDOWDESTROYED, app) > 0);

    /* 7. Deregistered: nothing more. */
    again = DeregisterShellHookWindow(listener);
    from = event_count;
    late = create(0, WS_OVERLAPPEDWINDOW, 0, L"Late");
    ShowWindow(late, SW_SHOW);
    settle();
    DbgPrint("[shellhook] step 7: DeregisterShellHookWindow %d, then %ld events\n", again, event_count - from);

    /* 8. The minimized windows of a shell. */
    metrics.cbSize = sizeof metrics;
    got = SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof metrics, &metrics, 0);
    arrange_before = GetSystemMetrics(SM_ARRANGE);
    metrics.iArrange |= ARW_HIDE;
    set = SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof metrics, &metrics, 0);
    read_back.cbSize = sizeof read_back;
    SystemParametersInfoW(SPI_GETMINIMIZEDMETRICS, sizeof read_back, &read_back, 0);
    ShowWindow(late, SW_MINIMIZE);
    GetWindowRect(late, &rect);
    DbgPrint("[shellhook] step 8: GET %d, arrange %d (SM_ARRANGE %d); SET %d, read back %d (SM_ARRANGE %d); minimized at "
             "(%ld, %ld)\n",
             got, metrics.iArrange & ~ARW_HIDE, arrange_before, set, read_back.iArrange, GetSystemMetrics(SM_ARRANGE),
             rect.left, rect.top);

    /* 9. A taskbar's button: restored. */
    SwitchToThisWindow(late, 1);
    {
        MSG message;
        int round;
        for (round = 0; round < 20; round++) {
            while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
                DispatchMessageW(&message);
            if (!IsIconic(late))
                break;
            Sleep(50);
        }
    }
    GetWindowRect(late, &rect);
    DbgPrint("[shellhook] step 9: SwitchToThisWindow: minimized %d, at (%ld, %ld)\n", IsIconic(late) != 0, rect.left,
             rect.top);

    /* 10. ShowWindowAsync of another thread's window. */
    {
        BOOL minimize = ShowWindowAsync(other, SW_MINIMIZE), minimized, restore;
        settle();
        minimized = IsIconic(other) != 0;
        restore = ShowWindowAsync(other, SW_RESTORE);
        settle();
        DbgPrint("[shellhook] step 10: ShowWindowAsync of another thread's window: SW_MINIMIZE %d, minimized %d; "
                 "SW_RESTORE %d, minimized %d\n",
                 minimize != 0, minimized, restore != 0, IsIconic(other) != 0);
    }
    metrics.iArrange &= ~ARW_HIDE;
    SystemParametersInfoW(SPI_SETMINIMIZEDMETRICS, sizeof metrics, &metrics, 0);
    DestroyWindow(late);

    /* 11. Ctrl+Esc, a shell window and a window in front. Step 10 put the
       other thread's window in front: this thread first takes the
       deactivation that waits for it. win32k would otherwise apply it after
       the window below is in front, which would lose the keyboard (a defect
       of its own: docs/compat/m6-fenetres.md, step 43). */
    drain();
    again = RegisterShellHookWindow(listener);
    shell = create_shell();
    claimed = shell && SetShellWindow(shell);
    front = CreateWindowExW(0, L"ShellHookFront", L"Front", WS_OVERLAPPEDWINDOW, 100, 100, 300, 200, 0, 0, instance, 0);
    ShowWindow(front, SW_SHOW);
    SetForegroundWindow(front);
    settle();
    drain();
    DbgPrint("[shellhook] a shell window %d, the listener registered %d, the keyboard to the window in front %d\n",
             claimed, again, GetForegroundWindow() == front && GetFocus() == front);
    type_keys(11, "Ctrl+Esc");

    /* 12. The Windows key alone. */
    hotkey = RegisterHotKey(front, 1, MOD_WIN, 0);
    error = GetLastError();
    DbgPrint("[shellhook] RegisterHotKey of the Windows key alone %d, error %lu\n", hotkey, error);
    type_keys(12, "the Windows key");

    /* 13. Win+R. */
    hotkey = RegisterHotKey(front, 2, MOD_WIN, 'R');
    DbgPrint("[shellhook] RegisterHotKey of Win+R %d\n", hotkey);
    type_keys(13, "Win+R");

    /* 14. Both, eaten by a hook. */
    hook = SetWindowsHookExW(WH_KEYBOARD_LL, no_menu_keys, instance, 0);
    DbgPrint("[shellhook] a low-level hook %d\n", hook != 0);
    type_keys(14, "both keys eaten");
    UnhookWindowsHookEx(hook);

    /* 15. No shell. */
    DestroyWindow(shell);
    SetForegroundWindow(front);
    type_keys(15, "the Windows key without a shell");

    /* 16. Another shell. */
    shell = create_shell();
    claimed = shell && SetShellWindow(shell);
    DbgPrint("[shellhook] another shell window %d\n", claimed);
    type_keys(16, "the Windows key");
    DestroyWindow(front);
    DestroyWindow(shell);

    PostMessageW(listener, WM_CLOSE, 0, 0);
    WaitForSingleObject(thread, INFINITE);
    DbgPrint("[shellhook] done\n");
    ExitProcess(0);
    return 0;
}

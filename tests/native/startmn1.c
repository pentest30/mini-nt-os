/*
 * The Start menu by the keyboard: a Win32 program (subsystem WINDOWS),
 * compiled with MinGW and linked to ReactOS's user32, which the scenario
 * `start-menu-keys` starts from explorer's Run box (Win+R), in the user's
 * session. Neither Ctrl+Esc nor the Windows key opened the menu: win32k did
 * not send HSHELL_TASKMAN to the shell hook windows, which is what makes
 * explorer's taskbar open it (taskswnd.cpp), and had no hot key for the
 * Windows key alone.
 *
 * The program watches the menu (shell32's "BaseBar" window, visible or not)
 * and says what to type; QEMU types it. In each round a key must open the
 * menu, then Esc must close it and give the foreground back to the window
 * that had it:
 * 1. Ctrl+Esc, this program's window in front;
 * 2. the Windows key, this program's window in front;
 * 3. Ctrl+Esc, the desktop in front (the shell window, of another thread
 *    than the taskbar's);
 * 4. the Windows key, the desktop in front;
 * 5. the same, the menu closed by the Windows key itself.
 * Before them, the menu must be closed: Win+R, which started the program, is
 * not the Windows key alone. After them, the Windows key once more: the menu
 * stays open for the pixels of the scenario.
 *
 * A round that fails goes on to the next: the log says which key did
 * nothing. Built by `cargo xtask` (xtask/src/native.rs) without a C runtime.
 */
#include "app_probe.h"

/* How long the menu may take: explorer reads its items and icons from the
   disk the first time. */
#define OPEN_MS 60000
#define CLOSE_MS 15000

static BOOL same(const WCHAR *a, const WCHAR *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static BOOL CALLBACK find_menu(HWND window, LPARAM argument)
{
    WCHAR name[32] = {0};
    GetClassNameW(window, name, 32);
    if (!same(name, L"BaseBar") || !IsWindowVisible(window))
        return TRUE;
    *(HWND *)argument = window;
    return FALSE;
}

static BOOL menu_is_open(void)
{
    HWND menu = 0;
    EnumWindows(find_menu, (LPARAM)&menu);
    return menu != 0;
}

/* This thread's messages taken for `milliseconds`: it answers the messages
   that activate and deactivate its window. */
static void pump(DWORD milliseconds)
{
    DWORD start = GetTickCount();
    MSG message;
    do {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
            DispatchMessageW(&message);
        Sleep(20);
    } while (GetTickCount() - start < milliseconds);
}

/* Waits until the menu is `open`, `limit` ms at most; whether it is. */
static BOOL wait_menu(BOOL open, DWORD limit)
{
    DWORD start = GetTickCount();
    while (menu_is_open() != open) {
        if (GetTickCount() - start > limit)
            return FALSE;
        pump(100);
    }
    return TRUE;
}

/* The window in front is of class `name` within `limit` ms: the menu takes
   the keyboard through the taskbar, just after it shows. */
static BOOL wait_front(const WCHAR *name, DWORD limit)
{
    DWORD start = GetTickCount();
    for (;;) {
        WCHAR front[32] = {0};
        GetClassNameW(GetForegroundWindow(), front, 32);
        if (same(front, name))
            return TRUE;
        if (GetTickCount() - start > limit)
            return FALSE;
        pump(100);
    }
}

/* Round `number`: `key`, then `closer`, with a window of class `front` in
   front. */
static void round_of(int number, const char *key, const char *closer, const WCHAR *front)
{
    BOOL before = wait_front(front, 5000), opened, taskbar, closed, back;

    DbgPrint("[start] round %d: %s, its window in front %d\n", number, key, before);
    DbgPrint("[start] type %d open\n", number);
    opened = wait_menu(TRUE, OPEN_MS);
    taskbar = opened && wait_front(L"Shell_TrayWnd", 5000);
    DbgPrint("[start] round %d: the menu open %d, the taskbar in front %d\n", number, opened, taskbar);
    pump(500);
    DbgPrint("[start] type %d close\n", number);
    closed = wait_menu(FALSE, CLOSE_MS);
    back = wait_front(front, 5000);
    /* `opened` too: a menu that never opened is closed. */
    DbgPrint("[start] round %d: closed by %s %d, its window in front again %d\n", number, closer, opened && closed,
             opened && back);
}

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM w, LPARAM l)
{
    return DefWindowProcW(window, message, w, l);
}

DWORD __stdcall GuiStartup(void)
{
    static const WCHAR program[] = L"StartMenuKeys", progman[] = L"Progman";
    WNDCLASSW class_info = {0};
    HWND window;

    class_info.lpfnWndProc = window_proc;
    class_info.hInstance = GetModuleHandleW(0);
    class_info.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    class_info.lpszClassName = program;
    app_check(RegisterClassW(&class_info) != 0, "RegisterClassW");
    window = CreateWindowExW(0, program, L"Start menu keys", WS_OVERLAPPEDWINDOW, 500, 200, 300, 200, 0, 0,
                             class_info.hInstance, 0);
    app_check(window != 0, "CreateWindowExW");
    ShowWindow(window, SW_SHOW);
    SetForegroundWindow(window);
    pump(2000);
    DbgPrint("[start] ready: after Win+R, the menu open %d\n", menu_is_open());

    round_of(1, "Ctrl+Esc", "Esc", program);
    round_of(2, "the Windows key", "Esc", program);

    ShowWindow(window, SW_HIDE);
    SetForegroundWindow(GetShellWindow());
    round_of(3, "Ctrl+Esc", "Esc", progman);
    round_of(4, "the Windows key", "Esc", progman);
    round_of(5, "the Windows key", "the Windows key", progman);

    DbgPrint("[start] type 6 open\n");
    DbgPrint("[start] done: the menu open %d\n", wait_menu(TRUE, OPEN_MS));
    ExitProcess(0);
    return 0;
}

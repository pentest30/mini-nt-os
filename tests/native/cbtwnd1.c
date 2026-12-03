/* The WND that a WH_CBT hook reads at HCBT_CREATEWND: a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32
   and user32, which the scenario `cbt-hook-wnd` puts on the boot disk in
   the place of winlogon.exe. user32 reads a window's WND in the desktop
   heap itself (GetWindowLong, GetClassLong, GetProp,
   GetWindowThreadProcessId): the hook, called before any message, must
   find it written. win32k wrote it at the first change of the window
   (its name, its class menu, its rectangle), after the hook for a window
   without a name: the hook read a zeroed WND. A window of WinMerge 2.12.4's
   menus (#32768, which TrackPopupMenu creates without a name) made user32
   say "Assertion failed: Ptr != NULL" (DesktopPtrToUser of the WND's class,
   include/user_x.h line 20) and "Outside Access and Denied!" (GetWindowLong
   of GWL_WNDPROC: TestWindowProcess saw no thread in the WND), where MFC's
   hook looks at each window it is given. In the hook, for:
   1. a window of the program's class created without a name: its style
      is the one of the CBT_CREATEWND, its procedure the class's (no
      error), its class atom the one RegisterClass gave, its thread and
      process the program's, no property;
   2. the window #32768 of TrackPopupMenuEx (the owner ends the menu at its
      first WM_ENTERIDLE): the same, with the menu's procedure (not
      NULL) and the atom 0x8000.
   Each step goes to the debug port (DbgPrint); the scenario forbids
   user32's two messages. The program ends with 0.

   Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
   -nostdlib, entry point GuiStartup. */
#include "app_probe.h"

#define TAG "[cbtwnd] "

static const WCHAR class_name[] = L"CbtWndTest";
static const WCHAR property_name[] = L"CbtWndProperty";

/* What the hook saw of the last window. */
static struct {
    DWORD calls;
    WCHAR class_name[16];
    BOOL style;
    LONG procedure;
    DWORD procedure_error;
    DWORD atom;
    BOOL thread, process;
    HANDLE property;
} seen;

static void see(HWND window, const CREATESTRUCTW *create)
{
    ++seen.calls;
    seen.class_name[0] = 0;
    GetClassNameW(window, seen.class_name, 16);
    seen.style = GetWindowLongW(window, GWL_STYLE) == create->style;
    SetLastError(0);
    seen.procedure = GetWindowLongW(window, GWL_WNDPROC);
    seen.procedure_error = GetLastError();
    seen.atom = GetClassLongW(window, GCW_ATOM);
    DWORD process = 0;
    seen.thread = GetWindowThreadProcessId(window, &process) == GetCurrentThreadId();
    seen.process = process == GetCurrentProcessId();
    seen.property = GetPropW(window, property_name);
}

static LRESULT CALLBACK hook(int code, WPARAM w_param, LPARAM l_param)
{
    if (code == HCBT_CREATEWND) see((HWND)w_param, ((CBT_CREATEWNDW *)l_param)->lpcs);
    return CallNextHookEx(0, code, w_param, l_param);
}

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM w_param, LPARAM l_param)
{
    /* The menu waits for input: it is ended. */
    if (message == WM_ENTERIDLE && w_param == MSGF_MENU) EndMenu();
    return DefWindowProcW(window, message, w_param, l_param);
}

/* What the hook saw, against the procedure and the atom expected (a
   procedure of 0: any but NULL). */
static void report(const char *step, LONG procedure, DWORD atom)
{
    char name[16];
    unsigned int i = 0;
    for (; i < 15 && seen.class_name[i]; ++i) name[i] = (char)seen.class_name[i];
    name[i] = 0;
    BOOL procedure_seen = procedure ? seen.procedure == procedure : seen.procedure != 0;
    DbgPrint(TAG "%s: called %lu, class %s, style %d, procedure %d (error %lu), atom %d, thread %d, process %d, "
                 "property %d\n",
             step, seen.calls, name, seen.style, procedure_seen, seen.procedure_error, seen.atom == atom,
             seen.thread, seen.process, seen.property != 0);
}

DWORD WINAPI GuiStartup(void)
{
    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    WNDCLASSW wc = {0};
    HINSTANCE module = GetModuleHandleW(0);
    wc.lpfnWndProc = window_proc;
    wc.hInstance = module;
    wc.lpszClassName = class_name;
    ATOM atom = RegisterClassW(&wc);
    app_check(atom != 0, "RegisterClassW");
    HHOOK cbt = SetWindowsHookExW(WH_CBT, hook, 0, GetCurrentThreadId());
    app_check(cbt != 0, "SetWindowsHookExW");

    /* 1. A window without a name. */
    HWND window = CreateWindowExW(0, class_name, 0, WS_OVERLAPPEDWINDOW, 10, 20, 300, 200, 0, 0, module, 0);
    app_check(window != 0, "CreateWindowExW");
    report("step 1: a window without a name", (LONG)(ULONG_PTR)window_proc, atom);

    /* 2. TrackPopupMenuEx's window. */
    HMENU menu = CreatePopupMenu();
    app_check(menu && AppendMenuW(menu, MF_STRING, 0x101, L"Item"), "the menu");
    ShowWindow(window, SW_SHOW);
    seen.calls = 0;
    BOOL chosen = TrackPopupMenuEx(menu, TPM_RETURNCMD, 50, 60, window, 0);
    report("step 2: the menu's window", 0, 0x8000);
    DbgPrint(TAG "step 2: TrackPopupMenuEx %d\n", chosen);

    UnhookWindowsHookEx(cbt);
    DestroyMenu(menu);
    DestroyWindow(window);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

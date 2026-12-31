/* FindWindow and FindWindowEx: a Win32 program (subsystem WINDOWS), compiled
   with MinGW and linked to ReactOS's kernel32 and user32, which the scenario
   `find-window` puts on the boot disk in the place of winlogon.exe. win32k
   had no NtUserFindWindowEx: each search found nothing. Explorer looks for
   its own taskbar and desktop that way before it minimizes every window
   ("show desktop"), and shell32 for the taskbar before it adds an icon near
   the clock.

   The program opens two windows of one class (the second above the first),
   children in the first, and a message-only window, then searches:
   1. by class, by title, by both, whatever the case, in ANSI, by atom;
   2. the next one, after a window, in the Z order;
   3. the children of a window, which FindWindow must not find;
   4. message-only windows: under HWND_MESSAGE, and without a parent once no
      top-level window matches;
   5. what does not exist: a class, a parent, a window to go on after, a
      window destroyed.
   What each search must give is what Windows 11 gave the same program, on
   2026-12-31 (without its first lines, for a desktop).
   Each step goes to the debug port (DbgPrint), where the scenario looks for
   it. The program ends with 0.

   Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
   -nostdlib, entry point GuiStartup. */
#include "app_probe.h"

#define TAG "[findwnd] "

static const WCHAR class_name[] = L"FindWndTest", child_class[] = L"FindWndChild", message_class[] = L"FindWndMessage";
static int failures;

/* The search must give `wanted`, and `error`: 0, left as it was. */
static void expect(HWND found, HWND wanted, DWORD error, const char *what)
{
    DWORD last = GetLastError();
    if (found != wanted || last != error) {
        failures++;
        DbgPrint(TAG "FAIL %s: %p, error %lu (%p, error %lu expected)\n", what, found, last, wanted, error);
    }
    SetLastError(0);
}

static ATOM add_class(const WCHAR *name)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = name;
    ATOM atom = RegisterClassW(&wc);
    app_check(atom != 0, "RegisterClassW");
    return atom;
}

static HWND add_window(const WCHAR *class, const WCHAR *title, DWORD style, HWND parent)
{
    HWND window = CreateWindowExW(0, class, title, style, 10, 20, 300, 200, parent, 0, GetModuleHandleW(0), 0);
    app_check(window != 0, "CreateWindowExW");
    return window;
}

DWORD WINAPI GuiStartup(void)
{
    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    ATOM atom = add_class(class_name);
    add_class(child_class);
    add_class(message_class);
    HWND first = add_window(class_name, L"First window", WS_OVERLAPPEDWINDOW, 0);
    HWND second = add_window(class_name, L"Second window", WS_OVERLAPPEDWINDOW, 0);
    HWND untitled = add_window(child_class, 0, WS_CHILD, first);
    HWND child = add_window(child_class, L"A child", WS_CHILD, first);
    HWND message = add_window(message_class, L"For messages", 0, HWND_MESSAGE);
    app_check(GetWindow(second, GW_HWNDNEXT) == first, "the second window above the first");
    app_check(GetWindow(first, GW_CHILD) == child || GetWindow(first, GW_CHILD) == untitled, "the children");
    SetLastError(0);

    expect(FindWindowW(class_name, 0), second, 0, "a class");
    expect(FindWindowW(L"FINDWNDtest", 0), second, 0, "a class in another case");
    expect(FindWindowW((LPCWSTR)(ULONG_PTR)atom, 0), second, 0, "a class by its atom");
    expect(FindWindowW(0, L"First window"), first, 0, "a title");
    expect(FindWindowW(0, L"FIRST WINDOW"), first, 0, "a title in another case");
    expect(FindWindowW(class_name, L"First window"), first, 0, "a class and a title");
    expect(FindWindowA("FindWndTest", "First window"), first, 0, "in ANSI");
    expect(FindWindowW(class_name, L"First"), 0, 0, "the start of a title");
    expect(FindWindowW(child_class, L"First window"), 0, 0, "the title of another class");
    DbgPrint(TAG "step 1: classes and titles\n");

    expect(FindWindowExW(0, second, class_name, 0), first, 0, "after the second window");
    expect(FindWindowExW(0, first, class_name, 0), 0, 0, "after the first window");
    expect(FindWindowExW(GetDesktopWindow(), 0, class_name, 0), second, 0, "under the desktop");
    app_check(SetWindowPos(first, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "SetWindowPos");
    SetLastError(0);
    expect(FindWindowW(class_name, 0), first, 0, "the first window, brought to the top");
    DbgPrint(TAG "step 2: the next one, in the Z order\n");

    expect(FindWindowW(child_class, 0), 0, 0, "a child, without its parent");
    expect(FindWindowW(0, L"A child"), 0, 0, "a child's title, without its parent");
    expect(FindWindowExW(first, 0, child_class, L"A child"), child, 0, "a child");
    expect(FindWindowExW(first, 0, 0, L""), untitled, 0, "a child without a title");
    expect(FindWindowExW(first, 0, 0, 0), GetWindow(first, GW_CHILD), 0, "any child");
    expect(FindWindowExW(second, 0, 0, 0), 0, 0, "a child of a window without one");
    DbgPrint(TAG "step 3: children\n");

    expect(FindWindowExW(HWND_MESSAGE, 0, message_class, 0), message, 0, "a message-only window");
    expect(FindWindowExW(HWND_MESSAGE, 0, class_name, 0), 0, 0, "a top-level window among them");
    expect(FindWindowW(message_class, 0), message, 0, "a message-only window, without a parent");
    expect(FindWindowExW(GetDesktopWindow(), 0, message_class, 0), 0, 0, "a message-only window under the desktop");
    DbgPrint(TAG "step 4: message-only windows\n");

    expect(FindWindowW(L"FindWndNobody", 0), 0, 0, "a class that nobody registered");
    expect(FindWindowW((LPCWSTR)0xC7F1, 0), 0, 0, "the atom of nothing");
    expect(FindWindowW(L"", 0), 0, ERROR_INVALID_NAME, "a class without a name");
    expect(FindWindowExW((HWND)0x12345678, 0, class_name, 0), 0, ERROR_INVALID_WINDOW_HANDLE, "an unknown parent");
    expect(FindWindowExW(0, (HWND)0x12345678, class_name, 0), 0, ERROR_INVALID_WINDOW_HANDLE, "after an unknown window");
    expect(FindWindowExW(0, child, class_name, 0), 0, 0, "after a window of another parent");
    expect(FindWindowExW(0, second, message_class, 0), 0, 0, "a message-only window, after a top-level one");
    app_check(DestroyWindow(first), "DestroyWindow");
    SetLastError(0);
    expect(FindWindowW(class_name, L"First window"), 0, 0, "a window destroyed");
    expect(FindWindowW(class_name, 0), second, 0, "the one that is left");
    DbgPrint(TAG "step 5: what does not exist\n");
    if (!failures) DbgPrint(TAG "done\n");
    ExitProcess(failures != 0);
    return 0;
}

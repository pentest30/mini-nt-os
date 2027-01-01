/* SetCursorPos (NtUserCallTwoParam, TWOPARAM_ROUTINE_SETCURSORPOS): a Win32
   program (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's
   user32, which the scenario `set-cursor-pos` puts on the boot disk in the
   place of winlogon.exe. win32k did not know the routine: SetCursorPos gave
   FALSE and the cursor stayed where it was. The answers expected are those of
   Windows 11 to the same calls:
   1. the cursor goes to the point, and GetCursorPos gives it back;
   2. a point off the screen is brought back to its nearest edge;
   3. the window under the cursor gets one WM_MOUSEMOVE, in its own
      coordinates; and one again for the same point;
   4. a window that captures the mouse gets it wherever the cursor goes;
   5. a thread whose desktop is not the input desktop is refused (FALSE, the
      last error unchanged), and the cursor stays.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[setcur] "

static int failures;

static void same(const char *what, int got, int expected)
{
    if (got == expected) return;
    DbgPrint(TAG "FAIL %s: %d, expected %d\n", what, got, expected);
    ++failures;
}

static void step(const char *what)
{
    if (failures) ExitProcess(1);
    DbgPrint(TAG "%s\n", what);
}

/* SetCursorPos(x, y), which must succeed and leave the cursor at (at_x, at_y). */
static void set(int x, int y, int at_x, int at_y)
{
    POINT point = {-7, -7};
    SetLastError(1234);
    same("SetCursorPos", SetCursorPos(x, y), TRUE);
    same("its last error", (int)GetLastError(), 1234);
    same("GetCursorPos", GetCursorPos(&point), TRUE);
    same("x", point.x, at_x);
    same("y", point.y, at_y);
}

static int moves;
static int last_x, last_y;

static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_MOUSEMOVE) {
        ++moves;
        last_x = (short)LOWORD(lparam);
        last_y = (short)HIWORD(lparam);
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

/* Takes the messages of the thread for a while, counting the moves from 0. */
static void messages(void)
{
    MSG message;
    moves = 0;
    for (int i = 0; i < 20; ++i) {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        Sleep(10);
    }
}

static DWORD WINAPI elsewhere(void *desktop)
{
    same("SetThreadDesktop", SetThreadDesktop(desktop), TRUE);
    SetLastError(1234);
    same("SetCursorPos from another desktop", SetCursorPos(10, 10), FALSE);
    same("its last error", (int)GetLastError(), 1234);
    return 0;
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started\n");
    app_desktop();
    int right = GetSystemMetrics(SM_CXSCREEN) - 1, bottom = GetSystemMetrics(SM_CYSCREEN) - 1;

    set(300, 200, 300, 200);
    set(301, 200, 301, 200);
    step("step 1: the cursor goes to a point");

    set(-50, -60, 0, 0);
    set(100000, 100000, right, bottom);
    set(-1, 300, 0, 300);
    set(0x7FFFFFFF, (int)0x80000000, right, 0);
    step("step 2: a point off the screen");

    WNDCLASSW class = {0};
    class.lpfnWndProc = procedure;
    class.lpszClassName = L"setcur1";
    app_check(RegisterClassW(&class) != 0, "RegisterClassW");
    HWND window = CreateWindowExW(0, L"setcur1", 0, WS_POPUP | WS_VISIBLE, 500, 400, 60, 60, 0, 0, 0, 0);
    app_check(window != 0, "CreateWindowExW");
    messages();
    set(520, 430, 520, 430);
    messages();
    same("WM_MOUSEMOVE over the window", moves, 1);
    same("its x", last_x, 20);
    same("its y", last_y, 30);
    set(520, 430, 520, 430);
    messages();
    same("WM_MOUSEMOVE at the same point", moves, 1);
    set(300, 200, 300, 200);
    messages();
    same("WM_MOUSEMOVE outside the window", moves, 0);
    step("step 3: the window under the cursor");

    SetCapture(window);
    set(100, 90, 100, 90);
    messages();
    same("WM_MOUSEMOVE to the capture", moves, 1);
    same("its x", last_x, -400);
    same("its y", last_y, -310);
    ReleaseCapture();
    step("step 4: the window that has the capture");

    HDESK desktop = CreateDesktopW(L"setcur1", 0, 0, 0, GENERIC_ALL, 0);
    app_check(desktop != 0, "CreateDesktopW");
    HANDLE thread = CreateThread(0, 0, elsewhere, desktop, 0, 0);
    app_check(thread && WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0, "the thread of the other desktop");
    POINT point = {-7, -7};
    GetCursorPos(&point);
    same("x after the refusal", point.x, 100);
    same("y after the refusal", point.y, 90);
    CloseHandle(thread);
    CloseDesktop(desktop);
    step("step 5: a thread of another desktop");

    DestroyWindow(window);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

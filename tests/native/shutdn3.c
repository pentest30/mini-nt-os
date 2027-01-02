/* A session that ends while a program does not answer (M9): the shell shows
   two windows, each with its own thread. The first answers; the second's
   thread spins for good, as a program that hangs. ExitWindowsEx is then asked
   for a shutdown that powers the machine off. csrss (winsrv) sends
   WM_CLIENTSHUTDOWN to each window with a timeout (HungAppTimeout), shows its
   « End now » box for the one that does not answer, and after
   WaitToKillAppTimeout ends the program itself. */
#include "app_probe.h"

#define TAG "[hung] "

__declspec(dllimport) LONG NTAPI RtlAdjustPrivilege(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);

/* SE_SHUTDOWN_PRIVILEGE. */
#define SHUTDOWN_PRIVILEGE 19

/* Never cleared: the compiler does not know. */
static volatile int spinning = 1;

static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_QUERYENDSESSION) {
        DbgPrint(TAG "the window that answers: WM_QUERYENDSESSION\n");
        return TRUE;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static HWND window_at(int x, PCWSTR title)
{
    return CreateWindowExW(0, L"HungProbe", title, WS_OVERLAPPEDWINDOW | WS_VISIBLE, x, 40, 320, 200, 0, 0,
                           GetModuleHandleW(0), 0);
}

static DWORD WINAPI spins(void *ready)
{
    HWND window = window_at(400, L"Hung");
    DbgPrint(TAG "a window whose thread spins: %d\n", window != 0);
    SetEvent(ready);
    while (spinning) {
        YieldProcessor();
    }
    return 0;
}

static DWORD WINAPI says_the_time(void *unused)
{
    (void)unused;
    for (int seconds = 10; spinning; seconds += 10) {
        Sleep(10000);
        DbgPrint(TAG "still running after %d s\n", seconds);
    }
    return 0;
}

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW class = {0};
    class.lpfnWndProc = procedure;
    class.hInstance = GetModuleHandleW(0);
    class.lpszClassName = L"HungProbe";
    RegisterClassW(&class);
    window_at(40, L"Answers");
    HANDLE ready = CreateEventW(0, FALSE, FALSE, 0);
    CreateThread(0, 0, spins, ready, 0, 0);
    WaitForSingleObject(ready, INFINITE);
    CreateThread(0, 0, says_the_time, 0, 0, 0);
    BOOLEAN was = FALSE;
    RtlAdjustPrivilege(SHUTDOWN_PRIVILEGE, TRUE, FALSE, &was);
    BOOL asked = ExitWindowsEx(EWX_SHUTDOWN | EWX_POWEROFF, 0);
    DbgPrint(TAG "ExitWindowsEx: %d\n", asked);
    MSG message;
    while (GetMessageW(&message, 0, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    ExitProcess(0);
    return 0;
}

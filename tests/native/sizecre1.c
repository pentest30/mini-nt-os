/*
 * A window that gives itself its size in WM_NCCREATE: a Win32 program
 * (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32 and
 * user32, which the scenario `size-in-nccreate` puts on the boot disk in the
 * place of winlogon.exe.
 *
 * The toolbar of comctl32 does it: in WM_NCCREATE it changes its style, which
 * sizes it. The client area is then that of the window as it is now. The kernel
 * took it from the size CreateWindowEx was given, here 0 x 0: the client area
 * stayed empty, and the toolbar of the Device Manager was never painted.
 *
 * A child with a border, made 0 x 0, which sizes itself 120 x 40 in WM_NCCREATE
 * ("sized"), and one that does not ("plain"): their client area in WM_CREATE,
 * once created, and what WM_PAINT has to paint. Each result goes to the debug
 * port (DbgPrint), where the scenario looks for it; the same program built with
 * -DHOST prints it to its standard output (measured on Windows 11).
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime: -nostdlib,
 * entry point GuiStartup.
 */

#include <windows.h>

#ifdef HOST
#include <stdio.h>
#define DbgPrint printf
#else
__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
#endif

#define TAG "[sizecre] "
#define EXIT_STATUS 0x7006

static const char *name_of(HWND window)
{
    return GetWindowLongW(window, GWL_ID) == 1 ? "sized" : "plain";
}

static void show(HWND window, const char *when)
{
    RECT outer, client;
    GetWindowRect(window, &outer);
    GetClientRect(window, &client);
    DbgPrint(TAG "%s, %s: window %ldx%ld, client %ldx%ld\n", name_of(window), when, outer.right - outer.left,
             outer.bottom - outer.top, client.right, client.bottom);
}

static LRESULT CALLBACK child_procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_NCCREATE) {
        LRESULT result = DefWindowProcW(window, message, wparam, lparam);
        if (GetWindowLongW(window, GWL_ID) == 1)
            SetWindowPos(window, 0, 10, 10, 120, 40, SWP_NOZORDER | SWP_NOACTIVATE);
        return result;
    }
    if (message == WM_CREATE) show(window, "WM_CREATE");
    if (message == WM_PAINT) {
        PAINTSTRUCT paint;
        BeginPaint(window, &paint);
        DbgPrint(TAG "%s paints %ldx%ld\n", name_of(window), paint.rcPaint.right, paint.rcPaint.bottom);
        EndPaint(window, &paint);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static void pump(DWORD ms)
{
    DWORD start = GetTickCount();
    MSG message;
    while (GetTickCount() - start < ms) {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
        Sleep(10);
    }
}

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW class = {0};
    HWND parent, sized, plain;

    class.lpfnWndProc = DefWindowProcW;
    class.hInstance = GetModuleHandleW(0);
    class.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    class.lpszClassName = L"SizeParent";
    RegisterClassW(&class);
    class.lpfnWndProc = child_procedure;
    class.lpszClassName = L"SizeChild";
    RegisterClassW(&class);
    parent = CreateWindowExW(0, L"SizeParent", L"", WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN, 200, 200, 300, 200, 0, 0,
                             class.hInstance, 0);
    sized = CreateWindowExW(0, L"SizeChild", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 0, 0, 0, 0, parent, (HMENU)1,
                            class.hInstance, 0);
    plain = CreateWindowExW(0, L"SizeChild", L"", WS_CHILD | WS_VISIBLE | WS_BORDER, 10, 60, 100, 30, parent, (HMENU)2,
                            class.hInstance, 0);
    show(sized, "created");
    show(plain, "created");
    pump(500);
    DbgPrint(TAG "done\n");
    ExitProcess(EXIT_STATUS);
}

#ifdef HOST
int main(void)
{
    return (int)GuiStartup();
}
#endif

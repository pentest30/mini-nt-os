/* The benches' watch for a dialog that nobody answers (dialog_watch.h): a
   Win32 program (subsystem WINDOWS), compiled with MinGW and linked to
   ReactOS's user32, which the scenario `stuck-dialog` puts on the boot disk
   in the place of winlogon.exe. The installer of Ghost Recon, started
   silently, stopped on a box, "Out of memory.", and its bench waited for it
   until the end of the run, hours later. The program starts itself:
   1. a child whose box closes after 1 s: not reported;
   2. a child whose box stays: reported once it has been up for 3 s, not
      before;
   3. the same box, its process not one of the bench's: not reported.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"
#include "dialog_watch.h"

#define TAG "[boxwatch] "
#define STAYS 3000

static DWORD child;
static BOOL is_child(DWORD pid) { return pid == child; }
static BOOL is_nobody(DWORD pid) { (void)pid; return FALSE; }

static BOOL CALLBACK close_box(HWND window, LPARAM unused)
{
    DWORD pid = 0;
    (void)unused;
    GetWindowThreadProcessId(window, &pid);
    if (pid == GetCurrentProcessId() && is_dialog(window)) PostMessageW(window, WM_CLOSE, 0, 0);
    return TRUE;
}
static DWORD WINAPI closer(LPVOID unused)
{
    (void)unused;
    Sleep(1000);
    EnumWindows(close_box, 0);
    return 0;
}

/* Looks every 100 ms for `limit` ms: when the dialog is reported, or 0. */
static DWORD watch_for(DWORD limit, BOOL (*ours)(DWORD), HWND *box)
{
    struct dialog_watch watch = {0};
    DWORD started = GetTickCount(), shown = 0;
    while (GetTickCount() - started < limit) {
        *box = waiting_dialog(&watch, ours, STAYS);
        if (watch.dialog && !shown) shown = GetTickCount();
        if (*box) return GetTickCount() - shown + 1;
        Sleep(100);
    }
    return 0;
}

DWORD WINAPI GuiStartup(void)
{
    const WCHAR *command = GetCommandLineW();
    unsigned int n = 0;
    while (command[n]) ++n;
    if (n > 2 && command[n - 2] == L'/') {
        if (command[n - 1] == L'b') CreateThread(0, 0, closer, 0, 0, 0);
        MessageBoxW(0, L"Out of memory.", L"Error", MB_ICONERROR | MB_OK);
        ExitProcess(7);
    }
    static WCHAR brief[] = L"BOXWTCH1.EXE /b", stays[] = L"BOXWTCH1.EXE /s";
    HWND box = 0;
    DWORD code = 0;
    app_desktop();
    DbgPrint(TAG "started\n");

    PROCESS_INFORMATION process = app_start(L"C:\\BOXWTCH1.EXE", brief);
    child = process.dwProcessId;
    DWORD after = watch_for(8000, is_child, &box);
    GetExitCodeProcess(process.hProcess, &code);
    DbgPrint(TAG "step 1: a box closed after 1 s: %s, exit code %lu\n", after ? "reported" : "not reported", code);

    process = app_start(L"C:\\BOXWTCH1.EXE", stays);
    child = process.dwProcessId;
    after = watch_for(30000, is_child, &box);
    WCHAR title[16] = {0};
    if (box) GetWindowTextW(box, title, 16);
    DbgPrint(TAG "step 2: a box that stays: %s, its title %s\n",
             !after ? "not reported" : after < STAYS ? "reported too early" : "reported after 3 s",
             title[0] == L'E' && title[4] == L'r' && !title[5] ? "Error" : "wrong");

    after = watch_for(5000, is_nobody, &box);
    DbgPrint(TAG "step 3: the box of another process: %s\n", after ? "reported" : "not reported");
    TerminateProcess(process.hProcess, 0);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

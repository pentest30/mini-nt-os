/* « Shut Down », as the Start menu asks for it (M9): shell32 calls
   ExitWindowsEx(EWX_SHUTDOWN) alone, without EWX_POWEROFF (shutdn1.c asks for
   both). Since the SP1 of XP, that turns the power off too, on a machine that
   can. Started by userinit as the shell of Administrator (a scenario's
   `session`), at two boots:
   - the first session leaves a file and asks for that shutdown: the machine
     must go off (QEMU exits), or this boot never ends;
   - the second one finds the file, so the disk was written before the power
     went, and asks NtShutdownSystem for ShutdownNoReboot itself: the machine
     stays on, and the screen says that it can be turned off.
   While the system does not go down, the program says so every 10 s. */
#include "app_probe.h"

#define TAG "[poweroff] "

__declspec(dllimport) LONG NTAPI RtlAdjustPrivilege(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
__declspec(dllimport) LONG NTAPI NtShutdownSystem(ULONG);

/* SE_SHUTDOWN_PRIVILEGE, and SHUTDOWN_ACTION's ShutdownNoReboot. */
#define SHUTDOWN_PRIVILEGE 19
#define SHUTDOWN_NO_REBOOT 0

DWORD WINAPI GuiStartup(void)
{
    HANDLE file = CreateFileW(L"C:\\SHUTDN2.TXT", GENERIC_WRITE, 0, 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
    DWORD error = GetLastError();
    BOOLEAN was = FALSE;
    LONG status = RtlAdjustPrivilege(SHUTDOWN_PRIVILEGE, TRUE, FALSE, &was);
    if (status) DbgPrint(TAG "FAIL SeShutdownPrivilege: %08lx\n", status);
    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
        DbgPrint(TAG "the first session\n");
        /* Said before: the end of the session may take this process at any
           moment after it. */
        DbgPrint(TAG "asks for EWX_SHUTDOWN alone\n");
        if (!ExitWindowsEx(EWX_SHUTDOWN, 0)) DbgPrint(TAG "FAIL ExitWindowsEx: error %lu\n", GetLastError());
    } else if (error == ERROR_FILE_EXISTS) {
        DbgPrint(TAG "the session after the power off\n");
        DbgPrint(TAG "FAIL NtShutdownSystem: %08lx\n", NtShutdownSystem(SHUTDOWN_NO_REBOOT));
    } else {
        DbgPrint(TAG "FAIL C:\\SHUTDN2.TXT: error %lu\n", error);
    }
    for (int seconds = 10;; seconds += 10) {
        Sleep(10000);
        DbgPrint(TAG "still running after %d s\n", seconds);
    }
}

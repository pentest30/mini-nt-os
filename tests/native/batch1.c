/* A batch file started by CreateProcessW: a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's kernel32, which the
   scenario `batch-file` puts on the boot disk in the place of winlogon.exe.
   kernel32 asks an image section of the file it starts (NtCreateSection,
   SEC_IMAGE); on STATUS_INVALID_IMAGE_NOT_MZ alone, a .bat or a .cmd goes to
   "cmd /c". Mm gave STATUS_INVALID_IMAGE_FORMAT for any file that is not a
   PE32, so CreateProcess failed with ERROR_BAD_EXE_FORMAT: mingw32-make,
   which runs each command of a makefile from a temporary .bat, could not
   build anything (Dev-C++'s compile, app-devcpp).
   1. the image section of a batch file, then of an empty file:
      STATUS_INVALID_IMAGE_NOT_MZ (c000012f); of a file that begins with MZ
      but holds no PE: STATUS_INVALID_IMAGE_FORMAT (c000007b);
   2. CreateProcessW of the batch file: cmd.exe runs it, it writes a file and
      ends with 7;
   3. CreateProcessW of the MZ file: ERROR_BAD_EXE_FORMAT (193).
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[batch] "

__declspec(dllimport) LONG NTAPI NtCreateSection(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG,
                                                 HANDLE);

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

/* Writes `length` bytes of `bytes` to a new file `path`. */
static void write_file(const WCHAR *path, const void *bytes, DWORD length)
{
    DWORD written = 0;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (file == INVALID_HANDLE_VALUE || (length && !WriteFile(file, bytes, length, &written, 0)) ||
        written != length)
        fail("a file written");
    CloseHandle(file);
}

/* The status of an image section of the file `path`, as kernel32 asks it. */
static ULONG image_section_status(const WCHAR *path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, 0,
                              OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) fail("a file opened");
    HANDLE section = 0;
    LONG status = NtCreateSection(&section, SECTION_ALL_ACCESS, 0, 0, PAGE_EXECUTE, SEC_IMAGE, file);
    if (status >= 0) CloseHandle(section);
    CloseHandle(file);
    return (ULONG)status;
}

/* Starts `command` (no application name, as make does) on WinSta0\Default. */
static BOOL start(const WCHAR *command, PROCESS_INFORMATION *process)
{
    WCHAR line[MAX_PATH];
    unsigned int i = 0;
    do line[i] = command[i];
    while (command[i++]);
    STARTUPINFOW startup = {0};
    startup.cb = sizeof(startup);
    startup.lpDesktop = L"WinSta0\\Default";
    return CreateProcessW(0, line, 0, 0, FALSE, 0, 0, L"C:\\", &startup, process);
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started\n");
    app_desktop();

    static const char batch[] = "@echo off\r\necho made by a batch> C:\\BATCH1.TXT\r\nexit 7\r\n";
    write_file(L"C:\\BATCH1.BAT", batch, sizeof(batch) - 1);
    write_file(L"C:\\EMPTY1.BAT", "", 0);
    char not_pe[128] = "MZ, but no PE";
    write_file(L"C:\\NOTPE1.EXE", not_pe, sizeof(not_pe));

    DbgPrint(TAG "step 1: a batch file %08lx, an empty file %08lx, MZ without PE %08lx\n",
             image_section_status(L"C:\\BATCH1.BAT"), image_section_status(L"C:\\EMPTY1.BAT"),
             image_section_status(L"C:\\NOTPE1.EXE"));

    PROCESS_INFORMATION process = {0};
    if (!start(L"C:\\BATCH1.BAT", &process)) fail("step 2: CreateProcessW of the batch file");
    if (WaitForSingleObject(process.hProcess, 60000) != WAIT_OBJECT_0) fail("step 2: the batch file did not end");
    DWORD code = 0;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    char text[64] = {0};
    DWORD read = 0;
    HANDLE output = CreateFileW(L"C:\\BATCH1.TXT", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (output == INVALID_HANDLE_VALUE || !ReadFile(output, text, sizeof(text) - 1, &read, 0))
        fail("step 2: the output of the batch file");
    CloseHandle(output);
    while (read && (text[read - 1] == '\r' || text[read - 1] == '\n')) text[--read] = 0;
    DbgPrint(TAG "step 2: the batch file ran, exit code %lu, wrote \"%s\"\n", code, text);

    PROCESS_INFORMATION refused = {0};
    BOOL started = start(L"C:\\NOTPE1.EXE", &refused);
    DbgPrint(TAG "step 3: MZ without PE %s, error %lu\n", started ? "STARTED" : "refused", GetLastError());

    DeleteFileW(L"C:\\BATCH1.BAT");
    DeleteFileW(L"C:\\BATCH1.TXT");
    DeleteFileW(L"C:\\EMPTY1.BAT");
    DeleteFileW(L"C:\\NOTPE1.EXE");
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

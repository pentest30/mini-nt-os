/* Sizes that a program chooses, far beyond the memory: a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32,
   which the scenario `file-extend` puts on the boot disk in the place of
   winlogon.exe. The kernel took as much memory as the program asked for
   before it checked anything else, and stopped (STOP 0x1E) without it.
   1. C:\BIG.BIN, ten bytes, then SetEndOfFile at 3.75 GiB: ERROR_DISK_FULL,
      the file keeps its ten bytes;
   2. SetEndOfFile at 1 MiB: the ten bytes, then zeros;
   3. NtAddAtom with a name of 3.75 GiB: STATUS_INVALID_PARAMETER; with a name
      of 255 characters, the longest there is: an atom.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[bigfile] "

__declspec(dllimport) LONG NTAPI NtAddAtom(const WCHAR *name, ULONG bytes, USHORT *atom);
__declspec(dllimport) LONG NTAPI NtFindAtom(const WCHAR *name, ULONG bytes, USHORT *atom);
#define STATUS_INVALID_PARAMETER_NT ((LONG)0xC000000D)

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

static BOOL set_size(HANDLE file, DWORD size)
{
    SetLastError(0);
    if (SetFilePointer(file, (LONG)size, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != 0) {
        LONG high = 0;
        SetLastError(0);
        if (SetFilePointer(file, (LONG)size, &high, FILE_BEGIN) == INVALID_SET_FILE_POINTER && GetLastError() != 0)
            fail("SetFilePointer");
    }
    return SetEndOfFile(file);
}

DWORD WINAPI GuiStartup(void)
{
    static unsigned char bytes[4096];
    static WCHAR name[256];
    USHORT atom = 0, found = 0;
    HANDLE file;
    DWORD done;
    DbgPrint(TAG "started\n");
    file = CreateFileW(L"C:\\BIG.BIN", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) fail("CreateFile");
    if (!WriteFile(file, "0123456789", 10, &done, NULL) || done != 10) fail("WriteFile");
    if (set_size(file, 0xF0000000u)) fail("a file of 3.75 GiB on a small volume");
    if (GetLastError() != ERROR_DISK_FULL) fail("not ERROR_DISK_FULL");
    if (GetFileSize(file, NULL) != 10) fail("the size changed");
    DbgPrint(TAG "step 1: 3.75 GiB refused, the disk is full\n");
    if (!set_size(file, 1024 * 1024) || GetFileSize(file, NULL) != 1024 * 1024) fail("1 MiB");
    SetFilePointer(file, 0, NULL, FILE_BEGIN);
    for (DWORD at = 0; at < 1024 * 1024; at += sizeof bytes) {
        if (!ReadFile(file, bytes, sizeof bytes, &done, NULL) || done != sizeof bytes) fail("ReadFile");
        for (DWORD i = 0; i < sizeof bytes; ++i)
            if (bytes[i] != (at + i < 10 ? '0' + i : 0)) fail("not the bytes, then zeros");
    }
    DbgPrint(TAG "step 2: 1 MiB, the bytes then zeros\n");
    CloseHandle(file);
    DeleteFileW(L"C:\\BIG.BIN");
    for (DWORD i = 0; i < 256; ++i) name[i] = L'n';
    if (NtAddAtom(name, 0xF0000000u, &atom) != STATUS_INVALID_PARAMETER_NT) fail("an atom of 3.75 GiB");
    if (NtAddAtom(name, 256 * 2, &atom) != STATUS_INVALID_PARAMETER_NT) fail("an atom of 256 characters");
    if (NtAddAtom(name, 255 * 2, &atom) != 0 || atom < 0xC000) fail("an atom of 255 characters");
    if (NtFindAtom(name, 0xF0000000u, &found) != STATUS_INVALID_PARAMETER_NT) fail("a search for 3.75 GiB");
    if (NtFindAtom(name, 255 * 2, &found) != 0 || found != atom) fail("the atom of 255 characters, found");
    DbgPrint(TAG "step 3: an atom of 3.75 GiB refused, one of 255 characters made\n");
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}

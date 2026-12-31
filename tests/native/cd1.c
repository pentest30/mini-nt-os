/* The CD drive (docs/compat/m9-cd.md): a Win32 program (subsystem WINDOWS),
   compiled with MinGW and linked to ReactOS's kernel32, which the scenario
   `cd-rom` puts on the boot disk in the place of winlogon.exe. The drive, D:,
   holds the first disc of xtask/src/cd.rs; the scenario changes it when this
   program asks.
   1. the drive: a CD one, its label, serial, file system and size;
   2. its folders: long names, sizes, dates, read-only files, the dots;
   3. a file read by pieces, mapped, copied to C:;
   4. whatever writes: ERROR_ACCESS_DENIED;
   5. a program started from the disc, which stays there;
   6. the disc changed: the new one is seen, a file of the old one that is still
      open gives ERROR_WRONG_DISK, and the program of the old one, which has not
      read all of itself yet, ends (STATUS_IN_PAGE_ERROR);
   7. the disc taken out: still a CD drive, ERROR_NOT_READY; put back, the file
      that was open reads again.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[cd1] "
#define LENGTH 300000
#define FOLDER L"D:\\Un dossier au nom long"
#define DATA FOLDER L"\\donn\x00e9" L"es.bin"
#define PATIENCE 40000

/* What the program started from the disc reads late: pages that no one has asked
   for before the disc changes. */
static const unsigned char bulk[256 * 1024] = {1, 2, 3};
static unsigned char data[LENGTH + 16];

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

static unsigned char pattern(DWORD i, DWORD seed)
{
    return (unsigned char)(i * 7 + i / 251 + seed);
}

static BOOL same(const unsigned char *bytes, DWORD offset, DWORD length, DWORD seed)
{
    for (DWORD i = 0; i < length; i++)
        if (bytes[i] != pattern(offset + i, seed)) return FALSE;
    return TRUE;
}

static HANDLE open_file(const WCHAR *path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) fail("a file opened");
    return file;
}

/* Waits for a disc labelled `label`, or without `label` for an empty drive. */
static void await_disc(const WCHAR *label)
{
    DWORD start = GetTickCount();
    for (;;) {
        WCHAR found[64] = {0};
        BOOL there = GetVolumeInformationW(L"D:\\", found, 64, 0, 0, 0, 0, 0);
        DWORD error = GetLastError();
        if (label ? there && !lstrcmpW(found, label) : !there && error == ERROR_NOT_READY) return;
        if (GetTickCount() - start > PATIENCE) fail(label ? "the other disc" : "the empty drive");
        Sleep(50);
    }
}

static void drive_and_disc(void)
{
    WCHAR label[64] = {0}, system[16] = {0};
    DWORD serial = 0, longest = 0, flags = 0, sectors = 0, bytes = 0, free = 1, total = 0;
    BOOL listed = GetLogicalDrives() >> 3 & 1;
    DbgPrint(TAG "step 1: D: %s, type %u\n", listed ? "listed" : "NOT LISTED", GetDriveTypeW(L"D:\\"));
    if (!GetVolumeInformationW(L"D:\\", label, 64, &serial, &longest, &flags, system, 16)) fail("the volume");
    if (!GetDiskFreeSpaceW(L"D:\\", &sectors, &bytes, &free, &total)) fail("the size");
    DbgPrint(TAG "step 1: %ws, %ws, names of %lu, flags %08lx, serial %s, %lu free, %lu x %lu bytes\n", label,
             system, longest, flags, serial ? "set" : "ZERO", free, sectors, bytes);
}

static void list(const WCHAR *expression)
{
    WIN32_FIND_DATAW entry;
    HANDLE search = FindFirstFileW(expression, &entry);
    if (search == INVALID_HANDLE_VALUE) fail("a folder");
    do {
        SYSTEMTIME when;
        FileTimeToSystemTime(&entry.ftLastWriteTime, &when);
        DbgPrint(TAG "step 2: <%ws> %lu bytes, attributes %lx, %u-%02u-%02u %02u:%02u\n", entry.cFileName,
                 entry.nFileSizeLow > LENGTH ? 0 : entry.nFileSizeLow, entry.dwFileAttributes, when.wYear,
                 when.wMonth, when.wDay, when.wHour, when.wMinute);
    } while (FindNextFileW(search, &entry));
    if (GetLastError() != ERROR_NO_MORE_FILES) fail("the end of a folder");
    FindClose(search);
}

static void contents(void)
{
    DWORD at = 0, read = 0;
    HANDLE file = open_file(DATA);
    while (ReadFile(file, data, 7001, &read, 0) && read) {
        if (!same(data, at, read, 1)) fail("the bytes of a piece");
        at += read;
    }
    DbgPrint(TAG "step 3: %lu bytes read by pieces\n", at);
    HANDLE mapping = CreateFileMappingW(file, 0, PAGE_READONLY, 0, 0, 0);
    const unsigned char *view = mapping ? MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) : 0;
    if (!view || !same(view, 0, LENGTH, 1)) fail("the mapped file");
    DbgPrint(TAG "step 3: the mapped file is right\n");
    UnmapViewOfFile(view);
    CloseHandle(mapping);
    CloseHandle(file);
    if (!CopyFileW(DATA, L"C:\\COPY.BIN", FALSE)) fail("the copy");
    file = open_file(L"C:\\COPY.BIN");
    if (!ReadFile(file, data, LENGTH + 16, &read, 0) || read != LENGTH || !same(data, 0, LENGTH, 1))
        fail("the bytes of the copy");
    DbgPrint(TAG "step 3: copied to C:, attributes %lx\n", GetFileAttributesW(L"C:\\COPY.BIN"));
    CloseHandle(file);
}

static void refusals(void)
{
    HANDLE file = CreateFileW(L"D:\\NEW.TXT", GENERIC_WRITE, 0, 0, CREATE_NEW, 0, 0);
    DWORD created = file == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    file = CreateFileW(L"D:\\README.TXT", GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    DWORD written = file == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    DWORD deleted = DeleteFileW(L"D:\\README.TXT") ? 0 : GetLastError();
    DWORD moved = MoveFileW(L"D:\\README.TXT", L"D:\\OTHER.TXT") ? 0 : GetLastError();
    DWORD folder = CreateDirectoryW(L"D:\\FOLDER", 0) ? 0 : GetLastError();
    DWORD missing = GetFileAttributesW(L"D:\\NOTHING.TXT") != ~0ul ? 0 : GetLastError();
    DbgPrint(TAG "step 4: create %lu, write %lu, delete %lu, move %lu, folder %lu; missing %lu\n", created, written,
             deleted, moved, folder, missing);
}

/* The program of the disc: says it runs, waits for the disc to change, then
   reads the rest of itself. */
static void run_from_disc(HANDLE loaded, HANDLE changed)
{
    WCHAR path[MAX_PATH] = {0};
    volatile const unsigned char *bytes = bulk;
    GetModuleFileNameW(0, path, MAX_PATH);
    DbgPrint(TAG "step 5: running %ws\n", path);
    SetEvent(loaded);
    WaitForSingleObject(changed, INFINITE);
    unsigned sum = 0;
    for (DWORD i = 0; i < sizeof bulk; i += 4096) sum += bytes[i];
    DbgPrint(TAG "FAIL the pages of a disc that is gone were read (%u)\n", sum);
    ExitProcess(1);
}

static HANDLE start_from_disc(HANDLE loaded)
{
    STARTUPINFOW startup = {0};
    PROCESS_INFORMATION process;
    startup.cb = sizeof startup;
    WCHAR line[] = L"\"D:\\A program of the disc.exe\" child";
    if (!CreateProcessW(0, line, 0, 0, FALSE, 0, 0, L"C:\\", &startup, &process)) fail("the program of the disc");
    if (WaitForSingleObject(loaded, PATIENCE) != WAIT_OBJECT_0) fail("the program of the disc runs");
    CloseHandle(process.hThread);
    return process.hProcess;
}

DWORD WINAPI GuiStartup(void)
{
    DWORD read = 0, status = 0;
    HANDLE loaded = CreateEventW(0, FALSE, FALSE, L"cd1-loaded");
    HANDLE changed = CreateEventW(0, FALSE, FALSE, L"cd1-changed");
    const WCHAR *line = GetCommandLineW();
    int length = lstrlenW(line);
    if (length > 5 && !lstrcmpW(line + length - 5, L"child")) run_from_disc(loaded, changed);

    DbgPrint(TAG "started\n");
    drive_and_disc();
    list(L"D:\\*");
    list(FOLDER L"\\*.*");
    contents();
    refusals();
    /* It ends by an exception once its disc is gone (step 6). */
    app_no_error_boxes();
    HANDLE child = start_from_disc(loaded);

    HANDLE old = open_file(DATA);
    if (!ReadFile(old, data, 16, &read, 0) || !same(data, 0, 16, 1)) fail("the file before the change");
    DbgPrint(TAG "change the disc\n");
    await_disc(L"MINO_TWO");
    status = ReadFile(old, data, 16, &read, 0) ? 0 : GetLastError();
    HANDLE file = open_file(L"D:\\large.bin");
    if (!ReadFile(file, data, 1000, &read, 0) || read != 1000 || !same(data, 0, 1000, 2)) fail("the other disc read");
    DbgPrint(TAG "step 6: the other disc reads, the old file gives error %lu\n", status);
    CloseHandle(old);
    SetEvent(changed);
    if (WaitForSingleObject(child, PATIENCE) != WAIT_OBJECT_0) fail("the end of the program of the disc");
    GetExitCodeProcess(child, &status);
    DbgPrint(TAG "step 6: the program of the old disc ended with %08lx\n", status);

    DbgPrint(TAG "take the disc out\n");
    await_disc(0);
    status = ReadFile(file, data, 1000, &read, 0) ? 0 : GetLastError();
    DbgPrint(TAG "step 7: empty, type %u, the open file gives error %lu\n", GetDriveTypeW(L"D:\\"), status);
    DbgPrint(TAG "put it back\n");
    await_disc(L"MINO_TWO");
    SetFilePointer(file, 150000, 0, FILE_BEGIN);
    if (!ReadFile(file, data, 1000, &read, 0) || read != 1000 || !same(data, 150000, 1000, 2))
        fail("the open file read again");
    DbgPrint(TAG "step 7: the open file reads again\n");
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}

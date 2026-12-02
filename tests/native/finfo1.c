/* GetFileInformationByHandle on the FAT system volume: a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's
   kernel32, which the scenario `file-index` puts on the boot disk in the
   place of winlogon.exe. kernel32 asks a file's basic, internal
   (FileInternalInformation: its index on the volume), volume and standard
   information; without the internal class the call failed, and so did the
   C runtime's fstat, which uses it (WinMerge's compare: "An error occurred
   while comparing the files"). As vfatfs, a file's index is its first
   cluster times the size of a cluster.
   1. a file written: its size, one link, the serial of the volume
      (GetVolumeInformationW), an index that is a non-zero multiple of the
      cluster (GetDiskFreeSpaceW);
   2. the same file opened again: the same index;
   3. another file: another index;
   4. a directory (FILE_FLAG_BACKUP_SEMANTICS): FILE_ATTRIBUTE_DIRECTORY and
      an index;
   5. NtQueryInformationFile(FileInternalInformation) with 7 bytes:
      STATUS_INFO_LENGTH_MISMATCH; with 8, the index of step 1;
   6. a named pipe: index 0, as ReactOS's NPFS.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[finfo] "
#define FILE_INTERNAL_INFORMATION 6

__declspec(dllimport) LONG NTAPI NtQueryInformationFile(HANDLE, PVOID, PVOID, ULONG, ULONG);

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

/* Writes `text` to a new file `path`. */
static void write_file(const WCHAR *path, const char *text, DWORD length)
{
    DWORD written = 0;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, text, length, &written, 0) || written != length)
        fail("a file written");
    CloseHandle(file);
}

static HANDLE open_file(const WCHAR *path, DWORD flags)
{
    HANDLE file =
        CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, flags, 0);
    if (file == INVALID_HANDLE_VALUE) fail("a file opened");
    return file;
}

static ULONGLONG index_of(const BY_HANDLE_FILE_INFORMATION *information)
{
    return ((ULONGLONG)information->nFileIndexHigh << 32) | information->nFileIndexLow;
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started\n");
    DWORD serial = 0, sectors = 0, bytes = 0, free = 0, total = 0;
    if (!GetVolumeInformationW(L"C:\\", 0, 0, &serial, 0, 0, 0, 0)) fail("GetVolumeInformationW");
    if (!GetDiskFreeSpaceW(L"C:\\", &sectors, &bytes, &free, &total)) fail("GetDiskFreeSpaceW");
    /* A power of two: a multiple of it has no bit under it. */
    ULONGLONG cluster = (ULONGLONG)sectors * bytes;

    write_file(L"C:\\FINFO1.TXT", "Mino index\r\n", 12);
    write_file(L"C:\\FINFO2.TXT", "another file\r\n", 14);

    BY_HANDLE_FILE_INFORMATION first = {0}, again = {0}, other = {0}, directory = {0};
    HANDLE file = open_file(L"C:\\FINFO1.TXT", 0);
    if (!GetFileInformationByHandle(file, &first)) fail("step 1: GetFileInformationByHandle");
    ULONGLONG index = index_of(&first);
    DbgPrint(TAG "step 1: size %lu, links %lu, serial %s, index %s\n", first.nFileSizeLow,
             first.nNumberOfLinks, first.dwVolumeSerialNumber == serial ? "of the volume" : "WRONG",
             index != 0 && (index & (cluster - 1)) == 0 ? "a multiple of the cluster" : "WRONG");

    HANDLE second = open_file(L"C:\\FINFO1.TXT", 0);
    if (!GetFileInformationByHandle(second, &again)) fail("step 2: GetFileInformationByHandle");
    DbgPrint(TAG "step 2: opened again, %s index\n", index_of(&again) == index ? "the same" : "ANOTHER");
    CloseHandle(second);

    HANDLE another = open_file(L"C:\\FINFO2.TXT", 0);
    if (!GetFileInformationByHandle(another, &other)) fail("step 3: GetFileInformationByHandle");
    DbgPrint(TAG "step 3: another file, %s index\n", index_of(&other) != index ? "another" : "THE SAME");
    CloseHandle(another);

    HANDLE folder = open_file(L"C:\\WINDOWS", FILE_FLAG_BACKUP_SEMANTICS);
    if (!GetFileInformationByHandle(folder, &directory)) fail("step 4: GetFileInformationByHandle");
    DbgPrint(TAG "step 4: a directory %s, index %s\n",
             directory.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? "seen" : "NOT SEEN",
             index_of(&directory) != 0 && (index_of(&directory) & (cluster - 1)) == 0 ? "a multiple of the cluster"
                                                                                : "WRONG");
    CloseHandle(folder);

    ULONG status_block[2] = {0};
    ULONGLONG internal = 0;
    LONG small = NtQueryInformationFile(file, status_block, &internal, 7, FILE_INTERNAL_INFORMATION);
    LONG exact = NtQueryInformationFile(file, status_block, &internal, 8, FILE_INTERNAL_INFORMATION);
    DbgPrint(TAG "step 5: 7 bytes %08lx, 8 bytes %08lx (%lu written), %s index\n", (ULONG)small, (ULONG)exact,
             status_block[1], internal == index ? "the same" : "ANOTHER");
    CloseHandle(file);

    HANDLE pipe = CreateNamedPipeW(L"\\\\.\\pipe\\finfo1", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 512, 512, 0, 0);
    if (pipe == INVALID_HANDLE_VALUE) fail("step 6: CreateNamedPipeW");
    internal = 0x1234;
    LONG piped = NtQueryInformationFile(pipe, status_block, &internal, 8, FILE_INTERNAL_INFORMATION);
    DbgPrint(TAG "step 6: a pipe %08lx, index %lu\n", (ULONG)piped, (ULONG)internal);
    CloseHandle(pipe);

    DeleteFileW(L"C:\\FINFO1.TXT");
    DeleteFileW(L"C:\\FINFO2.TXT");
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

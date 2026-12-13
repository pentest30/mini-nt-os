/* Renaming files on the FAT system volume: a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's kernel32, which the
   scenario `file-rename` puts on the boot disk in the place of
   winlogon.exe. MoveFileWithProgressW of kernel32 opens the file with
   DELETE and asks NtSetInformationFile(FileRenameInformation) with the full
   NT path of the new name (\??\C:\...); without the class, it copied each
   file and deleted it ("Forcing copy, renaming not supported by FSD"),
   which InstallShield does for every file it installs. The scenario forbids
   that line.
   1. MoveFileW in the same directory, to a long name: the old name gone,
      the content under the new one;
   2. MoveFileW into another directory;
   3. MoveFileExW onto an existing name, without MOVEFILE_REPLACE_EXISTING:
      ERROR_ALREADY_EXISTS, both files kept;
   4. the same with MOVEFILE_REPLACE_EXISTING: the content replaced;
   5. NtSetInformationFile itself: a name alone stays in the directory of
      the file; a name relative to an open directory (RootDirectory); such a
      name starting with `\`: STATUS_OBJECT_NAME_INVALID; a relative path
      without RootDirectory: STATUS_OBJECT_PATH_SYNTAX_BAD; 15 bytes:
      STATUS_INFO_LENGTH_MISMATCH; a handle without DELETE:
      STATUS_ACCESS_DENIED;
   6. the directory listed: the names the steps left.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[rename] "
#define FILE_RENAME_INFORMATION 10

typedef struct {
    LONG Status;
    ULONG_PTR Information;
} IO_STATUS;

typedef struct {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[64];
} RENAME_INFORMATION;

__declspec(dllimport) LONG NTAPI NtSetInformationFile(HANDLE, IO_STATUS *, PVOID, ULONG, ULONG);

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

static void write_file(const WCHAR *path, const char *text, DWORD length)
{
    DWORD written = 0;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (file == INVALID_HANDLE_VALUE || !WriteFile(file, text, length, &written, 0) || written != length)
        fail("a file written");
    CloseHandle(file);
}

/* The first bytes of `path`, as text ("missing" if it cannot be opened). */
static const char *content(const WCHAR *path, char *out, DWORD size)
{
    DWORD read = 0;
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) return "missing";
    if (!ReadFile(file, out, size - 1, &read, 0)) read = 0;
    out[read] = 0;
    CloseHandle(file);
    return out;
}

static const char *exists(const WCHAR *path)
{
    return GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES ? "gone" : "there";
}

/* NtSetInformationFile(FileRenameInformation) on `file` to `name`. */
static LONG rename_to(HANDLE file, HANDLE root, const WCHAR *name, ULONG length_override)
{
    RENAME_INFORMATION information = {0};
    IO_STATUS status = {0};
    ULONG units = 0;
    while (name[units]) {
        information.FileName[units] = name[units];
        units++;
    }
    information.ReplaceIfExists = FALSE;
    information.RootDirectory = root;
    information.FileNameLength = units * sizeof(WCHAR);
    ULONG length = length_override ? length_override : 12 + units * sizeof(WCHAR);
    return NtSetInformationFile(file, &status, &information, length, FILE_RENAME_INFORMATION);
}

DWORD WINAPI GuiStartup(void)
{
    char a[32], b[32];
    DbgPrint(TAG "started\n");
    if (!CreateDirectoryW(L"C:\\REN", 0) || !CreateDirectoryW(L"C:\\REN\\SUB", 0)) fail("directories");

    write_file(L"C:\\REN\\_ist1.tmp", "first", 5);
    if (!MoveFileW(L"C:\\REN\\_ist1.tmp", L"C:\\REN\\Ghost Recon Data.dll")) fail("step 1: MoveFileW");
    DbgPrint(TAG "step 1: old %s, new \"%s\"\n", exists(L"C:\\REN\\_ist1.tmp"),
             content(L"C:\\REN\\Ghost Recon Data.dll", a, sizeof(a)));

    if (!MoveFileW(L"C:\\REN\\Ghost Recon Data.dll", L"C:\\REN\\SUB\\moved.dll")) fail("step 2: MoveFileW");
    DbgPrint(TAG "step 2: old %s, new \"%s\"\n", exists(L"C:\\REN\\Ghost Recon Data.dll"),
             content(L"C:\\REN\\SUB\\moved.dll", a, sizeof(a)));

    write_file(L"C:\\REN\\new.ini", "new", 3);
    write_file(L"C:\\REN\\Old Setup.ini", "old", 3);
    BOOL moved = MoveFileExW(L"C:\\REN\\new.ini", L"C:\\REN\\old setup.INI", 0);
    DWORD error = moved ? 0 : GetLastError();
    DbgPrint(TAG "step 3: %s %lu, kept \"%s\" and \"%s\"\n", moved ? "moved" : "refused", error,
             content(L"C:\\REN\\new.ini", a, sizeof(a)), content(L"C:\\REN\\Old Setup.ini", b, sizeof(b)));
    if (!MoveFileExW(L"C:\\REN\\new.ini", L"C:\\REN\\old setup.INI", MOVEFILE_REPLACE_EXISTING))
        fail("step 4: MoveFileExW");
    DbgPrint(TAG "step 4: replaced, old %s, \"%s\"\n", exists(L"C:\\REN\\new.ini"),
             content(L"C:\\REN\\Old Setup.ini", a, sizeof(a)));

    write_file(L"C:\\REN\\plain.txt", "plain", 5);
    HANDLE file = CreateFileW(L"C:\\REN\\plain.txt", DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                              OPEN_EXISTING, 0, 0);
    HANDLE directory = CreateFileW(L"C:\\REN", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING,
                                   FILE_FLAG_BACKUP_SEMANTICS, 0);
    if (file == INVALID_HANDLE_VALUE || directory == INVALID_HANDLE_VALUE) fail("step 5: opens");
    LONG alone = rename_to(file, 0, L"alone.txt", 0);
    LONG relative = rename_to(file, directory, L"SUB\\relative.txt", 0);
    LONG rooted = rename_to(file, directory, L"\\SUB\\x.txt", 0);
    LONG syntax = rename_to(file, 0, L"SUB\\x.txt", 0);
    LONG short_buffer = rename_to(file, 0, L"x.txt", 15);
    CloseHandle(file);
    HANDLE reader = CreateFileW(L"C:\\REN\\SUB\\relative.txt", GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    LONG denied = rename_to(reader, 0, L"denied.txt", 0);
    CloseHandle(reader);
    CloseHandle(directory);
    DbgPrint(TAG "step 5: alone %08lx, relative %08lx \"%s\", rooted %08lx, syntax %08lx, short %08lx, "
             "denied %08lx\n",
             alone, relative, content(L"C:\\REN\\SUB\\relative.txt", a, sizeof(a)), rooted, syntax, short_buffer,
             denied);

    WIN32_FIND_DATAW found;
    HANDLE search = FindFirstFileW(L"C:\\REN\\SUB\\*", &found);
    if (search == INVALID_HANDLE_VALUE) fail("step 6: FindFirstFileW");
    char names[128];
    DWORD at = 0;
    do {
        if (found.cFileName[0] == '.') continue;
        for (int i = 0; found.cFileName[i] && at < sizeof(names) - 2; i++) names[at++] = (char)found.cFileName[i];
        names[at++] = ' ';
    } while (FindNextFileW(search, &found));
    names[at] = 0;
    FindClose(search);
    DbgPrint(TAG "step 6: SUB holds %s\n", names);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}

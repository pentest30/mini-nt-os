/* The null device, NUL (io_manager::null, \Device\Null): a Win32 program
   (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's kernel32,
   which the scenario `null-device` puts on the boot disk in the place of
   winlogon.exe. Without the device, cmd.exe answered "Can't redirect to file
   nul" and ran nothing. The answers expected are those of Windows 11 to the
   same calls.
   1. what cmd.exe does with NUL: ">nul", "2>nul", "type nul", and a batch
      file whose commands all write to it;
   2. NUL by its names: CreateFileW, GetFileType, WriteFile, ReadFile,
      GetFileSize, SetFilePointer, and what fails;
   3. the native services: the information of the open, the classes of a file
      and of its volume, the statuses of a read, a write, a lock, a flush;
   4. a file opened without FILE_SYNCHRONOUS_IO_*: its event and its status
      block;
   5. the rights of the handle.
   Each step goes to the debug port (DbgPrint); the program ends with 0. */
#include "app_probe.h"

#define TAG "[nul] "

typedef struct { LONG status; ULONG information; } STATUS_BLOCK;
typedef struct { USHORT length, maximum; const WCHAR *buffer; } NAME;
typedef struct { ULONG length; HANDLE root; const NAME *name; ULONG attributes; void *security, *quality; } OBJECT;

#define NT __declspec(dllimport) LONG NTAPI
NT NtCreateFile(HANDLE *, ACCESS_MASK, const OBJECT *, STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG,
                void *, ULONG);
NT NtReadFile(HANDLE, HANDLE, void *, void *, STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
NT NtWriteFile(HANDLE, HANDLE, void *, void *, STATUS_BLOCK *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
NT NtLockFile(HANDLE, HANDLE, void *, void *, STATUS_BLOCK *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG, BOOLEAN,
              BOOLEAN);
NT NtUnlockFile(HANDLE, STATUS_BLOCK *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG);
NT NtFlushBuffersFile(HANDLE, STATUS_BLOCK *);
NT NtQueryInformationFile(HANDLE, STATUS_BLOCK *, void *, ULONG, ULONG);
NT NtSetInformationFile(HANDLE, STATUS_BLOCK *, void *, ULONG, ULONG);
NT NtQueryVolumeInformationFile(HANDLE, STATUS_BLOCK *, void *, ULONG, ULONG);
NT NtQueryAttributesFile(const OBJECT *, void *);

#define END_OF_FILE 0xC0000011u
#define INVALID_INFO_CLASS 0xC0000003u
#define INVALID_DEVICE_REQUEST 0xC0000010u
#define ACCESS_DENIED 0xC0000022u
#define INVALID_PARAMETER 0xC000000Du
#define SYNCHRONOUS 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */
#define UNTOUCHED 0xCCCCCCCCu

static int failures;

/* One answer: silent when it is the one expected. */
static void same(const char *what, ULONG got, ULONG expected)
{
    if (got == expected) return;
    DbgPrint(TAG "FAIL %s: %08lx, expected %08lx\n", what, got, expected);
    ++failures;
}

static void step(const char *what)
{
    if (failures) ExitProcess(1);
    DbgPrint(TAG "%s\n", what);
}

/* The exit code of `command`, a command line for cmd.exe. */
static ULONG run(const WCHAR *command)
{
    WCHAR line[MAX_PATH];
    unsigned int i = 0;
    do line[i] = command[i];
    while (command[i++]);
    PROCESS_INFORMATION process = app_start(0, line);
    if (WaitForSingleObject(process.hProcess, 60000) != WAIT_OBJECT_0) return 0xDEAD;
    DWORD code = 0xDEAD;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return code;
}

static BOOL exists(const WCHAR *path)
{
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static OBJECT object(NAME *name, const WCHAR *text)
{
    unsigned int n = 0;
    while (text[n]) ++n;
    name->length = (USHORT)(n * 2);
    name->maximum = (USHORT)(n * 2 + 2);
    name->buffer = text;
    OBJECT attributes = {sizeof(OBJECT), 0, name, 0x40 /* OBJ_CASE_INSENSITIVE */, 0, 0};
    return attributes;
}

static HANDLE open(const WCHAR *path, ACCESS_MASK access, ULONG disposition, ULONG options, const char *what)
{
    NAME name;
    OBJECT attributes = object(&name, path);
    STATUS_BLOCK io = {(LONG)UNTOUCHED, UNTOUCHED};
    HANDLE file = 0;
    same(what, (ULONG)NtCreateFile(&file, access | SYNCHRONIZE, &attributes, &io, 0, 0x80, 3, disposition, options, 0, 0),
         0);
    same(what, io.information, 0);
    return file;
}

static void by_cmd(void)
{
    same("echo x >nul", run(L"cmd.exe /c echo x >nul"), 0);
    same("echo x 2>nul", run(L"cmd.exe /c echo x 2>nul"), 0);
    same("type nul", run(L"cmd.exe /c type nul"), 0);
    static const char batch[] = "@echo off\r\necho x >nul\r\nif errorlevel 1 exit 9\r\n"
                                "ver >nul 2>&1\r\ncopy C:\\NUL1.BAT C:\\NUL1.TXT >nul\r\nexit 7\r\n";
    DWORD written = 0;
    HANDLE file = CreateFileW(L"C:\\NUL1.BAT", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    app_check(file != INVALID_HANDLE_VALUE && WriteFile(file, batch, sizeof(batch) - 1, &written, 0), "batch file");
    CloseHandle(file);
    same("a batch file", run(L"cmd.exe /c C:\\NUL1.BAT"), 7);
    same("its copy made", exists(L"C:\\NUL1.TXT"), TRUE);
    DeleteFileW(L"C:\\NUL1.BAT");
    DeleteFileW(L"C:\\NUL1.TXT");
    step("step 1: cmd.exe writes to nul");
}

static void by_name(const WCHAR *path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 3, 0, OPEN_EXISTING, 0, 0);
    if (file == INVALID_HANDLE_VALUE) {
        same("CreateFileW, its error", GetLastError(), 0);
        return;
    }
    char bytes[16] = "unchanged";
    DWORD count = 99;
    same("GetFileType", GetFileType(file), FILE_TYPE_CHAR);
    same("WriteFile", WriteFile(file, "hello", 5, &count, 0), TRUE);
    same("bytes written", count, 5);
    count = 99;
    same("ReadFile", ReadFile(file, bytes, sizeof(bytes), &count, 0), TRUE);
    same("bytes read", count, 0);
    same("the buffer of the read", bytes[0], 'u');
    same("GetFileSize", GetFileSize(file, 0), 0);
    same("SetFilePointer", SetFilePointer(file, 3, 0, FILE_BEGIN), 3);
    SetLastError(0);
    same("FlushFileBuffers", FlushFileBuffers(file), FALSE);
    same("FlushFileBuffers, its error", GetLastError(), ERROR_INVALID_FUNCTION);
    CloseHandle(file);
}

static void by_win32(void)
{
    by_name(L"NUL");
    by_name(L"\\\\.\\NUL");
    by_name(L"nul");
    by_name(L"C:\\nul");
    /* >file of a C program (OPEN_ALWAYS, CREATE_ALWAYS): not "already there". */
    static const DWORD dispositions[] = {CREATE_NEW, CREATE_ALWAYS, OPEN_ALWAYS};
    for (unsigned int i = 0; i < 3; ++i) {
        SetLastError(0);
        HANDLE file = CreateFileW(L"NUL", GENERIC_WRITE, 3, 0, dispositions[i], 0, 0);
        same("CreateFileW, a new file", file != INVALID_HANDLE_VALUE, TRUE);
        same("CreateFileW, a new file, its error", GetLastError(), 0);
        CloseHandle(file);
    }
    WCHAR target[64] = {0};
    same("QueryDosDeviceW", QueryDosDeviceW(L"NUL", target, 64) != 0, TRUE);
    same("the target of NUL", lstrcmpW(target, L"\\Device\\Null"), 0);
    step("step 2: NUL by CreateFile");
}

static char large[300000];

static void by_services(void)
{
    static const WCHAR *const names[] = {L"\\??\\NUL", L"\\Device\\Null", L"\\Device\\Null\\", L"\\Device\\Null\\x"};
    for (unsigned int i = 0; i < 4; ++i)
        for (ULONG disposition = 1; disposition <= 5; disposition += 2) /* OPEN, OPEN_IF, OVERWRITE_IF */
            CloseHandle(open(names[i], GENERIC_READ | GENERIC_WRITE, disposition, SYNCHRONOUS, "an open"));
    HANDLE file = open(L"\\??\\NUL", GENERIC_READ | GENERIC_WRITE, 1, SYNCHRONOUS, "the open");
    STATUS_BLOCK io;
    union { ULONG words[16]; LARGE_INTEGER large; } data;

    static const struct { ULONG class, status, length, first; } file_classes[] = {
        {4, INVALID_INFO_CLASS, 0, 0}, {5, 0, 24, 0}, {6, INVALID_INFO_CLASS, 0, 0}, {7, INVALID_INFO_CLASS, 0, 0},
        {8, 0, 4, 0x0012019F}, {9, INVALID_INFO_CLASS, 0, 0}, {14, 0, 8, 0}, {16, 0, 4, SYNCHRONOUS}, {17, 0, 4, 0},
        {34, INVALID_INFO_CLASS, 0, 0}, {35, INVALID_INFO_CLASS, 0, 0},
    };
    for (unsigned int i = 0; i < sizeof(file_classes) / sizeof(file_classes[0]); ++i) {
        memset(&data, 0xAA, sizeof(data));
        io.status = (LONG)UNTOUCHED, io.information = UNTOUCHED;
        ULONG status = (ULONG)NtQueryInformationFile(file, &io, &data, sizeof(data), file_classes[i].class);
        if (status != file_classes[i].status) DbgPrint(TAG "class %lu:\n", file_classes[i].class);
        same("NtQueryInformationFile", status, file_classes[i].status);
        same("its status block", io.information, status ? UNTOUCHED : file_classes[i].length);
        if (!status) same("its first word", data.words[0], file_classes[i].first);
        if (file_classes[i].class == 5) same("NumberOfLinks", data.words[4], 1);
    }
    for (ULONG class = 1; class <= 7; ++class) {
        ULONG expected = class == 4 ? 0 : class == 2 ? INVALID_INFO_CLASS : INVALID_DEVICE_REQUEST;
        same("NtQueryVolumeInformationFile", (ULONG)NtQueryVolumeInformationFile(file, &io, &data, sizeof(data), class),
             expected);
        if (class == 4) {
            same("DeviceType", data.words[0], 0x15); /* FILE_DEVICE_NULL */
        }
    }

    io.status = (LONG)UNTOUCHED, io.information = UNTOUCHED;
    same("NtReadFile", (ULONG)NtReadFile(file, 0, 0, 0, &io, &data, 16, 0, 0), END_OF_FILE);
    same("NtReadFile, Status", (ULONG)io.status, END_OF_FILE);
    same("NtReadFile, Information", io.information, 0);
    same("NtReadFile of nothing", (ULONG)NtReadFile(file, 0, 0, 0, &io, &data, 0, 0, 0), END_OF_FILE);
    same("NtWriteFile", (ULONG)NtWriteFile(file, 0, 0, 0, &io, large, sizeof(large), 0, 0), 0);
    same("NtWriteFile, Information", io.information, sizeof(large));
    same("NtWriteFile of memory that is not there", (ULONG)NtWriteFile(file, 0, 0, 0, &io, (void *)0x10, 16, 0, 0), 0);
    LARGE_INTEGER offset, length;
    offset.QuadPart = -5;
    same("NtWriteFile at -5", (ULONG)NtWriteFile(file, 0, 0, 0, &io, large, 16, &offset, 0), INVALID_PARAMETER);
    same("NtReadFile at -5", (ULONG)NtReadFile(file, 0, 0, 0, &io, large, 16, &offset, 0), INVALID_PARAMETER);
    offset.QuadPart = 7;
    same("a position set", (ULONG)NtSetInformationFile(file, &io, &offset, 8, 14), 0);
    NtWriteFile(file, 0, 0, 0, &io, large, 16, 0, 0);
    same("the position asked", (ULONG)NtQueryInformationFile(file, &io, &data, 8, 14), 0);
    same("the position after a write", data.words[0], 7);
    same("an end of file set", (ULONG)NtSetInformationFile(file, &io, &offset, 8, 20), INVALID_DEVICE_REQUEST);
    same("NtFlushBuffersFile", (ULONG)NtFlushBuffersFile(file, &io), INVALID_DEVICE_REQUEST);
    offset.QuadPart = 0;
    length.QuadPart = 5;
    same("NtLockFile", (ULONG)NtLockFile(file, 0, 0, 0, &io, &offset, &length, 0, TRUE, TRUE), 0);
    same("NtUnlockFile", (ULONG)NtUnlockFile(file, &io, &offset, &length, 0), 0);
    CloseHandle(file);

    NAME name;
    OBJECT attributes = object(&name, L"\\??\\NUL");
    same("NtQueryAttributesFile", (ULONG)NtQueryAttributesFile(&attributes, &data), INVALID_INFO_CLASS);
    step("step 3: the services on NUL");
}

static void asynchronous(void)
{
    HANDLE file = open(L"\\??\\NUL", GENERIC_READ | GENERIC_WRITE, 1, 0, "an asynchronous open");
    HANDLE event = CreateEventW(0, TRUE, TRUE, 0);
    char bytes[16];
    LARGE_INTEGER offset;
    offset.QuadPart = 0;
    STATUS_BLOCK io = {(LONG)UNTOUCHED, UNTOUCHED};
    same("a read", (ULONG)NtReadFile(file, event, 0, 0, &io, bytes, 16, &offset, 0), END_OF_FILE);
    same("the status block of the read", (ULONG)io.status, UNTOUCHED);
    same("the event of the read", WaitForSingleObject(event, 0), WAIT_TIMEOUT);
    same("a write", (ULONG)NtWriteFile(file, event, 0, 0, &io, bytes, 16, &offset, 0), 0);
    same("the status block of the write", io.information, 16);
    same("the event of the write", WaitForSingleObject(event, 0), WAIT_OBJECT_0);
    same("a write nowhere", (ULONG)NtWriteFile(file, 0, 0, 0, &io, bytes, 16, 0, 0), INVALID_PARAMETER);
    CloseHandle(event);
    CloseHandle(file);
    step("step 4: NUL without synchronous I/O");
}

static void rights(void)
{
    char bytes[16];
    STATUS_BLOCK io;
    HANDLE file = open(L"\\??\\NUL", GENERIC_READ, 1, SYNCHRONOUS, "an open to read");
    same("a write to it", (ULONG)NtWriteFile(file, 0, 0, 0, &io, bytes, 16, 0, 0), ACCESS_DENIED);
    CloseHandle(file);
    file = open(L"\\??\\NUL", FILE_APPEND_DATA, 1, SYNCHRONOUS, "an open to append");
    same("an append to it", (ULONG)NtWriteFile(file, 0, 0, 0, &io, bytes, 16, 0, 0), 0);
    same("a read of it", (ULONG)NtReadFile(file, 0, 0, 0, &io, bytes, 16, 0, 0), ACCESS_DENIED);
    CloseHandle(file);
    step("step 5: the rights of the handle");
}

DWORD WINAPI GuiStartup(void)
{
    DbgPrint(TAG "started\n");
    app_no_error_boxes();
    app_desktop();
    by_cmd();
    by_win32();
    by_services();
    asynchronous();
    rights();
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

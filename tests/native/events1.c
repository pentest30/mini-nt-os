/* The log « System » as the Event Viewer reads it (docs/compat/m9-evenements.md):
   started by userinit as the shell of Administrator, this program starts itself
   again, with /crash, and that copy writes at 0. The kernel gives the EventLog
   service an event for the start of the system and one for the copy's end;
   the program finds both by ReadEventLog, and their text in the message file
   the registry names, by FormatMessage. Each line goes to the debug port. */
#include "app_probe.h"

#define TAG "[events] "
#define KEY L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\System\\Mino"
#define STARTED 0x60000001
#define PROGRAM_FAILED 0xE0000002

typedef HANDLE(WINAPI *OpenEventLogWFn)(const WCHAR *, const WCHAR *);
typedef BOOL(WINAPI *ReadEventLogWFn)(HANDLE, DWORD, DWORD, void *, DWORD, DWORD *, DWORD *);
typedef LONG(WINAPI *RegOpenKeyWFn)(HKEY, const WCHAR *, HKEY *);
typedef LONG(WINAPI *RegQueryValueExWFn)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);

static OpenEventLogWFn open_log;
static ReadEventLogWFn read_log;
static HMODULE messages;
static DWORD records[16384];

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (%lu)\n", what, GetLastError());
    ExitProcess(1);
}

/* The text of `record`, as the viewer makes it. */
static void show(const EVENTLOGRECORD *record)
{
    WCHAR wide[256];
    char text[256];
    DWORD_PTR arguments[8] = {0};
    const WCHAR *string = (const WCHAR *)((const BYTE *)record + record->StringOffset);
    for (WORD i = 0; i < record->NumStrings && i < 8; ++i) {
        arguments[i] = (DWORD_PTR)string;
        string += lstrlenW(string) + 1;
    }
    if (!FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ARGUMENT_ARRAY, messages, record->EventID, 0, wide,
                        256, (va_list *)arguments))
        fail("FormatMessage");
    if (!WideCharToMultiByte(CP_ACP, 0, wide, -1, text, sizeof(text), 0, 0)) fail("WideCharToMultiByte");
    DbgPrint(TAG "type %u: %s", record->EventType, text);
}

/* Shows the kernel's events of the log; whether the one of the crash is there. */
static BOOL look(void)
{
    DWORD read = 0, needed = 0;
    BOOL found = FALSE;
    HANDLE log = open_log(0, L"System");
    if (!log) return FALSE;
    while (read_log(log, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, records, sizeof(records), &read, &needed)
           && read)
        for (DWORD at = 0; at < read;) {
            const EVENTLOGRECORD *record = (const EVENTLOGRECORD *)((const BYTE *)records + at);
            if (!lstrcmpW((const WCHAR *)(record + 1), L"Mino")) {
                show(record);
                if (record->EventID == PROGRAM_FAILED) found = TRUE;
            }
            at += record->Length;
        }
    return found;
}

DWORD WINAPI GuiStartup(void)
{
    WCHAR path[MAX_PATH], expanded[MAX_PATH];
    HKEY key;
    DWORD size = sizeof(path);
    const WCHAR *line = GetCommandLineW();
    for (; *line; ++line)
        if (line[0] == L'/' && line[1] == L'c' && line[2] == L'r') {
            SetErrorMode(SEM_NOGPFAULTERRORBOX);
            *(volatile int *)0 = 1;
        }

    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    open_log = (OpenEventLogWFn)(void *)GetProcAddress(advapi32, "OpenEventLogW");
    read_log = (ReadEventLogWFn)(void *)GetProcAddress(advapi32, "ReadEventLogW");
    RegOpenKeyWFn open_key = (RegOpenKeyWFn)(void *)GetProcAddress(advapi32, "RegOpenKeyW");
    RegQueryValueExWFn query = (RegQueryValueExWFn)(void *)GetProcAddress(advapi32, "RegQueryValueExW");
    if (!open_log || !read_log || !open_key || !query) fail("advapi32");
    if (open_key(HKEY_LOCAL_MACHINE, KEY, &key) || query(key, L"EventMessageFile", 0, 0, (BYTE *)path, &size))
        fail("the source in the registry");
    if (!ExpandEnvironmentStringsW(path, expanded, MAX_PATH)
        || !(messages = LoadLibraryExW(expanded, 0, LOAD_LIBRARY_AS_DATAFILE)))
        fail("the message file");

    STARTUPINFOW startup = {.cb = sizeof(startup)};
    PROCESS_INFORMATION process;
    GetModuleFileNameW(0, path, MAX_PATH);
    WCHAR arguments[] = L"events1 /crash";
    if (!CreateProcessW(path, arguments, 0, 0, FALSE, 0, 0, 0, &startup, &process)) fail("CreateProcess");
    DWORD code = 0;
    WaitForSingleObject(process.hProcess, 60000);
    GetExitCodeProcess(process.hProcess, &code);
    DbgPrint(TAG "the copy ended: %08lx\n", code);

    /* The kernel gives its events to the service every two seconds. */
    for (int tries = 0; tries < 60; ++tries) {
        if (look()) {
            DbgPrint(TAG "done\n");
            ExitProcess(0);
        }
        Sleep(1000);
    }
    fail("the event of the crash");
    return 1;
}

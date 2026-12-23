/*
 * Objects created with an empty name: a Win32 program (subsystem WINDOWS),
 * compiled with MinGW and linked to ReactOS's ntdll and kernel32, which the
 * scenario `empty-object-name` puts on the boot disk in the place of
 * winlogon.exe. An empty name is no name (ReactOS: ob/oblife.c,
 * ObpCaptureObjectName, which keeps no name of length 0; ObInsertObject then
 * inserts the object without one). kernel32 gives it relative to
 * \BaseNamedObjects: Mino looked it up, found that directory, which is no
 * event, and CreateEventW(L"") failed with ERROR_INVALID_HANDLE. The run-time
 * library of Delphi 2009 creates such an event as it starts; the second stage
 * of an Inno Setup 5.5 installer died of it.
 * 1. CreateEventW with the name L"": an event, no error; set, it is signalled;
 * 2. a second one is another event, not signalled;
 * 3. CreateMutexW, CreateSemaphoreW and CreateFileMappingW with L"";
 * 4. a name still names: the second event of one name is the first
 *    (ERROR_ALREADY_EXISTS).
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef unsigned short WCHAR;
typedef void *HANDLE;
typedef long LONG;
typedef int BOOL;

#define INVALID_HANDLE_VALUE ((HANDLE)(LONG)-1)
#define PAGE_READWRITE 4

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) HANDLE __stdcall CreateEventW(void *security, BOOL manual, BOOL state, const WCHAR *name);
__declspec(dllimport) HANDLE __stdcall CreateMutexW(void *security, BOOL owned, const WCHAR *name);
__declspec(dllimport) HANDLE __stdcall CreateSemaphoreW(void *security, LONG count, LONG limit, const WCHAR *name);
__declspec(dllimport) HANDLE __stdcall CreateFileMappingW(HANDLE file, void *security, DWORD protect, DWORD high,
                                                          DWORD low, const WCHAR *name);
__declspec(dllimport) BOOL __stdcall SetEvent(HANDLE event);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE handle, DWORD milliseconds);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall SetLastError(DWORD error);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);

static const WCHAR EMPTY[] = L"";
static const WCHAR NAME[] = L"Mino one name";

/* What a creation gave: a handle or not, and its error. */
static HANDLE created(const char *what, HANDLE handle)
{
    DWORD error = GetLastError();

    DbgPrint("[noname] %s: %s, error %lu\n", what, handle ? "a handle" : "no handle", error);
    SetLastError(0);
    return handle;
}

void __stdcall GuiStartup(void)
{
    HANDLE first, second;
    BOOL set;

    DbgPrint("[noname] started\n");
    SetLastError(0);
    /* As Delphi's Classes unit: a manual-reset event, not signalled. */
    first = created("step 1: CreateEventW", CreateEventW(0, 1, 0, EMPTY));
    set = SetEvent(first);
    DbgPrint("[noname] step 1: set %d, wait %lu\n", set, WaitForSingleObject(first, 0));
    SetLastError(0);
    second = created("step 2: CreateEventW", CreateEventW(0, 1, 0, EMPTY));
    DbgPrint("[noname] step 2: another event: wait %lu\n", WaitForSingleObject(second, 0));
    SetLastError(0);
    created("step 3: CreateMutexW", CreateMutexW(0, 0, EMPTY));
    created("step 3: CreateSemaphoreW", CreateSemaphoreW(0, 1, 1, EMPTY));
    created("step 3: CreateFileMappingW", CreateFileMappingW(INVALID_HANDLE_VALUE, 0, PAGE_READWRITE, 0, 4096, EMPTY));
    created("step 4: a name", CreateEventW(0, 1, 0, NAME));
    created("step 4: the same name", CreateEventW(0, 1, 0, NAME));
    DbgPrint("[noname] done\n");
    ExitProcess(0);
}

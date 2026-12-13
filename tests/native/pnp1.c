/* The services of a session and the user-mode PnP manager: started by
   userinit as the shell of Administrator (a scenario's `session`), it asks
   services.exe the state of the services of `svchost -k DcomLaunch`
   (QueryServiceStatusEx: DcomLaunch, started at boot; PlugPlay, which
   minoinit set to start automatically, as syssetup does), then asks the PnP
   manager for the root of the device tree (CM_Locate_DevNodeW of setupapi:
   PNP_GetRootDeviceInstance by RPC, \pipe\plugplay) and its name
   (CM_Get_Device_IDW). services.exe sends a service its start by
   TransactNamedPipe (FSCTL_PIPE_TRANSCEIVE); before NPFS had it, no service
   ever started ("TransactNamedPipe(DcomLaunch, 80) failed (Error 1)").
   setupapi's device functions need PlugPlay: wdmaud.drv finds the audio
   filters by them (ADR-030). Each line goes to the debug port (DbgPrint). */
#include "app_probe.h"

#define TAG "[pnp] "

typedef struct {
    DWORD ServiceType;
    DWORD CurrentState;
    DWORD ControlsAccepted;
    DWORD Win32ExitCode;
    DWORD ServiceSpecificExitCode;
    DWORD CheckPoint;
    DWORD WaitHint;
    DWORD ProcessId;
    DWORD ServiceFlags;
} STATUS_PROCESS;

typedef HANDLE(WINAPI *OpenSCManagerWFn)(const WCHAR *, const WCHAR *, DWORD);
typedef HANDLE(WINAPI *OpenServiceWFn)(HANDLE, const WCHAR *, DWORD);
typedef BOOL(WINAPI *QueryServiceStatusExFn)(HANDLE, DWORD, void *, DWORD, DWORD *);
typedef BOOL(WINAPI *CloseServiceHandleFn)(HANDLE);
typedef DWORD(WINAPI *CM_Locate_DevNodeWFn)(DWORD *, WCHAR *, ULONG);
typedef DWORD(WINAPI *CM_Get_Device_IDWFn)(DWORD, WCHAR *, ULONG, ULONG);

#define MANAGER_CONNECT 0x1
#define QUERY_STATUS 0x4
#define STATUS_PROCESS_INFO 0
#define RUNNING 4
/* How long a service of the session may take to start. */
#define SERVICE_WAIT_MS 60000

static char narrow_buffer[260];
static const char *narrow(const WCHAR *w)
{
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, narrow_buffer, sizeof(narrow_buffer), 0, 0)) narrow_buffer[0] = 0;
    return narrow_buffer;
}

static void fail(const char *what)
{
    DbgPrint(TAG "FAIL %s (error %lu)\n", what, GetLastError());
    ExitProcess(1);
}

/* The state of the service `name`, once it no longer starts. */
static void report_service(HMODULE advapi32, HANDLE manager, const WCHAR *name)
{
    OpenServiceWFn open_service = (OpenServiceWFn)(void *)GetProcAddress(advapi32, "OpenServiceW");
    QueryServiceStatusExFn query =
        (QueryServiceStatusExFn)(void *)GetProcAddress(advapi32, "QueryServiceStatusEx");
    CloseServiceHandleFn close = (CloseServiceHandleFn)(void *)GetProcAddress(advapi32, "CloseServiceHandle");
    STATUS_PROCESS status;
    DWORD needed, waited;
    HANDLE service = open_service(manager, name, QUERY_STATUS);
    if (!service) fail("OpenServiceW");
    for (waited = 0;; waited += 500) {
        if (!query(service, STATUS_PROCESS_INFO, &status, sizeof status, &needed)) fail("QueryServiceStatusEx");
        if (status.CurrentState == RUNNING || waited >= SERVICE_WAIT_MS) break;
        Sleep(500);
    }
    close(service);
    DbgPrint(TAG "%s: state %lu, exit code %lu\n", narrow(name), status.CurrentState, status.Win32ExitCode);
}

DWORD WINAPI GuiStartup(void)
{
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    OpenSCManagerWFn open_manager = (OpenSCManagerWFn)(void *)GetProcAddress(advapi32, "OpenSCManagerW");
    if (!open_manager) fail("advapi32");
    HANDLE manager = open_manager(0, 0, MANAGER_CONNECT);
    if (!manager) fail("OpenSCManagerW");
    report_service(advapi32, manager, L"DcomLaunch");
    report_service(advapi32, manager, L"PlugPlay");

    HMODULE setupapi = LoadLibraryW(L"setupapi.dll");
    CM_Locate_DevNodeWFn locate = (CM_Locate_DevNodeWFn)(void *)GetProcAddress(setupapi, "CM_Locate_DevNodeW");
    CM_Get_Device_IDWFn device_id = (CM_Get_Device_IDWFn)(void *)GetProcAddress(setupapi, "CM_Get_Device_IDW");
    if (!locate || !device_id) fail("setupapi");
    DWORD root = 0;
    DWORD result = locate(&root, 0, 0);
    DbgPrint(TAG "CM_Locate_DevNodeW (the root): %lu\n", result);
    if (result == 0) {
        WCHAR id[200];
        result = device_id(root, id, 200, 0);
        DbgPrint(TAG "CM_Get_Device_IDW: %lu, %s\n", result, result == 0 ? narrow(id) : "");
    }
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

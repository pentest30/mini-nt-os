/* The window « Network Connections » and what it is made of, started by
   userinit as the shell of Administrator (a scenario's `session`, with
   `net = e1000`).

   The kernel writes its network card as a device of the class Net
   (`ntoskrnl::pnp`), whose Driver leads to the key where NetCfgInstanceId
   names its interface; minoinit registers netshell, the DLL of the window.
   Without the first, the window was empty; without the second, the folder had
   no class (E_ACCESSDENIED from SHCoCreateInstance) and the window closed as
   it opened.
   1. the devices of the class Net (SetupDiGetClassDevs, as netshell asks),
      with their description and driver;
   2. the folder (CLSID_NetworkConnections): its items and their names;
   3. « Status », the default command of a connection (its double-click). netshell
      shows it for the connections it listed when the object of the icons beside
      the clock (stobject's SysTray, which minoinit registers) asked for it. This
      program does explorer's part: a window of the class Shell_TrayWnd, which
      takes the icons, and the object, by the value that names it.
   It starts once PlugPlay answers (plugplay.h). Each line goes to the debug
   port (DbgPrint); a failure says FAIL. */
#define COBJMACROS
#include "app_probe.h"
#include <ole2.h>
#include <docobj.h>
#include <setupapi.h>
#include <shlobj.h>
#include "plugplay.h"

#define TAG "[netcon] "

static const GUID class_net = {0x4D36E972, 0xE325, 0x11CE, {0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18}};
static const GUID network_connections = {0x7007ACC7, 0x3202, 0x11D1, {0xAA, 0xD2, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E}};
static const GUID iid_shell_folder = {0x000214E6, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID iid_context_menu = {0x000214E4, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID iid_command_target = {0xB722BCCB, 0x4E68, 0x101B, {0xA2, 0xBC, 0x00, 0xAA, 0x00, 0x40, 0x47, 0x70}};
static const GUID shell_service_object = {0x000214D2, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};

typedef HDEVINFO(WINAPI *GetClassDevsFn)(const GUID *, const WCHAR *, HWND, DWORD);
typedef BOOL(WINAPI *EnumDeviceFn)(HDEVINFO, DWORD, SP_DEVINFO_DATA *);
typedef BOOL(WINAPI *DevicePropertyFn)(HDEVINFO, SP_DEVINFO_DATA *, DWORD, DWORD *, BYTE *, DWORD, DWORD *);
typedef HRESULT(WINAPI *CoInitializeFn)(void *);
typedef HRESULT(WINAPI *CoCreateInstanceFn)(const GUID *, IUnknown *, DWORD, const GUID *, void **);
typedef HRESULT(WINAPI *ClassFromStringFn)(const WCHAR *, GUID *);
typedef LONG(WINAPI *OpenKeyFn)(HKEY, const WCHAR *, DWORD, REGSAM, HKEY *);
typedef LONG(WINAPI *QueryValueFn)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);

static char narrow_buffer[2][300];
static const char *narrow(int which, const WCHAR *w)
{
    char *buffer = narrow_buffer[which];
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, buffer, sizeof narrow_buffer[0], 0, 0)) buffer[0] = 0;
    return buffer;
}

static void fail(const char *what, DWORD error)
{
    DbgPrint(TAG "FAIL %s (%lx)\n", what, error);
    ExitProcess(1);
}

static FARPROC entry(HMODULE module, const char *name)
{
    FARPROC procedure = GetProcAddress(module, name);
    if (!procedure) fail(name, GetLastError());
    return procedure;
}

static void devices(void)
{
    HMODULE setupapi = LoadLibraryW(L"setupapi.dll");
    GetClassDevsFn get_class_devs = (GetClassDevsFn)(void *)entry(setupapi, "SetupDiGetClassDevsW");
    EnumDeviceFn enum_device = (EnumDeviceFn)(void *)entry(setupapi, "SetupDiEnumDeviceInfo");
    DevicePropertyFn property = (DevicePropertyFn)(void *)entry(setupapi, "SetupDiGetDeviceRegistryPropertyW");
    HDEVINFO set = get_class_devs(&class_net, 0, 0, DIGCF_PRESENT);
    SP_DEVINFO_DATA device;
    WCHAR description[100], driver[100];
    DWORD i;

    if (set == INVALID_HANDLE_VALUE) fail("SetupDiGetClassDevsW", GetLastError());
    for (i = 0;; i++) {
        device.cbSize = sizeof device;
        if (!enum_device(set, i, &device)) break;
        if (!property(set, &device, SPDRP_DEVICEDESC, 0, (BYTE *)description, sizeof description, 0) ||
            !property(set, &device, SPDRP_DRIVER, 0, (BYTE *)driver, sizeof driver, 0))
            fail("SetupDiGetDeviceRegistryPropertyW", GetLastError());
        DbgPrint(TAG "device %lu: %s, driver %s\n", i, narrow(0, description), narrow(1, driver));
    }
    DbgPrint(TAG "devices of the class Net: %lu\n", i);
}

/* The window that takes the icons beside the clock, explorer's. */
static volatile HWND tray;
static volatile LONG icons;
static LRESULT CALLBACK tray_procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_COPYDATA) {
        InterlockedIncrement(&icons);
        return TRUE;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static DWORD WINAPI tray_thread(void *unused)
{
    WNDCLASSW class = {0};
    MSG message;
    (void)unused;
    class.lpfnWndProc = tray_procedure;
    class.hInstance = GetModuleHandleW(0);
    class.lpszClassName = L"Shell_TrayWnd";
    if (!RegisterClassW(&class)) fail("RegisterClassW", GetLastError());
    tray = CreateWindowExW(0, L"Shell_TrayWnd", L"", WS_POPUP, 0, 0, 10, 10, 0, 0, class.hInstance, 0);
    if (!tray) fail("CreateWindowExW", GetLastError());
    while (GetMessageW(&message, 0, 0, 0) > 0) DispatchMessageW(&message);
    return 0;
}

/* The object of the icons, as explorer makes it (InitShellServices). */
static void start_tray_object(CoCreateInstanceFn create, HMODULE ole32)
{
    static const WCHAR services[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad";
    HMODULE advapi32 = LoadLibraryW(L"advapi32.dll");
    OpenKeyFn open = (OpenKeyFn)(void *)entry(advapi32, "RegOpenKeyExW");
    QueryValueFn query = (QueryValueFn)(void *)entry(advapi32, "RegQueryValueExW");
    ClassFromStringFn class_from_string = (ClassFromStringFn)(void *)entry(ole32, "CLSIDFromString");
    WCHAR text[60] = {0};
    DWORD size = sizeof text - sizeof(WCHAR), start = GetTickCount();
    IOleCommandTarget *object;
    HKEY key;
    GUID class;
    LONG error = open(HKEY_LOCAL_MACHINE, services, 0, KEY_READ, &key);
    HRESULT result;

    if (!error) error = query(key, L"SysTray", 0, 0, (BYTE *)text, &size);
    if (error) fail("no SysTray object for the icons", (DWORD)error);
    CreateThread(0, 0, tray_thread, 0, 0, 0);
    while (!tray) Sleep(10);
    result = class_from_string(text, &class);
    if (SUCCEEDED(result)) result = create(&class, 0, CLSCTX_INPROC_SERVER, &iid_command_target, (void **)&object);
    if (SUCCEEDED(result)) result = IOleCommandTarget_Exec(object, &shell_service_object, OLECMDID_NEW, 0, 0, 0);
    if (FAILED(result)) fail("the SysTray object", (DWORD)result);
    while (!icons && GetTickCount() - start < 30000) Sleep(50);
    DbgPrint(TAG "the SysTray object gives icons: %s\n", icons ? "yes" : "no");
}

/* Sees the window of the status, says its title and closes it. */
static BOOL CALLBACK see_status(HWND window, LPARAM seen)
{
    WCHAR class[20], title[100];
    DWORD process;
    GetWindowThreadProcessId(window, &process);
    if (process != GetCurrentProcessId() || !IsWindowVisible(window) || !GetClassNameW(window, class, 20) ||
        lstrcmpW(class, L"#32770") || !GetWindowTextW(window, title, 100))
        return TRUE;
    DbgPrint(TAG "status: a window \"%s\"\n", narrow(1, title));
    PostMessageW(window, WM_CLOSE, 0, 0);
    *(BOOL *)seen = TRUE;
    return FALSE;
}

static DWORD WINAPI status_thread(void *unused)
{
    BOOL seen = FALSE;
    DWORD start = GetTickCount();
    (void)unused;
    while (!seen) {
        if (GetTickCount() - start > 30000) fail("no window for the status", 0);
        Sleep(200);
        EnumWindows(see_status, (LPARAM)&seen);
    }
    return 0;
}

static void status(IShellFolder *connections, ITEMIDLIST *item)
{
    const ITEMIDLIST *child = item;
    HMENU menu = CreatePopupMenu();
    CMINVOKECOMMANDINFO command = {0};
    DWORD start = GetTickCount();
    IContextMenu *commands;
    HRESULT result = IShellFolder_GetUIObjectOf(connections, 0, 1, &child, &iid_context_menu, 0, (void **)&commands);
    UINT verb;

    if (FAILED(result)) fail("GetUIObjectOf", (DWORD)result);
    result = IContextMenu_QueryContextMenu(commands, menu, 0, 1, 0x7FFF, CMF_NORMAL);
    verb = GetMenuDefaultItem(menu, FALSE, 0);
    if (FAILED(result) || verb == (UINT)-1) fail("no default command", (DWORD)result);
    command.cbSize = sizeof command;
    command.lpVerb = (const char *)(ULONG_PTR)(verb - 1);
    command.nShow = SW_SHOWNORMAL;
    CreateThread(0, 0, status_thread, 0, 0, 0);
    /* The object lists the connections in its own thread, after its first icons. */
    while (FAILED(result = IContextMenu_InvokeCommand(commands, &command)) && GetTickCount() - start < 20000) Sleep(200);
    DbgPrint(TAG "the default command of the connection (%u): %lx\n", verb - 1, (DWORD)result);
    IContextMenu_Release(commands);
}

static void folder(void)
{
    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    CoInitializeFn initialize = (CoInitializeFn)(void *)entry(ole32, "CoInitialize");
    CoCreateInstanceFn create = (CoCreateInstanceFn)(void *)entry(ole32, "CoCreateInstance");
    IShellFolder *connections;
    IEnumIDList *items;
    ITEMIDLIST *item, *first = 0;
    STRRET name;
    ULONG fetched, count = 0;
    HRESULT result;

    initialize(0);
    result = create(&network_connections, 0, CLSCTX_INPROC_SERVER, &iid_shell_folder, (void **)&connections);
    DbgPrint(TAG "CoCreateInstance(CLSID_NetworkConnections): %lx\n", (DWORD)result);
    if (FAILED(result)) fail("no folder", (DWORD)result);
    result = IShellFolder_EnumObjects(connections, 0, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &items);
    if (result != S_OK) fail("EnumObjects", (DWORD)result);
    while (IEnumIDList_Next(items, 1, &item, &fetched) == S_OK && fetched == 1) {
        result = IShellFolder_GetDisplayNameOf(connections, item, SHGDN_NORMAL, &name);
        if (FAILED(result) || name.uType != STRRET_WSTR) fail("GetDisplayNameOf", (DWORD)result);
        DbgPrint(TAG "connection %lu: %s\n", count++, narrow(0, name.pOleStr));
        if (!first) first = item;
    }
    DbgPrint(TAG "connections in the window: %lu\n", count);
    if (first) {
        start_tray_object(create, ole32);
        status(connections, first);
    }
    IEnumIDList_Release(items);
    IShellFolder_Release(connections);
}

DWORD WINAPI GuiStartup(void)
{
    wait_for_plug_and_play(TAG);
    devices();
    folder();
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

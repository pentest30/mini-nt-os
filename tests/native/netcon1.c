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
   2. the folder (CLSID_NetworkConnections): its items and their names.
   It starts once PlugPlay answers (plugplay.h). Each line goes to the debug
   port (DbgPrint); a failure says FAIL. */
#define COBJMACROS
#include "app_probe.h"
#include <ole2.h>
#include <setupapi.h>
#include <shlobj.h>
#include "plugplay.h"

#define TAG "[netcon] "

static const GUID class_net = {0x4D36E972, 0xE325, 0x11CE, {0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18}};
static const GUID network_connections = {0x7007ACC7, 0x3202, 0x11D1, {0xAA, 0xD2, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E}};
static const GUID iid_shell_folder = {0x000214E6, 0x0000, 0x0000, {0xC0, 0, 0, 0, 0, 0, 0, 0x46}};

typedef HDEVINFO(WINAPI *GetClassDevsFn)(const GUID *, const WCHAR *, HWND, DWORD);
typedef BOOL(WINAPI *EnumDeviceFn)(HDEVINFO, DWORD, SP_DEVINFO_DATA *);
typedef BOOL(WINAPI *DevicePropertyFn)(HDEVINFO, SP_DEVINFO_DATA *, DWORD, DWORD *, BYTE *, DWORD, DWORD *);
typedef HRESULT(WINAPI *CoInitializeFn)(void *);
typedef HRESULT(WINAPI *CoCreateInstanceFn)(const GUID *, IUnknown *, DWORD, const GUID *, void **);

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

static void folder(void)
{
    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    CoInitializeFn initialize = (CoInitializeFn)(void *)entry(ole32, "CoInitialize");
    CoCreateInstanceFn create = (CoCreateInstanceFn)(void *)entry(ole32, "CoCreateInstance");
    IShellFolder *connections;
    IEnumIDList *items;
    ITEMIDLIST *item;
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
    }
    DbgPrint(TAG "connections in the window: %lu\n", count);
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

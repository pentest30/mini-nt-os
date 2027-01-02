/* The hardware of the machine, as the Device Manager lists it
   (docs/compat/m9-materiel.md), started by userinit as the shell of
   Administrator (a scenario's `session`).

   devmgmt.exe shows the devices by type from what the registry holds: every
   instance under Enum (SetupDiGetClassDevs, all classes), the class that its
   ClassGUID names, whose name and icon are under Control\Class, and its state
   (CM_Get_DevNode_Status, which umpnpmgr asks the kernel by
   NtPlugPlayControl). This program prints one line for each device, in the
   order of the registry: the name of its class, its own, its state, and its
   instance. A device without a class name, a name or a state says FAIL.

   It starts once PlugPlay answers (plugplay.h). Each line goes to the debug
   port (DbgPrint). */
#include "app_probe.h"
#include <setupapi.h>
#include <cfgmgr32.h>
#include "plugplay.h"

#define TAG "[hwlist] "

typedef HDEVINFO(WINAPI *GetClassDevsFn)(const GUID *, const WCHAR *, HWND, DWORD);
typedef BOOL(WINAPI *EnumDeviceFn)(HDEVINFO, DWORD, SP_DEVINFO_DATA *);
typedef BOOL(WINAPI *DevicePropertyFn)(HDEVINFO, SP_DEVINFO_DATA *, DWORD, DWORD *, BYTE *, DWORD, DWORD *);
typedef BOOL(WINAPI *InstanceIdFn)(HDEVINFO, SP_DEVINFO_DATA *, WCHAR *, DWORD, DWORD *);
typedef BOOL(WINAPI *ClassDescriptionFn)(const GUID *, WCHAR *, DWORD, DWORD *);
typedef DWORD(WINAPI *DevNodeStatusFn)(ULONG *, ULONG *, DWORD, ULONG);

static DWORD listed;

static char narrow_buffer[3][300];
static const char *narrow(int which, const WCHAR *w)
{
    char *buffer = narrow_buffer[which];
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, buffer, sizeof narrow_buffer[0], 0, 0)) buffer[0] = 0;
    return buffer;
}

static FARPROC entry(HMODULE module, const char *name)
{
    FARPROC procedure = GetProcAddress(module, name);
    if (!procedure) {
        DbgPrint(TAG "FAIL setupapi has no %s (error %lu)\n", name, GetLastError());
        ExitProcess(1);
    }
    return procedure;
}

DWORD WINAPI GuiStartup(void)
{
    HMODULE setupapi;
    HDEVINFO set;
    SP_DEVINFO_DATA device;
    WCHAR class_name[150], name[150], id[200];
    char state[40];
    DWORD i;

    wait_for_plug_and_play(TAG);
    setupapi = LoadLibraryW(L"setupapi.dll");
    GetClassDevsFn get_class_devs = (GetClassDevsFn)(void *)entry(setupapi, "SetupDiGetClassDevsW");
    EnumDeviceFn enum_device = (EnumDeviceFn)(void *)entry(setupapi, "SetupDiEnumDeviceInfo");
    DevicePropertyFn property = (DevicePropertyFn)(void *)entry(setupapi, "SetupDiGetDeviceRegistryPropertyW");
    InstanceIdFn instance_id = (InstanceIdFn)(void *)entry(setupapi, "SetupDiGetDeviceInstanceIdW");
    ClassDescriptionFn class_description =
        (ClassDescriptionFn)(void *)entry(setupapi, "SetupDiGetClassDescriptionW");
    DevNodeStatusFn status_of = (DevNodeStatusFn)(void *)entry(setupapi, "CM_Get_DevNode_Status");

    set = get_class_devs(0, 0, 0, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (set == INVALID_HANDLE_VALUE) {
        DbgPrint(TAG "FAIL SetupDiGetClassDevsW (error %lu)\n", GetLastError());
        ExitProcess(1);
    }
    for (i = 0;; i++) {
        ULONG status = 0, problem = 0;
        DWORD answer;
        device.cbSize = sizeof device;
        if (!enum_device(set, i, &device)) break;
        if (!instance_id(set, &device, id, 200, 0)) id[0] = 0;
        /* The root of the tree (HTREE\ROOT\0): the Device Manager leaves it out too. */
        if (id[0] == 'H' && id[1] == 'T') continue;
        if (!class_description(&device.ClassGuid, class_name, 150, 0) || !class_name[0]) {
            DbgPrint(TAG "FAIL no class name (error %lu): %s\n", GetLastError(), narrow(2, id));
            continue;
        }
        if (!property(set, &device, SPDRP_DEVICEDESC, 0, (BYTE *)name, sizeof name, 0) || !name[0]) {
            DbgPrint(TAG "FAIL no name (error %lu): %s\n", GetLastError(), narrow(2, id));
            continue;
        }
        answer = status_of(&status, &problem, device.DevInst, 0);
        if (answer != CR_SUCCESS) {
            DbgPrint(TAG "FAIL no state (CONFIGRET %lu): %s\n", answer, narrow(2, id));
            continue;
        }
        if (status & DN_HAS_PROBLEM)
            wsprintfA(state, "problem %lu", problem);
        else
            wsprintfA(state, status & DN_STARTED ? "started" : "stopped");
        listed++;
        DbgPrint(TAG "%s: %s, %s, %s\n", narrow(0, class_name), narrow(1, name), state, narrow(2, id));
    }
    DbgPrint(TAG "devices: %lu\n", listed);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

/* The sound card as programs see it (ADR-030), started by userinit as the
   shell of Administrator (a scenario's `session`, with `audio = hda`).

   The kernel finds QEMU's HD Audio controller, serves its render filter
   (kernel streaming) and writes its interfaces to the registry. This
   program finds them as wdmaud.drv does: SetupDiGetClassDevs of
   KSCATEGORY_AUDIO (setupapi, by RPC to PlugPlay for the device). It opens
   the filter by the interface's path and asks it a few properties itself
   (IOCTL_KS_PROPERTY, overlapped, as mmixer does). Then winmm, whose
   Drivers32 `wave` is wdmaud.drv: its mmixer reads the filter's pins and
   topology and makes one wave output and one mixer of it, whose destination
   is the filter's output pin (Speakers) with its volume and mute, and whose
   source is the bridge pin (Wave) with its volume. Each line goes to the
   debug port (DbgPrint). */
#include "app_probe.h"
#include <mmsystem.h>
#include <setupapi.h>

#define TAG "[sound] "

static const GUID category_audio = {0x6994AD04, 0x93EF, 0x11D0, {0xA3, 0xCC, 0x00, 0xA0, 0xC9, 0x22, 0x31, 0x96}};
static const GUID property_set_pin = {0x8C134960, 0x51AD, 0x11CF, {0x87, 0x8A, 0x94, 0xF8, 0x01, 0xC1, 0x00, 0x00}};
static const GUID property_set_topology = {0x720D4AC0, 0x7533, 0x11D0, {0xA5, 0xD6, 0x28, 0xDB, 0x04, 0xC1, 0x00, 0x00}};
#define IOCTL_KS_PROPERTY 0x002F0003
#define KSPROPERTY_TYPE_GET 1
#define PIN_CTYPES 1
#define TOPOLOGY_NODES 1

typedef struct {
    GUID set;
    ULONG id;
    ULONG flags;
} KS_PROPERTY;

typedef HDEVINFO(WINAPI *GetClassDevsFn)(const GUID *, const WCHAR *, HWND, DWORD);
typedef BOOL(WINAPI *EnumInterfacesFn)(HDEVINFO, SP_DEVINFO_DATA *, const GUID *, DWORD, SP_DEVICE_INTERFACE_DATA *);
typedef BOOL(WINAPI *InterfaceDetailFn)(HDEVINFO, SP_DEVICE_INTERFACE_DATA *, SP_DEVICE_INTERFACE_DETAIL_DATA_W *,
                                        DWORD, DWORD *, SP_DEVINFO_DATA *);
typedef UINT(WINAPI *GetNumDevsFn)(void);
typedef MMRESULT(WINAPI *WaveOutCapsFn)(UINT_PTR, WAVEOUTCAPSW *, UINT);
typedef MMRESULT(WINAPI *MixerCapsFn)(UINT_PTR, MIXERCAPSW *, UINT);
typedef MMRESULT(WINAPI *MixerLineFn)(HMIXEROBJ, MIXERLINEW *, DWORD);

static char narrow_buffer[300];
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

static FARPROC entry(HMODULE module, const char *name)
{
    FARPROC procedure = GetProcAddress(module, name);
    if (!procedure) fail(name);
    return procedure;
}

/* A KS property of the filter, as mmixer asks it: overlapped, its event
   waited for if the request is pending. FALSE and the error otherwise. */
static BOOL ks_property(HANDLE filter, const GUID *set, ULONG id, void *value, DWORD size, DWORD *returned)
{
    KS_PROPERTY property = {*set, id, KSPROPERTY_TYPE_GET};
    OVERLAPPED overlapped = {0};
    DWORD error;
    BOOL ok;
    overlapped.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    if (!overlapped.hEvent) fail("CreateEventW");
    *returned = 0;
    ok = DeviceIoControl(filter, IOCTL_KS_PROPERTY, &property, sizeof property, value, size, returned, &overlapped);
    if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(filter, &overlapped, returned, TRUE);
    error = GetLastError();
    CloseHandle(overlapped.hEvent);
    SetLastError(error);
    return ok;
}

/* The interfaces of KSCATEGORY_AUDIO; the filter of the first, opened and
   asked its pin types and the size of its node list. */
static void interfaces(void)
{
    HMODULE setupapi = LoadLibraryW(L"setupapi.dll");
    GetClassDevsFn get_class_devs = (GetClassDevsFn)(void *)entry(setupapi, "SetupDiGetClassDevsW");
    EnumInterfacesFn enum_interfaces = (EnumInterfacesFn)(void *)entry(setupapi, "SetupDiEnumDeviceInterfaces");
    InterfaceDetailFn detail = (InterfaceDetailFn)(void *)entry(setupapi, "SetupDiGetDeviceInterfaceDetailW");
    static union {
        SP_DEVICE_INTERFACE_DETAIL_DATA_W data;
        BYTE bytes[600];
    } path;
    SP_DEVICE_INTERFACE_DATA data;
    DWORD count, needed, returned;
    HANDLE filter;
    ULONG pin_types = 0;
    HDEVINFO set = get_class_devs(&category_audio, 0, 0, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) fail("SetupDiGetClassDevsW");
    for (count = 0;; count++) {
        data.cbSize = sizeof data;
        if (!enum_interfaces(set, 0, &category_audio, count, &data)) break;
    }
    DbgPrint(TAG "SetupDiGetClassDevs: %lu interface(s) of KSCATEGORY_AUDIO\n", count);
    if (count == 0) return;
    data.cbSize = sizeof data;
    enum_interfaces(set, 0, &category_audio, 0, &data);
    path.data.cbSize = sizeof path.data;
    if (!detail(set, &data, &path.data, sizeof path, &needed, 0)) fail("SetupDiGetDeviceInterfaceDetailW");
    DbgPrint(TAG "interface: %s\n", narrow(path.data.DevicePath));

    filter = CreateFileW(path.data.DevicePath, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, 0);
    if (filter == INVALID_HANDLE_VALUE) fail("CreateFileW of the filter");
    if (!ks_property(filter, &property_set_pin, PIN_CTYPES, &pin_types, sizeof pin_types, &returned))
        fail("KSPROPERTY_PIN_CTYPES");
    DbgPrint(TAG "filter: %lu pin types\n", pin_types);
    /* The size of a list: a warning, ERROR_MORE_DATA, with the bytes it
       needs. */
    if (ks_property(filter, &property_set_topology, TOPOLOGY_NODES, 0, 0, &returned)) fail("no size query");
    DbgPrint(TAG "filter: nodes need %lu bytes (error %lu)\n", returned, GetLastError());
    CloseHandle(filter);
}

/* winmm's devices, which wdmaud.drv makes of the filter. */
static void devices(void)
{
    HMODULE winmm = LoadLibraryW(L"winmm.dll");
    GetNumDevsFn wave_count = (GetNumDevsFn)(void *)entry(winmm, "waveOutGetNumDevs");
    WaveOutCapsFn wave_caps = (WaveOutCapsFn)(void *)entry(winmm, "waveOutGetDevCapsW");
    GetNumDevsFn mixer_count = (GetNumDevsFn)(void *)entry(winmm, "mixerGetNumDevs");
    MixerCapsFn mixer_caps = (MixerCapsFn)(void *)entry(winmm, "mixerGetDevCapsW");
    MixerLineFn line_info = (MixerLineFn)(void *)entry(winmm, "mixerGetLineInfoW");
    WAVEOUTCAPSW wave;
    MIXERCAPSW mixer;
    MIXERLINEW line;
    MMRESULT result;
    UINT waves = wave_count(), mixers = mixer_count();

    DbgPrint(TAG "waveOutGetNumDevs: %u\n", waves);
    if (waves) {
        result = wave_caps(0, &wave, sizeof wave);
        if (result != MMSYSERR_NOERROR) DbgPrint(TAG "FAIL waveOutGetDevCapsW: %u\n", result);
        else
            DbgPrint(TAG "waveOut 0: \"%s\", %u channels, formats 0x%lx\n", narrow(wave.szPname), wave.wChannels,
                     wave.dwFormats);
    }
    DbgPrint(TAG "mixerGetNumDevs: %u\n", mixers);
    if (mixers) {
        result = mixer_caps(0, &mixer, sizeof mixer);
        if (result != MMSYSERR_NOERROR) DbgPrint(TAG "FAIL mixerGetDevCapsW: %u\n", result);
        else DbgPrint(TAG "mixer 0: \"%s\", %lu destination(s)\n", narrow(mixer.szPname), mixer.cDestinations);
        line.cbStruct = sizeof line;
        line.dwDestination = 0;
        result = line_info((HMIXEROBJ)0, &line, MIXER_OBJECTF_MIXER | MIXER_GETLINEINFOF_DESTINATION);
        if (result != MMSYSERR_NOERROR) DbgPrint(TAG "FAIL mixerGetLineInfoW: %u\n", result);
        else
            DbgPrint(TAG "destination 0: \"%s\", %lu source(s), %lu control(s)\n", narrow(line.szName),
                     line.cConnections, line.cControls);
    }
}

DWORD WINAPI GuiStartup(void)
{
    /* setupapi asks PlugPlay for the device, and winmm's wdmaud.drv asks it
       too: the session may come before services.exe has started it. */
    DWORD state = app_wait_service(L"PlugPlay", 60000);
    if (state != 4) {
        SetLastError(state);
        fail("PlugPlay not running: its state");
    }
    interfaces();
    devices();
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

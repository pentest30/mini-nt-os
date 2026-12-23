/*
 * DirectInput 8 (M8): the keyboard and the mouse through the pinned dinput8
 * (Wine's dinput, ReactOS 0.4.16), whose system devices take their input
 * from low-level hooks (WH_KEYBOARD_LL, WH_MOUSE_LL) set in a thread of its
 * own. A Win32 program (subsystem WINDOWS), compiled with MinGW and linked
 * to ReactOS's kernel32, user32 and dinput8, which the scenario `dinput`
 * puts on the boot disk in the place of winlogon.exe. On WinSta0\Default,
 * its window covers the screen and is in the foreground; the keyboard and
 * the mouse are acquired non-exclusively for it, with event buffers.
 *
 * The keyboard: dinput8 describes each key by its name (GetKeyNameText) when
 * it creates the device, and keeps only the keys that have one. The program
 * reads the names of three objects (GetObjectInfo: Esc, A, and right Ctrl,
 * an extended key), then QEMU types A and B: GetDeviceData gives each key
 * down (0x80) and up, GetDeviceState no key down afterwards.
 *
 * The mouse: QEMU moves it by (20, -10) and clicks: GetDeviceState gives the
 * move's delta on the X and Y axes (Wine takes it from the hook's point and
 * GetCursorPos, the cursor not moved yet), GetDeviceData the move and the
 * left button down and up; the cursor itself has moved (non-exclusive).
 *
 * Past the edge: QEMU then moves it right by 1200, more than the screen has
 * left of the cursor. The cursor stops at the edge; DirectInput still gives
 * the whole move (a game that turns its view with the mouse counts on it).
 *
 * The foreground (DISCL_FOREGROUND): another window of the program comes to
 * the foreground; dinput's WH_CALLWNDPROC hook sees the WM_ACTIVATE of the
 * devices' window and lets both devices go (DIERR_NOTACQUIRED), and Acquire
 * fails (DIERR_OTHERAPPHASPRIO) until the window is back in the foreground.
 *
 * Each step goes to the debug port (DbgPrint). The data formats are
 * DirectInput's c_dfDIKeyboard and c_dfDIMouse, which an application takes
 * from dinput8.lib (data, not functions); the program builds the same here,
 * without a C runtime (-nostdlib, entry point GuiStartup).
 */
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include "app_probe.h"
#include <initguid.h>
#include <dinput.h>

#define TAG "[dinput] "

static DIOBJECTDATAFORMAT key_objects[256];
static DIDATAFORMAT key_format = {sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS, 256, 256,
                                  key_objects};

static DIOBJECTDATAFORMAT mouse_objects[] = {
    {&GUID_XAxis, DIMOFS_X, DIDFT_ANYINSTANCE | DIDFT_AXIS, 0},
    {&GUID_YAxis, DIMOFS_Y, DIDFT_ANYINSTANCE | DIDFT_AXIS, 0},
    {&GUID_ZAxis, DIMOFS_Z, DIDFT_OPTIONAL | DIDFT_ANYINSTANCE | DIDFT_AXIS, 0},
    {&GUID_Button, DIMOFS_BUTTON0, DIDFT_ANYINSTANCE | DIDFT_BUTTON, 0},
    {&GUID_Button, DIMOFS_BUTTON1, DIDFT_ANYINSTANCE | DIDFT_BUTTON, 0},
    {&GUID_Button, DIMOFS_BUTTON2, DIDFT_OPTIONAL | DIDFT_ANYINSTANCE | DIDFT_BUTTON, 0},
    {&GUID_Button, DIMOFS_BUTTON3, DIDFT_OPTIONAL | DIDFT_ANYINSTANCE | DIDFT_BUTTON, 0},
};
static DIDATAFORMAT mouse_format = {sizeof(DIDATAFORMAT), sizeof(DIOBJECTDATAFORMAT), DIDF_RELAXIS,
                                    sizeof(DIMOUSESTATE), 7, mouse_objects};

static LRESULT CALLBACK proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam)
{
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

static void pump(void)
{
    MSG msg;
    while (PeekMessageW(&msg, 0, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void wait(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(GetTickCount() - end) < 0) {
        pump();
        Sleep(10);
    }
}

static void fail(const char *what, HRESULT hr)
{
    DbgPrint(TAG "FAIL: %s %08lx\n", what, hr);
    DbgPrint(TAG "done\n");
    ExitProcess(1);
}

/* A device of `guid` in `format`, non-exclusive in the foreground of
   `hwnd`, with a buffer of 32 events, acquired. */
static IDirectInputDevice8W *device(IDirectInput8W *dinput, REFGUID guid, DIDATAFORMAT *format, HWND hwnd,
                                    const char *what)
{
    IDirectInputDevice8W *device = 0;
    DIPROPDWORD buffer;
    HRESULT hr;

    if (FAILED(hr = IDirectInput8_CreateDevice(dinput, guid, &device, 0))) fail("CreateDevice", hr);
    if (FAILED(hr = IDirectInputDevice8_SetDataFormat(device, format))) fail("SetDataFormat", hr);
    hr = IDirectInputDevice8_SetCooperativeLevel(device, hwnd, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND);
    if (FAILED(hr)) fail("SetCooperativeLevel", hr);
    buffer.diph.dwSize = sizeof(buffer);
    buffer.diph.dwHeaderSize = sizeof(buffer.diph);
    buffer.diph.dwObj = 0;
    buffer.diph.dwHow = DIPH_DEVICE;
    buffer.dwData = 32;
    if (FAILED(hr = IDirectInputDevice8_SetProperty(device, DIPROP_BUFFERSIZE, &buffer.diph)))
        fail("SetProperty", hr);
    hr = IDirectInputDevice8_Acquire(device);
    DbgPrint(TAG "%s acquired: %08lx\n", what, hr);
    if (FAILED(hr)) fail("Acquire", hr);
    return device;
}

/* The name of the keyboard's object at offset `dik` (GetObjectInfo, from
   GetKeyNameTextW), in ASCII; "(hr)" if it has none. */
static void key_name(IDirectInputDevice8W *keyboard, DWORD dik, char *name, int size)
{
    DIDEVICEOBJECTINSTANCEW info;
    HRESULT hr;
    int i;

    info.dwSize = sizeof(info);
    hr = IDirectInputDevice8_GetObjectInfo(keyboard, &info, dik, DIPH_BYOFFSET);
    if (FAILED(hr)) {
        wsprintfA(name, "(%08lx)", hr);
        return;
    }
    for (i = 0; i < size - 1 && info.tszName[i]; ++i)
        name[i] = (char)info.tszName[i];
    name[i] = 0;
}

static void test_keyboard(IDirectInputDevice8W *keyboard)
{
    DIDEVICEOBJECTDATA data[32];
    BYTE keys[256];
    char esc[32], a[32], rctrl[32];
    DWORD count, end, events = 0, i, down = 0;
    HRESULT hr;

    key_name(keyboard, DIK_ESCAPE, esc, sizeof esc);
    key_name(keyboard, DIK_A, a, sizeof a);
    key_name(keyboard, DIK_RCONTROL, rctrl, sizeof rctrl);
    DbgPrint(TAG "key names: %s, %s, %s\n", esc, a, rctrl);

    DbgPrint(TAG "waiting for keys\n");
    for (end = GetTickCount() + 8000; events < 4 && (LONG)(GetTickCount() - end) < 0;) {
        pump();
        count = 32;
        hr = IDirectInputDevice8_GetDeviceData(keyboard, sizeof(data[0]), data, &count, 0);
        if (FAILED(hr)) fail("GetDeviceData", hr);
        for (i = 0; i < count; ++i, ++events)
            DbgPrint(TAG "key %02lx %02lx\n", data[i].dwOfs, data[i].dwData & 0xFF);
        Sleep(10);
    }
    hr = IDirectInputDevice8_GetDeviceState(keyboard, sizeof(keys), keys);
    for (i = 0; i < 256; ++i)
        if (keys[i] & 0x80) ++down;
    DbgPrint(TAG "keyboard: %lu events; GetDeviceState %08lx, %lu keys down\n", events, hr, down);
}

static void test_mouse(IDirectInputDevice8W *mouse)
{
    DIDEVICEOBJECTDATA data[32];
    DIMOUSESTATE state;
    DWORD count, end, i, buttons = 0;
    LONG dx = 0, dy = 0;
    POINT cursor;
    HRESULT hr;

    DbgPrint(TAG "waiting for the mouse\n");
    for (end = GetTickCount() + 8000; buttons < 2 && (LONG)(GetTickCount() - end) < 0;) {
        pump();
        hr = IDirectInputDevice8_GetDeviceState(mouse, sizeof(state), &state);
        if (FAILED(hr)) fail("GetDeviceState", hr);
        dx += state.lX;
        dy += state.lY;
        count = 32;
        hr = IDirectInputDevice8_GetDeviceData(mouse, sizeof(data[0]), data, &count, 0);
        if (FAILED(hr)) fail("GetDeviceData", hr);
        for (i = 0; i < count; ++i) {
            DbgPrint(TAG "mouse event: offset %lu data %ld\n", data[i].dwOfs, (LONG)data[i].dwData);
            if (data[i].dwOfs == DIMOFS_BUTTON0) ++buttons;
        }
        Sleep(10);
    }
    GetCursorPos(&cursor);
    DbgPrint(TAG "mouse: lX %ld lY %ld; cursor %ld,%ld\n", dx, dy, cursor.x, cursor.y);
}

static void test_past_the_edge(IDirectInputDevice8W *mouse)
{
    DIDEVICEOBJECTDATA data[32];
    DIMOUSESTATE state;
    DWORD count, end;
    LONG dx = 0, dy = 0;
    POINT cursor;
    HRESULT hr;

    DbgPrint(TAG "waiting for the mouse past the edge\n");
    for (end = GetTickCount() + 10000; dx < 1200 && (LONG)(GetTickCount() - end) < 0;) {
        pump();
        hr = IDirectInputDevice8_GetDeviceState(mouse, sizeof(state), &state);
        if (FAILED(hr)) fail("GetDeviceState", hr);
        dx += state.lX;
        dy += state.lY;
        count = 32;
        hr = IDirectInputDevice8_GetDeviceData(mouse, sizeof(data[0]), data, &count, 0);
        if (FAILED(hr)) fail("GetDeviceData", hr);
        Sleep(10);
    }
    GetCursorPos(&cursor);
    DbgPrint(TAG "past the edge: lX %ld lY %ld; cursor %ld,%ld\n", dx, dy, cursor.x, cursor.y);
}

/* DISCL_FOREGROUND: another window of the program comes to the foreground;
   dinput's WH_CALLWNDPROC hook sees the WM_ACTIVATE that the window of the
   devices receives and lets them go. Acquire then fails until the window is
   in the foreground again. */
static void test_foreground(IDirectInputDevice8W *keyboard, IDirectInputDevice8W *mouse, HWND hwnd)
{
    BYTE keys[256];
    DIMOUSESTATE state;
    HRESULT k, m, a;
    HWND other;

    other = CreateWindowExW(0, L"MinoDInput", L"Other", WS_POPUP, 0, 0, 200, 100, 0, 0, GetModuleHandleW(0), 0);
    ShowWindow(other, SW_SHOW);
    SetForegroundWindow(other);
    wait(200);
    k = IDirectInputDevice8_GetDeviceState(keyboard, sizeof(keys), keys);
    m = IDirectInputDevice8_GetDeviceState(mouse, sizeof(state), &state);
    DbgPrint(TAG "another window in the foreground: keyboard %08lx, mouse %08lx\n", k, m);
    a = IDirectInputDevice8_Acquire(keyboard);
    DbgPrint(TAG "Acquire in the background: %08lx\n", a);
    SetForegroundWindow(hwnd);
    wait(200);
    a = IDirectInputDevice8_Acquire(keyboard);
    k = IDirectInputDevice8_GetDeviceState(keyboard, sizeof(keys), keys);
    DbgPrint(TAG "back in the foreground: Acquire %08lx, GetDeviceState %08lx\n", a, k);
    DestroyWindow(other);
}

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW wc = {0};
    HWND hwnd;
    IDirectInput8W *dinput = 0;
    IDirectInputDevice8W *keyboard, *mouse;
    HRESULT hr;
    DWORD i;

    for (i = 0; i < 256; ++i) {
        key_objects[i].pguid = &GUID_Key;
        key_objects[i].dwOfs = i;
        key_objects[i].dwType = DIDFT_OPTIONAL | DIDFT_BUTTON | DIDFT_MAKEINSTANCE(i);
        key_objects[i].dwFlags = 0;
    }
    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(0);
    wc.lpszClassName = L"MinoDInput";
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    if (!RegisterClassW(&wc)) ExitProcess(1);
    hwnd = CreateWindowExW(0, L"MinoDInput", L"DirectInput", WS_POPUP | WS_VISIBLE, 0, 0,
                           GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), 0, 0, wc.hInstance, 0);
    if (!hwnd) ExitProcess(2);
    SetForegroundWindow(hwnd);
    UpdateWindow(hwnd);
    wait(200);

    hr = DirectInput8Create(GetModuleHandleW(0), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&dinput, 0);
    DbgPrint(TAG "DirectInput8Create: %08lx\n", hr);
    if (FAILED(hr)) fail("DirectInput8Create", hr);
    keyboard = device(dinput, &GUID_SysKeyboard, &key_format, hwnd, "keyboard");
    mouse = device(dinput, &GUID_SysMouse, &mouse_format, hwnd, "mouse");
    /* dinput's thread sets its hooks when told the devices are acquired. */
    wait(1000);

    test_keyboard(keyboard);
    test_mouse(mouse);
    test_past_the_edge(mouse);
    test_foreground(keyboard, mouse, hwnd);

    IDirectInputDevice8_Unacquire(keyboard);
    IDirectInputDevice8_Release(keyboard);
    IDirectInputDevice8_Unacquire(mouse);
    IDirectInputDevice8_Release(mouse);
    IDirectInput8_Release(dinput);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

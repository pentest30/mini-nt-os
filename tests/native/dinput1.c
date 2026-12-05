/*
 * DirectInput 8 (M8): the mouse through the pinned dinput8 (Wine's dinput,
 * ReactOS 0.4.16), whose system devices take their input from low-level
 * hooks (WH_KEYBOARD_LL, WH_MOUSE_LL) set in a thread of its own. A Win32
 * program (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's
 * kernel32, user32 and dinput8, which the scenario `dinput` puts on the boot
 * disk in the place of winlogon.exe. On WinSta0\Default, its window covers
 * the screen and is in the foreground; the mouse is acquired
 * non-exclusively for it, with an event buffer. QEMU moves the mouse by
 * (20, -10) and clicks: GetDeviceState gives the move's delta on the X and Y
 * axes (Wine takes it from the hook's point and GetCursorPos, the cursor not
 * moved yet), GetDeviceData the move and the left button down and up; the
 * cursor itself has moved (non-exclusive). Each step goes to the debug port
 * (DbgPrint).
 *
 * Not the keyboard yet: dinput8 describes its keys by GetKeyNameText
 * (NtUserGetKeyNameText, not yet in win32k); without their names, its
 * keyboard has no objects and drops every key (docs/compat/m8-directinput.md).
 *
 * The data format is DirectInput's c_dfDIMouse, which an application takes
 * from dinput8.lib (data, not functions); the program builds the same here,
 * without a C runtime (-nostdlib, entry point GuiStartup).
 */
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include "app_probe.h"
#include <initguid.h>
#include <dinput.h>

#define TAG "[dinput] "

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

DWORD WINAPI GuiStartup(void)
{
    WNDCLASSW wc = {0};
    HWND hwnd;
    IDirectInput8W *dinput = 0;
    IDirectInputDevice8W *mouse = 0;
    DIPROPDWORD buffer;
    DIDEVICEOBJECTDATA data[32];
    DIMOUSESTATE state;
    DWORD count, end, i, buttons = 0;
    LONG dx = 0, dy = 0;
    POINT cursor;
    HRESULT hr;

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
    hr = IDirectInput8_CreateDevice(dinput, &GUID_SysMouse, &mouse, 0);
    if (FAILED(hr)) fail("CreateDevice", hr);
    if (FAILED(hr = IDirectInputDevice8_SetDataFormat(mouse, &mouse_format))) fail("SetDataFormat", hr);
    hr = IDirectInputDevice8_SetCooperativeLevel(mouse, hwnd, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND);
    if (FAILED(hr)) fail("SetCooperativeLevel", hr);
    buffer.diph.dwSize = sizeof(buffer);
    buffer.diph.dwHeaderSize = sizeof(buffer.diph);
    buffer.diph.dwObj = 0;
    buffer.diph.dwHow = DIPH_DEVICE;
    buffer.dwData = 32;
    if (FAILED(hr = IDirectInputDevice8_SetProperty(mouse, DIPROP_BUFFERSIZE, &buffer.diph)))
        fail("SetProperty", hr);
    hr = IDirectInputDevice8_Acquire(mouse);
    DbgPrint(TAG "mouse acquired: %08lx\n", hr);
    if (FAILED(hr)) fail("Acquire", hr);
    /* dinput's thread sets its hook when told the device is acquired. */
    wait(1000);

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

    IDirectInputDevice8_Unacquire(mouse);
    IDirectInputDevice8_Release(mouse);
    IDirectInput8_Release(dinput);
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

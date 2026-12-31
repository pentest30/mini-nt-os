/*
 * The screen after a full-screen program (M6): a Win32 program (subsystem
 * WINDOWS), built with MinGW and linked to ReactOS's kernel32 and user32,
 * which the scenario `full-screen-end` puts in the place of winlogon.exe.
 * Like winlogon, it takes WinSta0\Default, in 1280x800. Then it starts itself
 * again, on that desktop: each child changes the screen with CDS_FULLSCREEN,
 * for itself alone, shows a window over it, and ends without giving the
 * screen back.
 * 1. a child in 640x480 ends (ExitProcess);
 * 2. a child in 640x480 is terminated (TerminateProcess) while its thread
 *    waits for messages;
 * 3. a child in 640x480 whose GUI thread has ended is terminated: its last
 *    thread never called user32;
 *    in the three, the screen goes back to 1280x800 before the end of the
 *    process is signalled: the mode in use, the metrics, the monitor, the
 *    desktop's window, what a DC of the screen taken before shows, one
 *    WM_DISPLAYCHANGE;
 * 4. a child in 640x480, then another in 800x600: the end of the first one
 *    changes nothing, that of the second one gives 1280x800 back;
 * 5. a child in 640x480 that gives 1280x800 back itself, with CDS_FULLSCREEN
 *    (as wined3d does): its end changes nothing;
 * 6. a child in 640x480, then this program asks for 1024x768 without
 *    CDS_FULLSCREEN: the desktop keeps that mode after the child's end;
 * 7. the same with 640x480, the mode in use already: the desktop keeps it;
 * 8. a child in 640x480, then another that asks for 640x480 too: the end of
 *    the first one changes nothing, that of the second one gives 1280x800
 *    back;
 * 9. a child in 640x480 dies of an exception, which nobody handles.
 * One line of the debug port (DbgPrint) for each. Its own window, green, is at
 * the bottom-right corner of the 1280x800 screen: the scenario checks QEMU's
 * screen after the last step. Then it waits.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned short WCHAR;
typedef unsigned short WORD;
typedef unsigned char BYTE;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef long LPARAM;
typedef unsigned int WPARAM;
typedef long LRESULT;
typedef void *HANDLE;
typedef void *HWND;
typedef void *HWINSTA;
typedef void *HDESK;
typedef void *HKL;
typedef void *HDC;
typedef void *HBRUSH;
typedef void *HMONITOR;
typedef void *HINSTANCE;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef DWORD(__stdcall *THREADPROC)(void *);

typedef struct {
    LONG left, top, right, bottom;
} RECT;

typedef struct {
    LONG x, y;
} POINT;

typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;

typedef struct {
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HANDLE hIcon;
    HANDLE hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HANDLE hIconSm;
} WNDCLASSEXW;

typedef struct {
    DWORD cbSize;
    RECT rcMonitor;
    RECT rcWork;
    DWORD dwFlags;
} MONITORINFO;

/* DEVMODEW of NT 5 (220 bytes), the display's fields. */
typedef struct {
    WCHAR dmDeviceName[32];
    WORD dmSpecVersion;
    WORD dmDriverVersion;
    WORD dmSize;
    WORD dmDriverExtra;
    DWORD dmFields;
    LONG dmPositionX, dmPositionY;
    DWORD dmDisplayOrientation;
    DWORD dmDisplayFixedOutput;
    short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    WCHAR dmFormName[32];
    WORD dmLogPixels;
    DWORD dmBitsPerPel;
    DWORD dmPelsWidth;
    DWORD dmPelsHeight;
    DWORD dmDisplayFlags;
    DWORD dmDisplayFrequency;
    DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2;
    DWORD dmPanningWidth, dmPanningHeight;
} DEVMODEW;

typedef struct {
    DWORD cb;
    WCHAR *lpReserved;
    WCHAR *lpDesktop;
    WCHAR *lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize;
    DWORD dwXCountChars, dwYCountChars;
    DWORD dwFillAttribute;
    DWORD dwFlags;
    WORD wShowWindow;
    WORD cbReserved2;
    BYTE *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
} PROCESS_INFORMATION;

typedef char devmode_is_220_bytes[sizeof(DEVMODEW) == 220 ? 1 : -1];

#define MAXIMUM_ALLOWED 0x02000000
#define KLF_ACTIVATE 0x00000001
#define WS_EX_TOPMOST 0x00000008
#define WS_POPUP 0x80000000
#define WS_VISIBLE 0x10000000
#define WM_DISPLAYCHANGE 0x007E
#define PM_REMOVE 0x0001
#define QS_ALLINPUT 0x04FF
#define WAIT_OBJECT_0 0
#define INFINITE 0xFFFFFFFF
#define SM_CXSCREEN 0
#define SM_CYSCREEN 1
#define DM_PELSWIDTH 0x00080000
#define DM_PELSHEIGHT 0x00100000
#define CDS_FULLSCREEN 0x00000004
#define DISP_CHANGE_SUCCESSFUL 0
#define ENUM_CURRENT_SETTINGS ((DWORD)-1)
#define MONITOR_DEFAULTTOPRIMARY 1
#define SEM_FAILCRITICALERRORS 0x0001
#define SEM_NOGPFAULTERRORBOX 0x0002
#define EXIT_STATUS 0x6053
#define KILLED 0x6054
/* The green of its window, RGB(0x20, 0xA0, 0x40), and the red of a child's. */
#define GREEN 0x0040A020
#define RED 0x002020C0

/* What a child does: the last character of its command line. */
#define ENDS L'e'
#define WAITS L'w'
#define ONLY_A_WORKER L't'
#define WAITS_IN_800 L'b'
#define GIVES_BACK L'r'
#define DIES L'x'

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE object);
__declspec(dllimport) HANDLE __stdcall CreateEventW(void *attributes, BOOL manual, BOOL initial, const WCHAR *name);
__declspec(dllimport) BOOL __stdcall CreateProcessW(const WCHAR *application, WCHAR *command_line,
                                                    void *process_attributes, void *thread_attributes, BOOL inherit,
                                                    DWORD flags, void *environment, const WCHAR *directory,
                                                    STARTUPINFOW *startup, PROCESS_INFORMATION *information);
__declspec(dllimport) HANDLE __stdcall CreateThread(void *attributes, DWORD stack, THREADPROC start, void *parameter,
                                                    DWORD flags, DWORD *id);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) void __stdcall ExitThread(DWORD code);
__declspec(dllimport) WCHAR *__stdcall GetCommandLineW(void);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) BOOL __stdcall GetExitCodeProcess(HANDLE process, DWORD *code);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) BOOL __stdcall SetEvent(HANDLE event);
__declspec(dllimport) UINT __stdcall SetErrorMode(UINT mode);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);
__declspec(dllimport) BOOL __stdcall TerminateProcess(HANDLE process, UINT code);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE handle, DWORD milliseconds);

__declspec(dllimport) LONG __stdcall ChangeDisplaySettingsW(DEVMODEW *mode, DWORD flags);
__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *klass, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     void *menu, HINSTANCE instance, void *parameter);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) BOOL __stdcall EnumDisplaySettingsW(const WCHAR *device, DWORD mode, DEVMODEW *out);
__declspec(dllimport) HDC __stdcall GetDC(HWND window);
__declspec(dllimport) HWND __stdcall GetDesktopWindow(void);
__declspec(dllimport) BOOL __stdcall GetMessageW(MSG *message, HWND window, UINT first, UINT last);
__declspec(dllimport) BOOL __stdcall GetMonitorInfoW(HMONITOR monitor, MONITORINFO *info);
__declspec(dllimport) int __stdcall GetSystemMetrics(int index);
__declspec(dllimport) BOOL __stdcall GetWindowRect(HWND window, RECT *rect);
__declspec(dllimport) HKL __stdcall LoadKeyboardLayoutW(const WCHAR *name, UINT flags);
__declspec(dllimport) HMONITOR __stdcall MonitorFromPoint(POINT point, DWORD flags);
__declspec(dllimport) DWORD __stdcall MsgWaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL all,
                                                                DWORD milliseconds, DWORD mask);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT first, UINT last, UINT remove);
__declspec(dllimport) WORD __stdcall RegisterClassExW(const WNDCLASSEXW *klass);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) HBRUSH __stdcall CreateSolidBrush(DWORD color);
__declspec(dllimport) int __stdcall GetClipBox(HDC dc, RECT *box);

/* The child has the screen; it may go on. */
static HANDLE ready, go;
/* The whole screen, taken before the first child. */
static HDC screen_dc;
/* What this program's window heard of WM_DISPLAYCHANGE since `listen`. */
static struct {
    int count;
    WPARAM bits;
    LPARAM size;
} heard;

void *memset(void *destination, int value, unsigned int count)
{
    unsigned char *bytes = destination;
    while (count--)
        *bytes++ = (unsigned char)value;
    return destination;
}

static LRESULT __stdcall window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_DISPLAYCHANGE) {
        heard.count++;
        heard.bits = wparam;
        heard.size = lparam;
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

/* A visible window of one colour, over the others. */
static HWND make_window(DWORD color, int x, int y, int width, int height)
{
    WNDCLASSEXW klass;

    memset(&klass, 0, sizeof klass);
    klass.cbSize = sizeof klass;
    klass.lpfnWndProc = window_proc;
    klass.hInstance = GetModuleHandleW(0);
    klass.hbrBackground = CreateSolidBrush(color);
    klass.lpszClassName = L"MinoFullScreen";
    RegisterClassExW(&klass);
    return CreateWindowExW(WS_EX_TOPMOST, L"MinoFullScreen", L"full screen", WS_POPUP | WS_VISIBLE, x, y, width,
                           height, 0, 0, GetModuleHandleW(0), 0);
}

/* Its own messages, without waiting. */
static void pump(void)
{
    MSG message;
    while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
        DispatchMessageW(&message);
}

/* `object` signalled, the messages handled meanwhile. */
static void wait_for(HANDLE object)
{
    while (MsgWaitForMultipleObjects(1, &object, 0, INFINITE, QS_ALLINPUT) != WAIT_OBJECT_0)
        pump();
    pump();
}

static LONG change(DWORD width, DWORD height, DWORD flags)
{
    DEVMODEW mode;

    memset(&mode, 0, sizeof mode);
    mode.dmSize = sizeof mode;
    mode.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
    mode.dmPelsWidth = width;
    mode.dmPelsHeight = height;
    return ChangeDisplaySettingsW(&mode, flags);
}

/* The thread left alone in a child: it never calls user32. */
static DWORD __stdcall worker(void *parameter)
{
    (void)parameter;
    Sleep(INFINITE);
    return 0;
}

static void child(WCHAR role)
{
    DWORD width = role == WAITS_IN_800 ? 800 : 640, height = role == WAITS_IN_800 ? 600 : 480;
    MSG message;
    LONG result;

    make_window(RED, 0, 0, width, height);
    pump();
    result = change(width, height, CDS_FULLSCREEN);
    if (result != DISP_CHANGE_SUCCESSFUL) {
        DbgPrint("[full] child %c: ChangeDisplaySettings %lux%lu: %ld\n", role, width, height, result);
        ExitProcess(2);
    }
    if (role == GIVES_BACK)
        change(1280, 800, CDS_FULLSCREEN);
    if (role == ONLY_A_WORKER)
        CreateThread(0, 0, worker, 0, 0, 0);
    SetEvent(ready);
    if (role == ONLY_A_WORKER)
        ExitThread(0);
    if (role == ENDS || role == DIES)
        wait_for(go);
    if (role == ENDS)
        ExitProcess(EXIT_STATUS);
    if (role == DIES) {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        *(volatile DWORD *)0 = 0;
    }
    while (GetMessageW(&message, 0, 0, 0) > 0)
        DispatchMessageW(&message);
    ExitProcess(3);
}

/* Like winlogon: the logon process, WinSta0, a desktop, on it, and the
 * keyboard layout. */
static BOOL take_a_desktop(void)
{
    HWINSTA station;
    HDESK desktop;

    if (!RegisterLogonProcess(GetCurrentProcessId(), 1))
        return 0;
    station = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, 0);
    if (!station || !SetProcessWindowStation(station))
        return 0;
    desktop = CreateDesktopW(L"Default", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    if (!desktop || !SetThreadDesktop(desktop) || !SwitchDesktop(desktop))
        return 0;
    return LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE) != 0;
}

/* A child that has the screen when this returns. */
static PROCESS_INFORMATION start(WCHAR role)
{
    WCHAR command_line[] = L"C:\\FULLSCR1.EXE ?";
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;

    command_line[sizeof command_line / sizeof *command_line - 2] = role;
    memset(&startup, 0, sizeof startup);
    startup.cb = sizeof startup;
    startup.lpDesktop = L"WinSta0\\Default";
    if (!CreateProcessW(L"C:\\FULLSCR1.EXE", command_line, 0, 0, 0, 0, 0, 0, &startup, &process)) {
        DbgPrint("[full] CreateProcessW: error %lu\n", GetLastError());
        ExitProcess(4);
    }
    wait_for(ready);
    return process;
}

/* The mode in use. */
static void current(DWORD *width, DWORD *height)
{
    DEVMODEW mode;

    memset(&mode, 0, sizeof mode);
    mode.dmSize = sizeof mode;
    EnumDisplaySettingsW(0, ENUM_CURRENT_SETTINGS, &mode);
    *width = mode.dmPelsWidth;
    *height = mode.dmPelsHeight;
}

/* From here on, `heard` counts. Says the screen that `process` has. */
static void listen(const char *step)
{
    DWORD width, height;

    pump();
    current(&width, &height);
    DbgPrint("[full] step %s: the screen %lux%lu\n", step, width, height);
    memset(&heard, 0, sizeof heard);
}

/* `process` has ended, or is ending: once it has, what the screen is, and
 * what the window heard. */
static void report(const char *step, PROCESS_INFORMATION *process)
{
    DWORD code = 0, width, height;
    MONITORINFO info;
    RECT desktop, clip = {0, 0, 0, 0};
    POINT corner = {0, 0};

    wait_for(process->hProcess);
    GetExitCodeProcess(process->hProcess, &code);
    CloseHandle(process->hThread);
    CloseHandle(process->hProcess);
    current(&width, &height);
    memset(&info, 0, sizeof info);
    info.cbSize = sizeof info;
    GetMonitorInfoW(MonitorFromPoint(corner, MONITOR_DEFAULTTOPRIMARY), &info);
    GetWindowRect(GetDesktopWindow(), &desktop);
    GetClipBox(screen_dc, &clip);
    DbgPrint("[full] step %s: ended (%lx), the screen %lux%lu; metrics %dx%d, monitor %ldx%ld, desktop %ldx%ld, "
             "DC %ldx%ld; WM_DISPLAYCHANGE %d (%u, %08lx)\n",
             step, code, width, height, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN),
             info.rcMonitor.right, info.rcMonitor.bottom, desktop.right, desktop.bottom, clip.right, clip.bottom,
             heard.count, heard.bits, heard.size);
}

static void kill(const char *step, PROCESS_INFORMATION *process)
{
    listen(step);
    TerminateProcess(process->hProcess, KILLED);
    report(step, process);
}

/* The desktop in 1280x800 for the next step, whatever this one left. */
static void put_back(void)
{
    change(1280, 800, 0);
    pump();
}

DWORD __stdcall GuiStartup(void)
{
    const WCHAR *line = GetCommandLineW();
    PROCESS_INFORMATION process, other;
    MSG message;
    int length = 0;

    ready = CreateEventW(0, 0, 0, L"MinoFullScreenReady");
    go = CreateEventW(0, 0, 0, L"MinoFullScreenGo");
    while (line[length])
        length++;
    if (length >= 2 && line[length - 2] == L' ')
        child(line[length - 1]);

    if (!take_a_desktop())
        ExitProcess(1);
    make_window(GREEN, 1180, 700, 100, 100);
    screen_dc = GetDC(0);
    pump();
    DbgPrint("[full] on WinSta0\\Default, the screen %dx%d\n", GetSystemMetrics(SM_CXSCREEN),
             GetSystemMetrics(SM_CYSCREEN));

    process = start(ENDS);
    listen("1");
    SetEvent(go);
    report("1", &process);
    put_back();

    process = start(WAITS);
    kill("2", &process);
    put_back();

    process = start(ONLY_A_WORKER);
    wait_for(process.hThread);
    kill("3", &process);
    put_back();

    process = start(WAITS);
    other = start(WAITS_IN_800);
    kill("4, the first", &process);
    kill("4, the second", &other);
    put_back();

    process = start(GIVES_BACK);
    kill("5", &process);
    put_back();

    process = start(WAITS);
    DbgPrint("[full] step 6: 1024x768 for the desktop: %ld\n", change(1024, 768, 0));
    kill("6", &process);
    put_back();

    process = start(WAITS);
    DbgPrint("[full] step 7: 640x480 for the desktop: %ld\n", change(640, 480, 0));
    kill("7", &process);
    put_back();

    process = start(WAITS);
    other = start(WAITS);
    kill("8, the first", &process);
    kill("8, the second", &other);
    put_back();

    process = start(DIES);
    listen("9");
    SetEvent(go);
    report("9", &process);

    DbgPrint("[full] done\n");
    while (GetMessageW(&message, 0, 0, 0) > 0)
        DispatchMessageW(&message);
    ExitProcess(EXIT_STATUS);
    return 0;
}

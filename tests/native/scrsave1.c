/*
 * The wait for the screen saver (SystemParametersInfo, GetLastInputInfo): a
 * Win32 program (subsystem WINDOWS), compiled with MinGW and linked to
 * ReactOS's user32, which the scenario `screen-saver` puts on the boot disk
 * in the place of winlogon.exe. Like winlogon, it has a desktop of its own
 * with the window that USER tells things to (the SAS window); its other
 * window is on the user's desktop:
 * 1. a delay of 2 seconds, on: what SystemParametersInfo then says. The
 *    logon process always reads "off": winlogon would count too;
 * 2. nobody types: the active window is asked (SC_SCREENSAVE), and answers
 *    itself, as a film player does. Nobody else is told, and it is asked
 *    once;
 * 3. a key (the scenario types it): GetLastInputInfo moves, and the window
 *    is asked again after 2 seconds; DefWindowProc now tells the SAS window
 *    (LN_START_SCREENSAVE);
 * 4. a key again, the screen saver off: no question in 5 seconds.
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef void *HANDLE;
typedef unsigned short WCHAR;

#define SPI_GETSCREENSAVETIMEOUT 0x000E
#define SPI_SETSCREENSAVETIMEOUT 0x000F
#define SPI_GETSCREENSAVEACTIVE 0x0010
#define SPI_SETSCREENSAVEACTIVE 0x0011
#define SPI_GETSCREENSAVERRUNNING 0x0072
#define SPI_GETSCREENSAVESECURE 0x0076
#define SPI_SETSCREENSAVESECURE 0x0077
#define MAXIMUM_ALLOWED 0x02000000
#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_VISIBLE 0x10000000
#define PM_REMOVE 1
#define WM_LOGONNOTIFY 0x004C
#define WM_SYSCOMMAND 0x0112
#define SC_SCREENSAVE 0xF140
#define LN_START_SCREENSAVE 0xA

typedef struct { LONG x, y; } POINT;
typedef struct { HANDLE window; UINT message; DWORD wparam, lparam, time; POINT point; } MSG;
typedef struct { UINT cb_size; DWORD time; } LASTINPUTINFO;
typedef LONG(__stdcall *WNDPROC)(HANDLE window, UINT message, DWORD wparam, DWORD lparam);
typedef struct {
    UINT style;
    WNDPROC procedure;
    int class_extra, window_extra;
    HANDLE instance, icon, cursor, background;
    const WCHAR *menu, *name;
} WNDCLASSW;

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) HANDLE __stdcall CreateThread(void *attributes, DWORD stack, DWORD(__stdcall *start)(void *),
                                                    void *parameter, DWORD flags, DWORD *id);
__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);

__declspec(dllimport) HANDLE __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                      DWORD access, void *attributes);
__declspec(dllimport) HANDLE __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                       DWORD style, int x, int y, int width, int height, HANDLE parent,
                                                       HANDLE menu, HANDLE instance, void *param);
__declspec(dllimport) HANDLE __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                            void *attributes);
__declspec(dllimport) LONG __stdcall DefWindowProcW(HANDLE window, UINT message, DWORD wparam, DWORD lparam);
__declspec(dllimport) LONG __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) BOOL __stdcall GetLastInputInfo(LASTINPUTINFO *info);
__declspec(dllimport) int __stdcall GetMessageW(MSG *message, HANDLE window, UINT first, UINT last);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HANDLE window, UINT first, UINT last, UINT remove);
__declspec(dllimport) unsigned short __stdcall RegisterClassW(const WNDCLASSW *class);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) BOOL __stdcall SetLogonNotifyWindow(HANDLE window);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HANDLE station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HANDLE desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HANDLE desktop);
__declspec(dllimport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void *pv, UINT win_ini);

static HANDLE logon_desktop;
static BOOL answers;
static volatile LONG asked, told, ready;

static LONG __stdcall window_procedure(HANDLE window, UINT message, DWORD wparam, DWORD lparam)
{
    if (message == WM_SYSCOMMAND && (wparam & 0xFFF0) == SC_SCREENSAVE) {
        asked++;
        if (answers)
            return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static LONG __stdcall sas_procedure(HANDLE window, UINT message, DWORD wparam, DWORD lparam)
{
    if (message == WM_LOGONNOTIFY && wparam == LN_START_SCREENSAVE)
        told++;
    return DefWindowProcW(window, message, wparam, lparam);
}

static HANDLE create(const WCHAR *name, WNDPROC procedure, DWORD style)
{
    WNDCLASSW class = {0};

    class.procedure = procedure;
    class.instance = GetModuleHandleW(0);
    class.name = name;
    RegisterClassW(&class);
    return CreateWindowExW(0, name, name, style, 100, 100, 300, 200, 0, 0, class.instance, 0);
}

/* The desktop of winlogon, that nobody sees, and its SAS window. */
static DWORD __stdcall logon_thread(void *parameter)
{
    MSG message;
    HANDLE window;

    (void)parameter;
    window = SetThreadDesktop(logon_desktop) ? create(L"MinoSas", sas_procedure, 0) : 0;
    ready = window && SetLogonNotifyWindow(window) ? 1 : -1;
    while (GetMessageW(&message, 0, 0, 0) > 0)
        DispatchMessageW(&message);
    return 0;
}

/* The messages, until `*count` is `wanted` or `limit` milliseconds passed;
   the milliseconds. */
static DWORD wait_for(volatile LONG *count, LONG wanted, DWORD limit)
{
    DWORD start = GetTickCount();
    MSG message;

    while (*count != wanted && GetTickCount() - start < limit) {
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
            DispatchMessageW(&message);
        Sleep(20);
    }
    return GetTickCount() - start;
}

static DWORD last_input(void)
{
    LASTINPUTINFO info = {sizeof info, 0};

    return GetLastInputInfo(&info) ? info.time : 0;
}

/* The scenario types a key at this line. */
static BOOL wait_for_a_key(const char *name)
{
    DWORD before = last_input(), start = GetTickCount();

    DbgPrint("[screen-saver] type %s\n", name);
    while (last_input() == before && GetTickCount() - start < 30000)
        Sleep(20);
    return last_input() != before;
}

void __stdcall GuiStartup(void)
{
    static volatile LONG never;
    HANDLE station, desktop;
    DWORD timeout = 0, active = 9, secure = 9, running = 9;
    LONG asked_before;
    BOOL set, moved;

    RegisterLogonProcess(GetCurrentProcessId(), 1);
    station = CreateWindowStationW(L"WinSta0", 0, MAXIMUM_ALLOWED, 0);
    SetProcessWindowStation(station);
    logon_desktop = CreateDesktopW(L"Winlogon", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    desktop = CreateDesktopW(L"Default", 0, 0, 0, MAXIMUM_ALLOWED, 0);
    if (!logon_desktop || !desktop || !SetThreadDesktop(desktop) || !SwitchDesktop(desktop)) {
        DbgPrint("[screen-saver] no desktop: %lu\n", GetLastError());
        ExitProcess(1);
    }
    CreateThread(0, 0, logon_thread, 0, 0, 0);
    while (!ready)
        Sleep(20);
    create(L"MinoSaver", window_procedure, WS_OVERLAPPEDWINDOW | WS_VISIBLE);

    /* 1. The settings. */
    answers = 1;
    set = SystemParametersInfoW(SPI_SETSCREENSAVEACTIVE, 1, 0, 0)
          && SystemParametersInfoW(SPI_SETSCREENSAVESECURE, 1, 0, 0)
          && SystemParametersInfoW(SPI_SETSCREENSAVETIMEOUT, 2, 0, 0);
    SystemParametersInfoW(SPI_GETSCREENSAVETIMEOUT, 0, &timeout, 0);
    SystemParametersInfoW(SPI_GETSCREENSAVEACTIVE, 0, &active, 0);
    SystemParametersInfoW(SPI_GETSCREENSAVESECURE, 0, &secure, 0);
    SystemParametersInfoW(SPI_GETSCREENSAVERRUNNING, 0, &running, 0);
    DbgPrint("[screen-saver] step 1: %ld, set %d, %lu s, to the logon process %lu, secure %lu, running %lu\n", ready,
             set, timeout, active, secure, running);

    /* 2. The window answers itself, and is asked once. */
    wait_for(&asked, 1, 30000);
    wait_for(&never, 1, 5000);
    DbgPrint("[screen-saver] step 2: asked %ld, winlogon told %ld\n", asked, told);

    /* 3. A key, then DefWindowProc. */
    answers = 0;
    moved = wait_for_a_key("a key");
    wait_for(&told, 1, 30000);
    DbgPrint("[screen-saver] step 3: the last input moved %d, asked %ld, winlogon told %ld\n", moved, asked, told);

    /* 4. Off. */
    SystemParametersInfoW(SPI_SETSCREENSAVEACTIVE, 0, 0, 0);
    asked_before = asked;
    moved = wait_for_a_key("another key");
    wait_for(&never, 1, 5000);
    DbgPrint("[screen-saver] step 4: the last input moved %d, asked %ld, winlogon told %ld\n", moved,
             asked - asked_before, told - 1);
    DbgPrint("[screen-saver] done\n");
    ExitProcess(0);
}

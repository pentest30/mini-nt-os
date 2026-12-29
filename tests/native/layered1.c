/*
 * A window drawn by UpdateLayeredWindow: a Win32 program (subsystem
 * WINDOWS), compiled with MinGW and linked to ReactOS's kernel32, user32
 * and gdi32, which the scenario `layered-window` puts on the boot disk in
 * the place of winlogon.exe (like `scrollex`, see scrollx1.c). On
 * WinSta0\Default, W at 100, 100 (400 x 300) is red. P, a popup of 100 x 60
 * at 150, 160 over W's client area, has WS_EX_LAYERED and gives its image as
 * Firefox 52 does for its panels: a 32-bit DIB section, its colours
 * multiplied by their alpha (AC_SRC_ALPHA). The image has four parts of
 * 50 x 30: opaque green, blue at half alpha, nothing (alpha 0), white.
 * Each step reads a pixel of the first three on the screen (GetPixel on
 * GetDC(NULL)), before any window can paint again (no message is
 * dispatched meanwhile):
 * - an image given to a hidden window shows with ShowWindow;
 * - the same image given twice more changes nothing (it is not mixed with
 *   itself);
 * - an image with a hole where the first was opaque shows W there again;
 * - moved by pptDst, the window leaves nothing at its old place;
 * - what the program paints on GetDC(P) does not show;
 * - covered by another window, then uncovered, it is there again;
 * - the mouse goes through where the image has no alpha (WindowFromPoint);
 * - hidden, it gives W's pixels back.
 * Then the errors: a window without WS_EX_LAYERED, an empty size, a source
 * larger than its bitmap. Each step goes to the debug port (DbgPrint); the
 * program ends with EXIT_STATUS, P shown again for the screen capture.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned short WCHAR;
typedef unsigned short ATOM;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef void *HWND;
typedef void *HINSTANCE;
typedef void *HMENU;
typedef void *HICON;
typedef void *HCURSOR;
typedef void *HBRUSH;
typedef void *HDC;
typedef void *HBITMAP;
typedef void *HWINSTA;
typedef void *HDESK;
typedef void *HGDIOBJ;
typedef unsigned int WPARAM;
typedef long LPARAM;
typedef long LRESULT;
typedef DWORD COLORREF;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct {
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

typedef struct {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT;

typedef struct {
    LONG x;
    LONG y;
} POINT;

typedef struct {
    LONG cx;
    LONG cy;
} SIZE;

typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;

typedef struct {
    unsigned char BlendOp;
    unsigned char BlendFlags;
    unsigned char SourceConstantAlpha;
    unsigned char AlphaFormat;
} BLENDFUNCTION;

typedef struct {
    DWORD biSize;
    LONG biWidth;
    LONG biHeight;
    unsigned short biPlanes;
    unsigned short biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    LONG biXPelsPerMeter;
    LONG biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
    DWORD bmiColors[3];
} BITMAPINFO;

#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_POPUP 0x80000000
#define WS_VISIBLE 0x10000000
#define WS_EX_TOOLWINDOW 0x00000080
#define WS_EX_LAYERED 0x00080000
#define ULW_ALPHA 0x00000002
#define AC_SRC_ALPHA 0x01
#define SW_HIDE 0
#define SW_SHOWNOACTIVATE 4
#define PM_REMOVE 1
#define BLACK_BRUSH 4
#define MAXIMUM_ALLOWED 0x02000000
#define EXIT_STATUS 0x6054
#define WIDTH 100
#define HEIGHT 60

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) void __stdcall SetLastError(DWORD error);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);

__declspec(dllimport) HDC __stdcall CreateCompatibleDC(HDC hdc);
__declspec(dllimport) HBITMAP __stdcall CreateDIBSection(HDC hdc, const BITMAPINFO *info, UINT usage, void **bits,
                                                         void *section, DWORD offset);
__declspec(dllimport) HBRUSH __stdcall CreateSolidBrush(COLORREF color);
__declspec(dllimport) COLORREF __stdcall GetPixel(HDC hdc, int x, int y);
__declspec(dllimport) HGDIOBJ __stdcall GetStockObject(int index);
__declspec(dllimport) HGDIOBJ __stdcall SelectObject(HDC hdc, HGDIOBJ object);

__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) BOOL __stdcall DestroyWindow(HWND window);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) int __stdcall FillRect(HDC hdc, const RECT *rect, HBRUSH brush);
__declspec(dllimport) HDC __stdcall GetDC(HWND window);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) int __stdcall ReleaseDC(HWND window, HDC hdc);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall ShowWindow(HWND window, int command);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall UpdateLayeredWindow(HWND window, HDC hdc_dst, const POINT *dst, const SIZE *size,
                                                         HDC hdc_src, const POINT *src, COLORREF key,
                                                         const BLENDFUNCTION *blend, DWORD flags);
__declspec(dllimport) HWND __stdcall WindowFromPoint(POINT point);

static HWND w, p;
static HDC memory;
static DWORD *bits;

void *memset(void *destination, int value, unsigned int count)
{
    unsigned char *bytes = destination;
    while (count--)
        *bytes++ = (unsigned char)value;
    return destination;
}

/* Like winlogon: the logon process, WinSta0, a desktop, on it. */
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
    DbgPrint("[layered] on WinSta0\\Default\n");
    return 1;
}

/* Everything asked to paint has painted. */
static void pump(void)
{
    MSG message;
    while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
        DispatchMessageW(&message);
}

/* The image: `green` where it is opaque (0: nothing there), blue at half
 * alpha, nothing, white. */
static void draw_image(DWORD green)
{
    int x, y;
    for (y = 0; y < HEIGHT; y++)
        for (x = 0; x < WIDTH; x++)
            bits[y * WIDTH + x] = y < HEIGHT / 2 ? (x < WIDTH / 2 ? green : 0x80000080) : (x < WIDTH / 2 ? 0 : 0xFFFFFFFF);
}

/* UpdateLayeredWindow as Firefox calls it: at `x`, `y`. */
static BOOL give_image(HWND window, int x, int y, int width, int height)
{
    POINT dst = {x, y}, src = {0, 0};
    SIZE size = {width, height};
    BLENDFUNCTION blend = {0, 0, 255, AC_SRC_ALPHA};
    return UpdateLayeredWindow(window, 0, &dst, &size, memory, &src, 0, &blend, ULW_ALPHA);
}

/* A pixel of the opaque part, of the half-transparent one and of the empty
 * one of an image at `x`, `y`, on the screen. */
static void pixels(const char *step, int x, int y)
{
    HDC screen = GetDC(0);
    COLORREF opaque = GetPixel(screen, x + 25, y + 15), half = GetPixel(screen, x + 75, y + 15),
             empty = GetPixel(screen, x + 25, y + 45);
    ReleaseDC(0, screen);
    DbgPrint("[layered] %s: %06lx %06lx %06lx\n", step, opaque, half, empty);
}

static const char *name_of(HWND window)
{
    return window == w ? "W" : window == p ? "P" : "another";
}

static void steps(void)
{
    static const RECT all = {0, 0, WIDTH, HEIGHT};
    POINT opaque = {325, 175}, empty = {325, 205};
    HWND cover;
    HDC hdc;
    BOOL first, second;
    DWORD error;

    draw_image(0xFF00FF00);
    first = give_image(p, 150, 160, WIDTH, HEIGHT);
    DbgPrint("[layered] UpdateLayeredWindow, hidden: %d\n", first);
    pixels("hidden", 150, 160);
    ShowWindow(p, SW_SHOWNOACTIVATE);
    pixels("shown", 150, 160);

    first = give_image(p, 150, 160, WIDTH, HEIGHT);
    second = give_image(p, 150, 160, WIDTH, HEIGHT);
    DbgPrint("[layered] the same image twice more: %d %d\n", first, second);
    pixels("the same image", 150, 160);

    draw_image(0);
    give_image(p, 150, 160, WIDTH, HEIGHT);
    pixels("a hole", 150, 160);

    draw_image(0xFF00FF00);
    give_image(p, 300, 160, WIDTH, HEIGHT);
    pixels("the old place", 150, 160);
    pixels("moved", 300, 160);

    hdc = GetDC(p);
    FillRect(hdc, &all, (HBRUSH)GetStockObject(BLACK_BRUSH));
    ReleaseDC(p, hdc);
    pixels("painted by GetDC", 300, 160);

    cover = CreateWindowExW(WS_EX_TOOLWINDOW, L"MinoCover", L"C", WS_POPUP, 290, 150, 60, 80, 0, 0, GetModuleHandleW(0),
                            0);
    ShowWindow(cover, SW_SHOWNOACTIVATE);
    pixels("covered", 300, 160);
    DestroyWindow(cover);
    pixels("uncovered", 300, 160);

    DbgPrint("[layered] WindowFromPoint: %s where it is opaque, %s where it is empty\n", name_of(WindowFromPoint(opaque)),
             name_of(WindowFromPoint(empty)));

    ShowWindow(p, SW_HIDE);
    pixels("hidden again", 300, 160);

    SetLastError(0);
    first = give_image(w, 100, 100, WIDTH, HEIGHT);
    error = GetLastError();
    DbgPrint("[layered] a window without WS_EX_LAYERED: %d, error %lu\n", first, error);
    SetLastError(0);
    first = give_image(p, 300, 160, 0, HEIGHT);
    error = GetLastError();
    DbgPrint("[layered] an empty size: %d, error %lu\n", first, error);
    SetLastError(0);
    first = give_image(p, 300, 160, WIDTH + 1, HEIGHT);
    error = GetLastError();
    DbgPrint("[layered] a source larger than its bitmap: %d, error %lu\n", first, error);

    pump();
    ShowWindow(p, SW_SHOWNOACTIVATE);
    pump();
    pixels("shown again", 300, 160);
}

void __stdcall GuiStartup(void)
{
    static const BITMAPINFO info = {40, WIDTH, -HEIGHT, 1, 32, 0, 0, 0, 0, 0, 0, {0, 0, 0}};
    WNDCLASSEXW class_info;
    HINSTANCE instance = GetModuleHandleW(0);
    HBITMAP bitmap;

    if (!take_a_desktop())
        ExitProcess(1);
    memset(&class_info, 0, sizeof class_info);
    class_info.cbSize = sizeof class_info;
    class_info.lpfnWndProc = DefWindowProcW;
    class_info.hInstance = instance;
    class_info.hbrBackground = CreateSolidBrush(0x000000FF);
    class_info.lpszClassName = L"MinoLayered";
    if (!RegisterClassExW(&class_info))
        ExitProcess(2);
    class_info.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    class_info.lpszClassName = L"MinoCover";
    if (!RegisterClassExW(&class_info))
        ExitProcess(2);
    w = CreateWindowExW(0, L"MinoLayered", L"W", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 400, 300, 0, 0, instance, 0);
    p = CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW, L"MinoCover", L"P", WS_POPUP, 0, 0, 10, 10, w, 0, instance, 0);
    if (!w || !p)
        ExitProcess(3);
    memory = CreateCompatibleDC(0);
    bitmap = CreateDIBSection(memory, &info, 0, (void **)&bits, 0, 0);
    if (!memory || !bitmap || !SelectObject(memory, bitmap))
        ExitProcess(4);
    pump();
    steps();
    DbgPrint("[layered] done\n");
    /* Its windows go with the process: the scenario captures the screen
     * meanwhile. */
    Sleep(5000);
    ExitProcess(EXIT_STATUS);
}

/*
 * Windows that are not rectangles (SetWindowRgn, ExtCreateRegion): a Win32
 * program (subsystem WINDOWS), compiled with MinGW and linked to ReactOS's
 * kernel32, user32 and gdi32, which the scenario `window-region` puts on the
 * boot disk in the place of winlogon.exe (like `layered-window`, see
 * layered1.c). On WinSta0\Default, B is a blue popup of 200 x 200 at 100, 100;
 * F, a red one of 200 x 200 at 150, 150, is above it and reaches the desktop at
 * its lower right; C, a green child of F, is 60 x 60 at 10, 10 in F. The region
 * of F leaves out 40 x 40 pixels at its upper left corner (over B, and over a
 * part of C) and at its lower right one (over the desktop). Each step reads
 * pixels of the screen (GetPixel on GetDC(NULL)):
 * - the corners show what is below, C included: a child does not leave the
 *   region of its parent;
 * - GetWindowRgn gives the region back, the region given is no longer the
 *   program's, and WindowFromPoint goes through the corners;
 * - the region of B, a plain rectangle (its size is in the attributes that
 *   gdi32 changes itself, SetRectRgn), leaves B under F;
 * - the region follows F when it moves;
 * - without bRedraw nothing is painted; without a region F is a rectangle
 *   again;
 * - an empty region hides F; the errors change nothing;
 * - a window with a caption, whose frame win32k draws, has its corner cut too;
 *   minimized, it is a whole bar, and restored, its corner is cut again;
 * - the regions of a window that changes them again and again are freed;
 * - ExtCreateRegion: rectangles in any order, a matrix, a header that lies;
 * - a click in the kept part of F goes to F, one in its corner to B.
 * What Windows 11 answers to the same calls was measured on 2026-12-30; the
 * scenario says the same. Each step goes to the debug port (DbgPrint); the
 * program ends with EXIT_STATUS.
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
typedef void *HRGN;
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
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
} MSG;

typedef struct {
    HWND hwnd;
    HWND hwndInsertAfter;
    int x;
    int y;
    int cx;
    int cy;
    UINT flags;
} WINDOWPOS;

/* RGNDATA: its header, then room for rectangles. */
typedef struct {
    DWORD size;
    DWORD type;
    DWORD count;
    DWORD region_size;
    RECT bounds;
    RECT rects[16];
} RGNDATA;

typedef struct {
    float m11, m12, m21, m22, dx, dy;
} XFORM;

#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_CHILD 0x40000000
#define WS_POPUP 0x80000000
#define WS_VISIBLE 0x10000000
#define SWP_NOSIZE 0x0001
#define SWP_NOZORDER 0x0004
#define SWP_NOMOVE 0x0002
#define SWP_NOACTIVATE 0x0010
#define GW_HWNDPREV 3
#define SW_MINIMIZE 6
#define SW_RESTORE 9
#define RGN_DIFF 4
#define RDH_RECTANGLES 1
#define RGNDATAHEADER_SIZE 32
#define RDW_INVALIDATE 0x0001
#define RDW_ERASE 0x0004
#define RDW_ALLCHILDREN 0x0080
#define PM_REMOVE 1
#define WM_WINDOWPOSCHANGED 0x0047
#define WM_LBUTTONDOWN 0x0201
#define MAXIMUM_ALLOWED 0x02000000
#define EXIT_STATUS 0x6060
#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);
__declspec(dllimport) DWORD __stdcall GetTickCount(void);
__declspec(dllimport) void __stdcall SetLastError(DWORD error);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);

__declspec(dllimport) int __stdcall CombineRgn(HRGN destination, HRGN first, HRGN second, int mode);
__declspec(dllimport) HRGN __stdcall CreateRectRgn(int left, int top, int right, int bottom);
__declspec(dllimport) HBRUSH __stdcall CreateSolidBrush(COLORREF color);
__declspec(dllimport) BOOL __stdcall DeleteObject(HGDIOBJ object);
__declspec(dllimport) HRGN __stdcall ExtCreateRegion(const XFORM *xform, DWORD size, const RGNDATA *data);
__declspec(dllimport) COLORREF __stdcall GetPixel(HDC hdc, int x, int y);
__declspec(dllimport) DWORD __stdcall GetRegionData(HRGN region, DWORD size, RGNDATA *data);
__declspec(dllimport) int __stdcall GetRgnBox(HRGN region, RECT *box);
__declspec(dllimport) BOOL __stdcall SetRectRgn(HRGN region, int left, int top, int right, int bottom);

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
__declspec(dllimport) HDC __stdcall GetDC(HWND window);
__declspec(dllimport) HWND __stdcall GetDesktopWindow(void);
__declspec(dllimport) HWND __stdcall GetWindow(HWND window, UINT command);
__declspec(dllimport) int __stdcall GetWindowRgn(HWND window, HRGN region);
__declspec(dllimport) int __stdcall GetWindowRgnBox(HWND window, RECT *box);
__declspec(dllimport) BOOL __stdcall GetWindowRect(HWND window, RECT *rect);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) BOOL __stdcall RedrawWindow(HWND window, const RECT *rect, HRGN region, UINT flags);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) int __stdcall ReleaseDC(HWND window, HDC hdc);
__declspec(dllimport) BOOL __stdcall GetCursorPos(POINT *point);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SetWindowPos(HWND window, HWND after, int x, int y, int width, int height,
                                                  UINT flags);
__declspec(dllimport) int __stdcall SetWindowRgn(HWND window, HRGN region, BOOL redraw);
__declspec(dllimport) BOOL __stdcall ShowWindow(HWND window, int command);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) HWND __stdcall WindowFromPoint(POINT point);

static HWND b, f, c;
/* The flags of the last WM_WINDOWPOSCHANGED, the window last clicked. */
static UINT changed;
static HWND clicked;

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
    DbgPrint("[winrgn] on WinSta0\\Default\n");
    return 1;
}

static LRESULT __stdcall procedure(HWND window, UINT message, WPARAM w, LPARAM l)
{
    if (message == WM_WINDOWPOSCHANGED)
        changed = ((WINDOWPOS *)l)->flags;
    if (message == WM_LBUTTONDOWN)
        clicked = window;
    return DefWindowProcW(window, message, w, l);
}

/* Everything asked to paint has painted. */
static void pump(void)
{
    MSG message;
    while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
        DispatchMessageW(&message);
}

static const char *name_of(HWND window)
{
    return window == b ? "B" : window == f ? "F" : window == c ? "C" : window == GetDesktopWindow() ? "desktop" : "another";
}

/* What the screen shows at five points, F at `x`, 150: its upper left corner,
 * the part of C in it, the rest of C, F, its lower right corner. */
static void pixels(const char *step, int x)
{
    static const int at[5][2] = {{5, 5}, {25, 25}, {60, 60}, {150, 50}, {180, 180}};
    COLORREF color[5];
    HDC screen = GetDC(0);
    unsigned int i;

    for (i = 0; i < COUNT(at); i++)
        color[i] = GetPixel(screen, x + at[i][0], 150 + at[i][1]);
    ReleaseDC(0, screen);
    DbgPrint("[winrgn] %s: %06lx %06lx %06lx %06lx %06lx\n", step, color[0], color[1], color[2], color[3], color[4]);
}

static COLORREF pixel(int x, int y)
{
    HDC screen = GetDC(0);
    COLORREF color = GetPixel(screen, x, y);
    ReleaseDC(0, screen);
    return color;
}

/* F without its upper left and lower right corners, 40 x 40 each. */
static HRGN without_corners(void)
{
    HRGN region = CreateRectRgn(0, 0, 200, 200), corner = CreateRectRgn(0, 0, 40, 40);
    CombineRgn(region, region, corner, RGN_DIFF);
    SetRectRgn(corner, 160, 160, 200, 200);
    CombineRgn(region, region, corner, RGN_DIFF);
    DeleteObject(corner);
    return region;
}

static BOOL same_region(HRGN first, HRGN second)
{
    static RGNDATA a, z;
    DWORD size = GetRegionData(first, sizeof a, &a), i;
    if (!size || GetRegionData(second, sizeof z, &z) != size)
        return 0;
    for (i = 0; i < size; i++)
        if (((char *)&a)[i] != ((char *)&z)[i])
            return 0;
    return 1;
}

static const char *at(int x, int y)
{
    POINT point = {x, y};
    return name_of(WindowFromPoint(point));
}

static void show_box(const char *step, int result, const RECT *box)
{
    DbgPrint("[winrgn] %s: %d, %ld %ld %ld %ld\n", step, result, box->left, box->top, box->right, box->bottom);
}

static void window_steps(HINSTANCE instance)
{
    HRGN region = without_corners(), wanted = without_corners(), read = CreateRectRgn(0, 0, 0, 0);
    RECT box = {0, 0, 0, 0};
    COLORREF corner, caption;
    HWND framed;
    DWORD error;
    int result;

    pixels("rectangles", 150);
    result = SetWindowRgn(f, region, 1);
    DbgPrint("[winrgn] SetWindowRgn: %d, flags %04x\n", result, changed);
    DbgPrint("[winrgn] the desktop in the corner at once: %d\n", pixel(330, 330) == pixel(500, 500));
    pump();
    pixels("corners cut", 150);
    result = GetWindowRgn(f, read);
    DbgPrint("[winrgn] the region given: %d; GetWindowRgn: %d, the same: %d\n", GetRgnBox(region, &box), result,
             same_region(read, wanted));
    result = GetWindowRgnBox(f, &box);
    show_box("GetWindowRgnBox", result, &box);
    DbgPrint("[winrgn] WindowFromPoint: %s %s %s %s %s\n", at(155, 155), at(175, 175), at(210, 210), at(300, 200),
             at(330, 330));

    region = CreateRectRgn(0, 0, 1, 1);
    SetRectRgn(region, 0, 0, 200, 150);
    result = SetWindowRgn(b, region, 1);
    pump();
    DbgPrint("[winrgn] a rectangle for B: %d, flags %04x, F above it: %d, its lower part gone: %d\n", result, changed,
             GetWindow(b, GW_HWNDPREV) == f, pixel(120, 290) == pixel(500, 500));
    SetWindowRgn(b, 0, 1);
    pump();

    SetWindowPos(f, 0, 190, 150, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    pump();
    pixels("moved", 190);
    DbgPrint("[winrgn] its old place: %06lx\n", pixel(160, 250));
    SetWindowPos(f, 0, 150, 150, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    pump();
    pixels("moved back", 150);

    result = SetWindowRgn(f, 0, 0);
    pump();
    DbgPrint("[winrgn] no region, no redraw: %d, flags %04x, GetWindowRgn: %d\n", result, changed, GetWindowRgn(f, read));
    pixels("not painted yet", 150);
    RedrawWindow(f, 0, 0, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
    pump();
    pixels("a rectangle again", 150);

    SetWindowRgn(f, CreateRectRgn(0, 0, 0, 0), 1);
    pump();
    DbgPrint("[winrgn] an empty region: GetWindowRgn %d, WindowFromPoint %s\n", GetWindowRgn(f, read), at(200, 200));
    pixels("an empty region", 150);

    SetWindowRgn(f, without_corners(), 1);
    pump();
    SetLastError(77);
    result = SetWindowRgn(f, (HRGN)0x12345678, 1);
    error = GetLastError();
    DbgPrint("[winrgn] a region that is none: %d, error %lu, GetWindowRgn %d\n", result, error, GetWindowRgn(f, read));
    region = CreateRectRgn(0, 0, 9, 9);
    SetLastError(77);
    result = SetWindowRgn((HWND)0x1234, region, 1);
    error = GetLastError();
    DbgPrint("[winrgn] a window that is none: %d, error %lu, the region is kept: %d\n", result, error,
             GetRgnBox(region, &box));
    DbgPrint("[winrgn] the desktop window: %d\n", SetWindowRgn(GetDesktopWindow(), region, 1));
    DeleteObject(region);

    framed = CreateWindowExW(0, L"MinoRgnB", L"T", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 420, 100, 200, 120, 0, 0, instance, 0);
    pump();
    corner = pixel(423, 103);
    caption = pixel(520, 110);
    region = CreateRectRgn(0, 0, 200, 120);
    wanted = CreateRectRgn(0, 0, 10, 10);
    CombineRgn(region, region, wanted, RGN_DIFF);
    SetWindowRgn(framed, region, 1);
    DbgPrint("[winrgn] a caption: its corner cut: %d %d, the caption the same: %d\n", corner == pixel(500, 500),
             pixel(423, 103) == pixel(500, 500), caption == pixel(520, 110));
    ShowWindow(framed, SW_MINIMIZE);
    pump();
    GetWindowRect(framed, &box);
    DbgPrint("[winrgn] minimized: its bar whole: %d, its old place empty: %d, GetWindowRgn %d\n",
             pixel(box.left + 3, box.top + 3) != pixel(500, 500), pixel(520, 110) == pixel(500, 500),
             GetWindowRgn(framed, read));
    ShowWindow(framed, SW_RESTORE);
    pump();
    DbgPrint("[winrgn] restored: its corner cut: %d, the caption the same: %d\n", pixel(423, 103) == pixel(500, 500),
             caption == pixel(520, 110));
    DestroyWindow(framed);
    pump();
}

/* A handle that is freed is given again: the index of a new one does not climb
 * with the regions that F had. */
static void many_regions(void)
{
    HRGN first = CreateRectRgn(0, 0, 1, 1), last;
    unsigned int before = (unsigned int)first & 0xFFFF, after, i, set = 0;

    for (i = 0; i < 300; i++)
        set += SetWindowRgn(f, CreateRectRgn(0, 0, 200, 199 + i % 2), 0);
    last = CreateRectRgn(0, 0, 1, 1);
    after = (unsigned int)last & 0xFFFF;
    DbgPrint("[winrgn] %u regions one after the other, their handles freed: %d\n", set, after < before + 20);
    DeleteObject(first);
    DeleteObject(last);
}

static void data_steps(void)
{
    static RGNDATA data = {RGNDATAHEADER_SIZE, RDH_RECTANGLES, 3, 0, {0, 0, 0, 0},
                           {{10, 5, 30, 15}, {0, 0, 20, 10}, {40, 40, 30, 30}}};
    static const XFORM moved = {1, 0, 0, 1, 5, 7}, larger = {2, 0, 0, 3, 0, 0};
    static RGNDATA read;
    const DWORD size = RGNDATAHEADER_SIZE + 3 * sizeof(RECT);
    HRGN region = ExtCreateRegion(0, size, &data);
    RECT box = {0, 0, 0, 0};
    DWORD i;
    int result;

    GetRegionData(region, sizeof read, &read);
    DbgPrint("[winrgn] ExtCreateRegion: %d, %lu rectangles\n", GetRgnBox(region, &box), read.count);
    for (i = 0; i < read.count && i < COUNT(read.rects); i++)
        DbgPrint("[winrgn] - %ld %ld %ld %ld\n", read.rects[i].left, read.rects[i].top, read.rects[i].right,
                 read.rects[i].bottom);
    DeleteObject(region);
    region = ExtCreateRegion(&moved, size, &data);
    result = GetRgnBox(region, &box);
    show_box("moved by a matrix", result, &box);
    DeleteObject(region);
    region = ExtCreateRegion(&larger, size, &data);
    result = GetRgnBox(region, &box);
    show_box("made larger", result, &box);
    DeleteObject(region);
    SetLastError(77);
    region = ExtCreateRegion(0, size - 1, &data);
    DbgPrint("[winrgn] one byte short: %d, error %lu\n", region != 0, GetLastError());
    data.count = 0x10000001;
    region = ExtCreateRegion(0, size, &data);
    DbgPrint("[winrgn] a count that wraps: %d\n", region != 0);
    data.count = 0;
    region = ExtCreateRegion(0, RGNDATAHEADER_SIZE, &data);
    DbgPrint("[winrgn] no rectangle: %d\n", GetRgnBox(region, &box));
    DeleteObject(region);
}

/* The scenario moves the mouse there and clicks. */
static void click_at(const char *where)
{
    DWORD start;

    clicked = 0;
    DbgPrint("[winrgn] click %s\n", where);
    start = GetTickCount();
    while (!clicked && GetTickCount() - start < 30000) {
        pump();
        Sleep(10);
    }
    DbgPrint("[winrgn] %s clicked: %s\n", where, clicked ? name_of(clicked) : "nothing");
}

void __stdcall GuiStartup(void)
{
    static const struct {
        const WCHAR *name;
        COLORREF color;
    } classes[3] = {{L"MinoRgnB", 0x00FF0000}, {L"MinoRgnF", 0x000000FF}, {L"MinoRgnC", 0x0000FF00}};
    HINSTANCE instance = GetModuleHandleW(0);
    WNDCLASSEXW class_info;
    unsigned int i;
    POINT mouse;

    if (!take_a_desktop())
        ExitProcess(1);
    memset(&class_info, 0, sizeof class_info);
    class_info.cbSize = sizeof class_info;
    class_info.lpfnWndProc = procedure;
    class_info.hInstance = instance;
    for (i = 0; i < COUNT(classes); i++) {
        class_info.hbrBackground = CreateSolidBrush(classes[i].color);
        class_info.lpszClassName = classes[i].name;
        if (!RegisterClassExW(&class_info))
            ExitProcess(2);
    }
    b = CreateWindowExW(0, L"MinoRgnB", L"B", WS_POPUP | WS_VISIBLE, 100, 100, 200, 200, 0, 0, instance, 0);
    f = CreateWindowExW(0, L"MinoRgnF", L"F", WS_POPUP | WS_VISIBLE, 150, 150, 200, 200, 0, 0, instance, 0);
    c = CreateWindowExW(0, L"MinoRgnC", L"C", WS_CHILD | WS_VISIBLE, 10, 10, 60, 60, f, 0, instance, 0);
    if (!b || !f || !c)
        ExitProcess(3);
    pump();
    window_steps(instance);
    many_regions();
    data_steps();

    SetWindowRgn(f, without_corners(), 1);
    pump();
    click_at("F");
    click_at("the corner");
    /* The click brought B above F. */
    SetWindowPos(f, 0, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE);
    pump();
    pixels("at the end", 150);
    DbgPrint("[winrgn] the mouse may go\n");
    while (GetCursorPos(&mouse) && mouse.x < 500)
        Sleep(10);
    DbgPrint("[winrgn] done\n");
    /* Its windows go with the process: the scenario captures the screen
     * meanwhile. */
    Sleep(5000);
    ExitProcess(EXIT_STATUS);
}

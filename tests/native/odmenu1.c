/*
 * The items of a popup menu that their owner draws (MFT_OWNERDRAW:
 * MENU_CalcItemSize and MENU_DrawMenuItem of ReactOS as the specification,
 * win32k::menupopup): a Win32 program (subsystem WINDOWS), compiled with
 * MinGW and linked to ReactOS's kernel32, user32 and gdi32, which the
 * scenario `owner-draw-menu` puts on the boot disk in the place of
 * winlogon.exe (like nextmenu1.c). It takes a desktop like winlogon, loads
 * the US keyboard layout, shows W and tracks P, a popup menu of three items
 * that W draws: Red (0x101), Green (which opens a submenu) and Blue (0x103,
 * grayed), their data 0x1111, 0x2222, 0x3333.
 * 1. WM_MEASUREITEM, one for each item: ODT_MENU, the item's identifier and
 *    data, the height of GetDialogBaseUnits proposed; W answers 80 x 24.
 * 2. WM_DRAWITEM, one for each item as the menu shows: ODT_MENU, the menu as hwndItem, a DC
 *    whose colours are the menu's (COLOR_MENUTEXT, COLOR_GRAYTEXT on
 *    COLOR_MENU) and whose font is the menu font (lfMenuFont), the item's
 *    rectangle in the menu's client area, ODA_DRAWENTIRE, ODS_NOACCEL (and
 *    ODS_GRAYED | ODS_DISABLED for Blue). W fills each item with its colour.
 * 3. At the first WM_ENTERIDLE: the menu's client area is 80 and two
 *    characters of the menu font wide (MenuCharSize), 3 x 24 high; the
 *    screen shows the three colours where the items are, and the arrow of
 *    Green's submenu over its colour, at its right. "[odmenu] tracking 1"
 *    asks the scenario for Down: Red is selected, drawn again with
 *    ODS_SELECTED in COLOR_HIGHLIGHTTEXT on COLOR_HIGHLIGHT (W fills it
 *    yellow); once it shows, "[odmenu] tracking 2" asks for Enter, and
 *    TrackPopupMenuEx returns 0x101.
 * Each result goes to the debug port (DbgPrint), where the scenario looks
 * for it.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned short WCHAR;
typedef unsigned short ATOM;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef unsigned long COLORREF;
typedef unsigned char BYTE;
typedef int BOOL;
typedef long LONG;
typedef void *HANDLE;
typedef void *HWND;
typedef void *HINSTANCE;
typedef void *HMENU;
typedef void *HICON;
typedef void *HBRUSH;
typedef void *HFONT;
typedef void *HGDIOBJ;
typedef void *HDC;
typedef void *HKL;
typedef void *HWINSTA;
typedef void *HDESK;
typedef unsigned int WPARAM;
typedef long LPARAM;
typedef long LRESULT;
typedef LRESULT(__stdcall *WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct {
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HICON hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

typedef struct {
    LONG x;
    LONG y;
} POINT;

typedef struct {
    LONG cx;
    LONG cy;
} SIZE;

typedef struct {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT;

typedef struct {
    UINT CtlType;
    UINT CtlID;
    UINT itemID;
    UINT itemWidth;
    UINT itemHeight;
    DWORD itemData;
} MEASUREITEMSTRUCT;

typedef struct {
    UINT CtlType;
    UINT CtlID;
    UINT itemID;
    UINT itemAction;
    UINT itemState;
    HWND hwndItem;
    HDC hDC;
    RECT rcItem;
    DWORD itemData;
} DRAWITEMSTRUCT;

typedef struct {
    LONG lfHeight;
    LONG lfWidth;
    LONG lfEscapement;
    LONG lfOrientation;
    LONG lfWeight;
    BYTE lfItalic;
    BYTE lfUnderline;
    BYTE lfStrikeOut;
    BYTE lfCharSet;
    BYTE lfOutPrecision;
    BYTE lfClipPrecision;
    BYTE lfQuality;
    BYTE lfPitchAndFamily;
    WCHAR lfFaceName[32];
} LOGFONTW;

typedef struct {
    UINT cbSize;
    int iBorderWidth;
    int iScrollWidth;
    int iScrollHeight;
    int iCaptionWidth;
    int iCaptionHeight;
    LOGFONTW lfCaptionFont;
    int iSmCaptionWidth;
    int iSmCaptionHeight;
    LOGFONTW lfSmCaptionFont;
    int iMenuWidth;
    int iMenuHeight;
    LOGFONTW lfMenuFont;
    LOGFONTW lfStatusFont;
    LOGFONTW lfMessageFont;
} NONCLIENTMETRICSW;

#define WS_OVERLAPPEDWINDOW 0x00CF0000
#define WS_VISIBLE 0x10000000
#define WM_DRAWITEM 0x002B
#define WM_MEASUREITEM 0x002C
#define WM_ENTERIDLE 0x0121
#define MF_STRING 0x0000
#define MF_GRAYED 0x0001
#define MF_POPUP 0x0010
#define MF_OWNERDRAW 0x0100
#define TPM_RETURNCMD 0x0100
#define MSGF_MENU 2
#define ODT_MENU 1
#define ODA_DRAWENTIRE 1
#define ODS_SELECTED 0x0001
#define ODS_GRAYED 0x0002
#define ODS_DISABLED 0x0004
#define ODS_NOACCEL 0x0100
#define COLOR_MENU 4
#define COLOR_WINDOW 5
#define COLOR_MENUTEXT 7
#define COLOR_HIGHLIGHT 13
#define COLOR_HIGHLIGHTTEXT 14
#define COLOR_GRAYTEXT 17
#define SM_CXMENUCHECK 71
#define OBJ_FONT 6
#define SPI_GETNONCLIENTMETRICS 0x0029
#define MAXIMUM_ALLOWED 0x02000000
#define KLF_ACTIVATE 0x00000001
#define EXIT_STATUS 0x7009

#define RED 0x000000FF
#define GREEN 0x0000FF00
#define BLUE 0x00FF0000
#define YELLOW 0x0000FFFF

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);

__declspec(dllimport) BOOL __stdcall AppendMenuW(HMENU menu, UINT flags, UINT id, const WCHAR *text);
__declspec(dllimport) BOOL __stdcall ClientToScreen(HWND window, POINT *point);
__declspec(dllimport) HMENU __stdcall CreatePopupMenu(void);
__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) BOOL __stdcall DestroyWindow(HWND window);
__declspec(dllimport) int __stdcall FillRect(HDC hdc, const RECT *rect, HBRUSH brush);
__declspec(dllimport) BOOL __stdcall GetClientRect(HWND window, RECT *rect);
__declspec(dllimport) HDC __stdcall GetDC(HWND window);
__declspec(dllimport) LONG __stdcall GetDialogBaseUnits(void);
__declspec(dllimport) DWORD __stdcall GetSysColor(int index);
__declspec(dllimport) int __stdcall GetSystemMetrics(int index);
__declspec(dllimport) HKL __stdcall LoadKeyboardLayoutW(const WCHAR *klid, UINT flags);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) int __stdcall ReleaseDC(HWND window, HDC hdc);
__declspec(dllimport) BOOL __stdcall SetForegroundWindow(HWND window);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SystemParametersInfoW(UINT action, UINT param, void *data, UINT flags);
__declspec(dllimport) BOOL __stdcall TrackPopupMenuEx(HMENU menu, UINT flags, int x, int y, HWND window,
                                                      void *params);

__declspec(dllimport) HFONT __stdcall CreateFontIndirectW(const LOGFONTW *logfont);
__declspec(dllimport) HBRUSH __stdcall CreateSolidBrush(COLORREF color);
__declspec(dllimport) BOOL __stdcall DeleteObject(HGDIOBJ object);
__declspec(dllimport) COLORREF __stdcall GetBkColor(HDC hdc);
__declspec(dllimport) HGDIOBJ __stdcall GetCurrentObject(HDC hdc, UINT kind);
__declspec(dllimport) int __stdcall GetObjectW(HGDIOBJ object, int size, void *buffer);
__declspec(dllimport) COLORREF __stdcall GetPixel(HDC hdc, int x, int y);
__declspec(dllimport) COLORREF __stdcall GetTextColor(HDC hdc);
__declspec(dllimport) BOOL __stdcall GetTextExtentPoint32W(HDC hdc, const WCHAR *text, int count, SIZE *size);
__declspec(dllimport) HGDIOBJ __stdcall SelectObject(HDC hdc, HGDIOBJ object);

static HWND w;
static HMENU pop, sub;
static NONCLIENTMETRICSW metrics;

/* What W saw. */
static struct {
    int measures, measure_ok, measure_ids, height_ok;
    int draws, draw_ok, states[3], colors_ok, font_ok;
    RECT rects[3];
    int selected, selected_colors;
    int idles, announced;
} seen;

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
    return 1;
}

static int same_face(const WCHAR *a, const WCHAR *b)
{
    int i;
    for (i = 0; i < 32 && (a[i] || b[i]); i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

/* The item of P whose data is `data`: 0, 1, 2; -1 for another. */
static int index_of(DWORD data)
{
    return data == 0x1111 ? 0 : data == 0x2222 ? 1 : data == 0x3333 ? 2 : -1;
}

/* The identifier of the item `at` of P: Green's, which opens a submenu, is
 * the submenu's handle (AppendMenu). */
static UINT id_of(int at)
{
    return at == 1 ? (UINT)sub : (UINT)(0x101 + at);
}

static void measure(MEASUREITEMSTRUCT *item, WPARAM wp)
{
    int at = index_of(item->itemData);
    seen.measures++;
    if (item->CtlType == ODT_MENU && item->CtlID == 0 && wp == 0 && at >= 0 && item->itemID == id_of(at) &&
        item->itemWidth == 0)
        seen.measure_ok++;
    seen.measure_ids = seen.measure_ids * 16 + (at + 1);
    if (item->itemHeight == (UINT)((GetDialogBaseUnits() >> 16) & 0xFFFF))
        seen.height_ok++;
    item->itemWidth = 80;
    item->itemHeight = 24;
}

static void draw(const DRAWITEMSTRUCT *item)
{
    static const COLORREF colors[3] = {RED, GREEN, BLUE};
    int at = index_of(item->itemData);
    LOGFONTW font;
    COLORREF text, background;
    HBRUSH brush;

    if (at < 0)
        return;
    if (item->itemState & ODS_SELECTED) {
        seen.selected++;
        seen.selected_colors = GetTextColor(item->hDC) == GetSysColor(COLOR_HIGHLIGHTTEXT) &&
                               GetBkColor(item->hDC) == GetSysColor(COLOR_HIGHLIGHT);
    }
    brush = CreateSolidBrush(item->itemState & ODS_SELECTED ? YELLOW : colors[at]);
    FillRect(item->hDC, &item->rcItem, brush);
    DeleteObject(brush);
    /* The first painting of the menu, before it waits. */
    if (seen.announced)
        return;
    seen.draws++;
    if (item->CtlType == ODT_MENU && item->CtlID == 0 && item->itemID == id_of(at) && item->hwndItem == (HWND)pop &&
        item->hDC && item->itemAction == ODA_DRAWENTIRE)
        seen.draw_ok++;
    text = GetTextColor(item->hDC);
    background = GetBkColor(item->hDC);
    seen.states[at] = (int)item->itemState;
    seen.rects[at] = item->rcItem;
    if (text == GetSysColor(at == 2 ? COLOR_GRAYTEXT : COLOR_MENUTEXT) && background == GetSysColor(COLOR_MENU))
        seen.colors_ok++;
    memset(&font, 0, sizeof font);
    if (GetObjectW(GetCurrentObject(item->hDC, OBJ_FONT), sizeof font, &font) &&
        font.lfHeight == metrics.lfMenuFont.lfHeight && font.lfWeight == metrics.lfMenuFont.lfWeight &&
        same_face(font.lfFaceName, metrics.lfMenuFont.lfFaceName))
        seen.font_ok++;
}

/* MenuCharSize: the average width of a character of the menu font, as
 * IntGetCharDimensions measures it. */
static int menu_char_width(void)
{
    static const WCHAR alphabet[] = L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    HDC hdc = GetDC(0);
    HFONT font = CreateFontIndirectW(&metrics.lfMenuFont);
    HGDIOBJ old = SelectObject(hdc, font);
    SIZE size = {0, 0};
    GetTextExtentPoint32W(hdc, alphabet, 52, &size);
    SelectObject(hdc, old);
    DeleteObject(font);
    ReleaseDC(0, hdc);
    return (size.cx / 26 + 1) / 2;
}

/* The colour of the screen at (x, y) of the client area of `popup`. */
static COLORREF pixel(HWND popup, int x, int y)
{
    POINT point = {x, y};
    HDC hdc = GetDC(0);
    COLORREF color;
    ClientToScreen(popup, &point);
    color = GetPixel(hdc, point.x, point.y);
    ReleaseDC(0, hdc);
    return color;
}

/* The pixels of `rect` (in the client area of `popup`) that are not
 * `color`. */
static int others_in(HWND popup, RECT rect, COLORREF color)
{
    int x, y, count = 0;
    for (y = rect.top; y < rect.bottom; y++)
        for (x = rect.left; x < rect.right; x++)
            if (pixel(popup, x, y) != color)
                count++;
    return count;
}

static int middle_is(HWND popup, RECT rect, COLORREF color)
{
    return pixel(popup, (rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2) == color;
}

/* WM_ENTERIDLE: the menu waits for input. */
static void idle(WPARAM flag, HWND popup)
{
    RECT client, arrow, body;
    int cx, width_ok, high_ok, red, green, blue, arrow_drawn, at, places = 0;

    seen.idles++;
    if (!seen.announced) {
        seen.announced = 1;
        GetClientRect(popup, &client);
        cx = menu_char_width();
        width_ok = client.right == 80 + 2 * cx;
        high_ok = client.bottom == 3 * 24;
        /* Each item as wide as the menu, 24 high, one under the other. */
        for (at = 0; at < 3; at++)
            places += seen.rects[at].left == 0 && seen.rects[at].right == client.right &&
                      seen.rects[at].top == 24 * at && seen.rects[at].bottom == 24 * (at + 1);
        DbgPrint("[odmenu] the menu: %d x %d, MenuCharSize %d; 80 and two characters wide %d, three items high %d; "
                 "the items' rectangles %d\n",
                 (int)client.right, (int)client.bottom, cx, width_ok, high_ok, places);
        red = middle_is(popup, seen.rects[0], RED);
        /* Green's colour, but its arrow, at its right in a check mark's
         * room, drawn after W's colour. */
        arrow = seen.rects[1];
        arrow.left = arrow.right - GetSystemMetrics(SM_CXMENUCHECK);
        body = seen.rects[1];
        body.right = arrow.left;
        /* (Not drawn, the item has no rectangle: an empty body is no green.) */
        green = body.right > body.left && body.bottom > body.top && others_in(popup, body, GREEN) == 0;
        arrow_drawn = others_in(popup, arrow, GREEN) > 0;
        blue = middle_is(popup, seen.rects[2], BLUE);
        DbgPrint("[odmenu] on the screen: red %d, green %d, the arrow %d, blue %d; MSGF_MENU %d\n", red, green,
                 arrow_drawn, blue, flag == MSGF_MENU);
        DbgPrint("[odmenu] tracking 1\n");
        return;
    }
    if (seen.announced == 1 && seen.selected) {
        seen.announced = 2;
        DbgPrint("[odmenu] Red selected: ODS_SELECTED %d, the highlight's colours %d, yellow on the screen %d\n",
                 seen.selected > 0, seen.selected_colors, middle_is(popup, seen.rects[0], YELLOW));
        DbgPrint("[odmenu] tracking 2\n");
    }
}

static LRESULT __stdcall procedure(HWND window, UINT message, WPARAM wp, LPARAM lp)
{
    if (window != w)
        return DefWindowProcW(window, message, wp, lp);
    switch (message) {
    case WM_MEASUREITEM:
        measure((MEASUREITEMSTRUCT *)lp, wp);
        return 1;
    case WM_DRAWITEM:
        draw((const DRAWITEMSTRUCT *)lp);
        return 1;
    case WM_ENTERIDLE:
        idle(wp, (HWND)lp);
        return 0;
    }
    return DefWindowProcW(window, message, wp, lp);
}

DWORD __stdcall GuiStartup(void)
{
    WNDCLASSEXW class_info;
    HINSTANCE instance = GetModuleHandleW(0);
    BOOL result;

    if (!take_a_desktop())
        ExitProcess(1);
    if (!LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE))
        ExitProcess(2);
    memset(&metrics, 0, sizeof metrics);
    metrics.cbSize = sizeof metrics;
    if (!SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof metrics, &metrics, 0))
        ExitProcess(3);
    memset(&class_info, 0, sizeof class_info);
    class_info.cbSize = sizeof class_info;
    class_info.lpfnWndProc = procedure;
    class_info.hInstance = instance;
    class_info.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    class_info.lpszClassName = L"MinoOwnerDrawMenu";
    if (!RegisterClassExW(&class_info))
        ExitProcess(4);

    pop = CreatePopupMenu();
    sub = CreatePopupMenu();
    if (!pop || !sub)
        ExitProcess(5);
    AppendMenuW(sub, MF_STRING, 0x201, L"&Inner");
    /* MF_OWNERDRAW: the last argument is the item's data. */
    AppendMenuW(pop, MF_OWNERDRAW, 0x101, (const WCHAR *)0x1111);
    AppendMenuW(pop, MF_OWNERDRAW | MF_POPUP, (UINT)sub, (const WCHAR *)0x2222);
    AppendMenuW(pop, MF_OWNERDRAW | MF_GRAYED, 0x103, (const WCHAR *)0x3333);

    w = CreateWindowExW(0, L"MinoOwnerDrawMenu", L"W", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 400, 300, 0, 0,
                        instance, 0);
    if (!w)
        ExitProcess(6);
    SetForegroundWindow(w);

    result = TrackPopupMenuEx(pop, TPM_RETURNCMD, 150, 160, w, 0);
    DbgPrint("[odmenu] WM_MEASUREITEM: %d, as asked %d, items %x, the dialog's height proposed %d\n", seen.measures,
             seen.measure_ok, seen.measure_ids, seen.height_ok);
    DbgPrint("[odmenu] WM_DRAWITEM: %d, as asked %d; states %x %x %x; the menu's colours %d, its font %d\n",
             seen.draws, seen.draw_ok, seen.states[0], seen.states[1], seen.states[2], seen.colors_ok, seen.font_ok);
    DbgPrint("[odmenu] the items: %d,%d to %d,%d; %d,%d to %d,%d; %d,%d to %d,%d\n", (int)seen.rects[0].left,
             (int)seen.rects[0].top, (int)seen.rects[0].right, (int)seen.rects[0].bottom, (int)seen.rects[1].left,
             (int)seen.rects[1].top, (int)seen.rects[1].right, (int)seen.rects[1].bottom, (int)seen.rects[2].left,
             (int)seen.rects[2].top, (int)seen.rects[2].right, (int)seen.rects[2].bottom);
    DbgPrint("[odmenu] TrackPopupMenuEx: %x\n", result);
    DestroyWindow(w);
    DbgPrint("[odmenu] done\n");
    ExitProcess(EXIT_STATUS);
    return 0;
}

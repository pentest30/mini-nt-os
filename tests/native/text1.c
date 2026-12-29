/*
 * M6, text: a Win32 program (subsystem WINDOWS), compiled with MinGW and
 * linked to ReactOS's kernel32, user32 and gdi32, which the scenario `text`
 * puts on the boot disk in the place of winlogon.exe (like `gui`, see
 * gui1.c). It takes a desktop like winlogon, then works with the text of
 * GDI: stock fonts (GetStockObject), a font of its own (CreateFontW),
 * SelectObject, the text metrics and extents (GetTextMetricsW,
 * GetTextExtentPoint32W, GetTextExtentExPointW), text drawn in a window
 * (TextOutW transparent, ExtTextOutW opaque and clipped, in a bold font) and
 * user32's DrawTextW (words wrapped in a rectangle, a line centred in one,
 * the rectangle a text needs, a line cut to its rectangle) and the clip
 * region (IntersectClipRect, GetClipBox, SelectClipRgn), the transforms of a DC
 * and the outline metrics that gdi32 computes with one of them (GetTransform,
 * GetOutlineTextMetricsW). Then what cairo (Firefox 3.6) asks before each text
 * and each paint: SetWorldTransform, whose identity is taken and whose scale is
 * refused so far, GetGlyphOutlineW's metrics, and OffsetRgn of a region that is
 * not a rectangle, which gdi32 leaves to the kernel; and what Skia (Firefox 52)
 * does of each glyph: drawn alone in a bitmap of its size, where a translation
 * of the world puts it (draw_like_skia), its width asked by its index
 * (GetCharWidthI). Each result goes to the
 * debug port (DbgPrint), where the scenario looks for it, and the drawing to
 * the screen, where it checks pixels; the program ends with EXIT_STATUS.
 *
 * Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
 * -nostdlib, entry point GuiStartup.
 */

typedef unsigned short WCHAR;
typedef unsigned short WORD;
typedef unsigned short ATOM;
typedef unsigned char BYTE;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef long LONG;
typedef void *HANDLE;
typedef void *HWND;
typedef void *HINSTANCE;
typedef void *HMENU;
typedef void *HICON;
typedef void *HBRUSH;
typedef void *HDC;
typedef void *HFONT;
typedef void *HGDIOBJ;
typedef void *HWINSTA;
typedef void *HDESK;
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
    HICON hCursor;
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
    HDC hdc;
    BOOL fErase;
    RECT rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    unsigned char rgbReserved[32];
} PAINTSTRUCT;

typedef struct {
    LONG tmHeight;
    LONG tmAscent;
    LONG tmDescent;
    LONG tmInternalLeading;
    LONG tmExternalLeading;
    LONG tmAveCharWidth;
    LONG tmMaxCharWidth;
    LONG tmWeight;
    LONG tmOverhang;
    LONG tmDigitizedAspectX;
    LONG tmDigitizedAspectY;
    WCHAR tmFirstChar;
    WCHAR tmLastChar;
    WCHAR tmDefaultChar;
    WCHAR tmBreakChar;
    BYTE tmItalic;
    BYTE tmUnderlined;
    BYTE tmStruckOut;
    BYTE tmPitchAndFamily;
    BYTE tmCharSet;
} TEXTMETRICW;

/* OUTLINETEXTMETRICW up to its em square, and room for the rest and its
   strings. */
typedef struct {
    UINT otmSize;
    TEXTMETRICW otmTextMetrics;
    BYTE otmFiller;
    BYTE otmPanoseNumber[10];
    UINT otmfsSelection;
    UINT otmfsType;
    int otmsCharSlopeRise;
    int otmsCharSlopeRun;
    int otmItalicAngle;
    UINT otmEMSquare;
    DWORD rest[256];
} OUTLINETEXTMETRICW;

typedef struct {
    UINT gmBlackBoxX;
    UINT gmBlackBoxY;
    POINT gmptGlyphOrigin;
    short gmCellIncX;
    short gmCellIncY;
} GLYPHMETRICS;

typedef struct {
    DWORD biSize;
    LONG biWidth;
    LONG biHeight;
    WORD biPlanes;
    WORD biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    LONG biXPelsPerMeter;
    LONG biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
} BITMAPINFOHEADER;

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

#define WS_OVERLAPPED 0x00000000
#define WS_CAPTION 0x00C00000
#define WS_SYSMENU 0x00080000
#define WS_VISIBLE 0x10000000
#define WM_PAINT 0x000F
#define PM_REMOVE 1
#define COLOR_WINDOW 5
#define MAXIMUM_ALLOWED 0x02000000
#define SYSTEM_FONT 13
#define DEFAULT_GUI_FONT 17
#define OBJ_FONT 6
#define FW_NORMAL 400
#define FW_BOLD 700
#define DEFAULT_CHARSET 1
#define TRANSPARENT 1
#define OPAQUE 2
#define ETO_OPAQUE 0x0002
#define ETO_CLIPPED 0x0004
#define ETO_GLYPH_INDEX 0x0010
#define TA_BASELINE 24
#define DT_CENTER 0x0001
#define DT_VCENTER 0x0004
#define DT_WORDBREAK 0x0010
#define DT_SINGLELINE 0x0020
#define DT_CALCRECT 0x0400
#define DT_NOPREFIX 0x0800
#define RGB(r, g, b) ((COLORREF)((r) | ((g) << 8) | ((b) << 16)))
#define GM_COMPATIBLE 1
#define GM_ADVANCED 2
#define MWT_IDENTITY 1
#define MWT_RIGHTMULTIPLY 3
#define MWT_SET 4
#define GGO_METRICS 0
#define GGO_BITMAP 1
#define GGO_GLYPH_INDEX 0x0080
#define RGN_AND 1
#define RGN_DIFF 4
#define EXIT_STATUS 0x600D

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) void __stdcall Sleep(DWORD milliseconds);

__declspec(dllimport) void __stdcall ExitProcess(UINT code);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HINSTANCE __stdcall GetModuleHandleW(const WCHAR *name);

__declspec(dllimport) HDESK __stdcall CreateDesktopW(const WCHAR *name, const WCHAR *device, void *mode, DWORD flags,
                                                     DWORD access, void *attributes);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex_style, const WCHAR *class_name, const WCHAR *name,
                                                     DWORD style, int x, int y, int width, int height, HWND parent,
                                                     HMENU menu, HINSTANCE instance, void *param);
__declspec(dllimport) HWINSTA __stdcall CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access,
                                                             void *attributes);
__declspec(dllimport) LRESULT __stdcall DefWindowProcW(HWND window, UINT message, WPARAM w, LPARAM l);
__declspec(dllimport) HDC __stdcall BeginPaint(HWND window, PAINTSTRUCT *paint);
__declspec(dllimport) BOOL __stdcall EndPaint(HWND window, const PAINTSTRUCT *paint);
__declspec(dllimport) LRESULT __stdcall DispatchMessageW(const MSG *message);
__declspec(dllimport) BOOL __stdcall PeekMessageW(MSG *message, HWND window, UINT min, UINT max, UINT remove);
__declspec(dllimport) int __stdcall DrawTextW(HDC dc, const WCHAR *text, int count, RECT *rect, UINT format);
__declspec(dllimport) HDC __stdcall GetDC(HWND window);
__declspec(dllimport) int __stdcall ReleaseDC(HWND window, HDC dc);
__declspec(dllimport) ATOM __stdcall RegisterClassExW(const WNDCLASSEXW *class_info);
__declspec(dllimport) BOOL __stdcall RegisterLogonProcess(DWORD process, BOOL logon);
__declspec(dllimport) BOOL __stdcall SetProcessWindowStation(HWINSTA station);
__declspec(dllimport) BOOL __stdcall SetThreadDesktop(HDESK desktop);
__declspec(dllimport) BOOL __stdcall SwitchDesktop(HDESK desktop);

__declspec(dllimport) HFONT __stdcall CreateFontW(int height, int width, int escapement, int orientation, int weight,
                                                  DWORD italic, DWORD underline, DWORD strike_out, DWORD char_set,
                                                  DWORD out_precision, DWORD clip_precision, DWORD quality,
                                                  DWORD pitch_and_family, const WCHAR *face);
__declspec(dllimport) BOOL __stdcall DeleteObject(HGDIOBJ object);
__declspec(dllimport) BOOL __stdcall ExtTextOutW(HDC dc, int x, int y, UINT options, const RECT *rect,
                                                 const WCHAR *string, UINT count, const int *dx);
__declspec(dllimport) BOOL __stdcall GdiFlush(void);
__declspec(dllimport) int __stdcall GetClipBox(HDC dc, RECT *rect);
__declspec(dllimport) DWORD __stdcall GetObjectType(HGDIOBJ object);
__declspec(dllimport) int __stdcall GetObjectW(HGDIOBJ object, int size, void *buffer);
__declspec(dllimport) HGDIOBJ __stdcall GetStockObject(int index);
__declspec(dllimport) BOOL __stdcall GetTextExtentExPointW(HDC dc, const WCHAR *string, int count, int max_extent,
                                                           int *fit, int *dx, SIZE *size);
__declspec(dllimport) BOOL __stdcall GetTextExtentPoint32W(HDC dc, const WCHAR *string, int count, SIZE *size);
__declspec(dllimport) BOOL __stdcall GetTextMetricsW(HDC dc, TEXTMETRICW *metrics);
__declspec(dllimport) UINT __stdcall GetOutlineTextMetricsW(HDC dc, UINT size, OUTLINETEXTMETRICW *metrics);
/* An XFORM, whose six floats the program only prints: their bits. */
__declspec(dllimport) BOOL __stdcall GetTransform(HDC dc, DWORD spaces, DWORD *xform);
__declspec(dllimport) int __stdcall SetGraphicsMode(HDC dc, int mode);
__declspec(dllimport) BOOL __stdcall SetWorldTransform(HDC dc, const DWORD *xform);
__declspec(dllimport) BOOL __stdcall ModifyWorldTransform(HDC dc, const DWORD *xform, DWORD mode);
__declspec(dllimport) BOOL __stdcall GetWorldTransform(HDC dc, DWORD *xform);
__declspec(dllimport) BOOL __stdcall LPtoDP(HDC dc, POINT *points, int count);
__declspec(dllimport) BOOL __stdcall DPtoLP(HDC dc, POINT *points, int count);
__declspec(dllimport) int __stdcall SaveDC(HDC dc);
__declspec(dllimport) BOOL __stdcall RestoreDC(HDC dc, int level);
__declspec(dllimport) UINT __stdcall SetTextAlign(HDC dc, UINT align);
__declspec(dllimport) DWORD __stdcall GetGlyphIndicesW(HDC dc, const WCHAR *string, int count, WCHAR *glyphs,
                                                       DWORD flags);
__declspec(dllimport) BOOL __stdcall GetCharWidthI(HDC dc, UINT first, UINT count, const WCHAR *glyphs, int *widths);
__declspec(dllimport) HDC __stdcall CreateCompatibleDC(HDC dc);
__declspec(dllimport) BOOL __stdcall DeleteDC(HDC dc);
__declspec(dllimport) HGDIOBJ __stdcall CreateDIBSection(HDC dc, const BITMAPINFOHEADER *info, UINT usage, void **bits,
                                                         HANDLE section, DWORD offset);
__declspec(dllimport) DWORD __stdcall GetGlyphOutlineW(HDC dc, UINT code, UINT format, GLYPHMETRICS *metrics,
                                                       DWORD size, void *buffer, const DWORD *mat2);
__declspec(dllimport) HANDLE __stdcall CreateRectRgn(int left, int top, int right, int bottom);
__declspec(dllimport) int __stdcall CombineRgn(HANDLE target, HANDLE first, HANDLE second, int mode);
__declspec(dllimport) int __stdcall OffsetRgn(HANDLE region, int x, int y);
__declspec(dllimport) int __stdcall GetRgnBox(HANDLE region, RECT *box);
__declspec(dllimport) BOOL __stdcall SetViewportOrgEx(HDC dc, int x, int y, void *old);
__declspec(dllimport) BOOL __stdcall SetWindowOrgEx(HDC dc, int x, int y, void *old);
__declspec(dllimport) int __stdcall IntersectClipRect(HDC dc, int left, int top, int right, int bottom);
__declspec(dllimport) int __stdcall SelectClipRgn(HDC dc, void *region);
__declspec(dllimport) HGDIOBJ __stdcall SelectObject(HDC dc, HGDIOBJ object);
__declspec(dllimport) COLORREF __stdcall SetBkColor(HDC dc, COLORREF color);
__declspec(dllimport) int __stdcall SetBkMode(HDC dc, int mode);
__declspec(dllimport) COLORREF __stdcall SetTextColor(HDC dc, COLORREF color);
__declspec(dllimport) BOOL __stdcall TextOutW(HDC dc, int x, int y, const WCHAR *string, int count);

static const WCHAR CLASS_NAME[] = L"MinoText";
static int painted;

void *memset(void *destination, int value, unsigned int count)
{
    unsigned char *bytes = destination;
    while (count--)
        *bytes++ = (unsigned char)value;
    return destination;
}

void *memcpy(void *destination, const void *source, unsigned int count)
{
    unsigned char *to = destination;
    const unsigned char *from = source;
    while (count--)
        *to++ = *from++;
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
    DbgPrint("[text] on WinSta0\\Default\n");
    return 1;
}

/* Tahoma Bold of the caption's size. */
static HFONT bold_font(void)
{
    return CreateFontW(-11, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Tahoma");
}

/* DrawTextW: words wrapped in a rectangle of 100 x 40 pixels from 10, 100
   (navy, transparent), a line centred in a rectangle from 150, 100 to
   250, 140, the rectangle a text needs (DT_CALCRECT), a line cut to a
   rectangle from 260, 100 to 300, 113; then "After" at 10, 150, which shows
   only if DrawTextW gave the DC its clip region back. */
static void draw_text(HDC dc)
{
    RECT wrapped = {10, 100, 110, 140};
    RECT centred = {150, 100, 250, 140};
    RECT needed = {0, 0, 0, 0};
    RECT cut = {260, 100, 300, 113};
    int height;

    height = DrawTextW(dc, L"Words wrapped on more lines", -1, &wrapped, DT_WORDBREAK | DT_NOPREFIX);
    DbgPrint("[text] DrawTextW, wrapped: %d\n", height);
    height = DrawTextW(dc, L"Centred", -1, &centred, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    DbgPrint("[text] DrawTextW, centred: %d\n", height);
    height = DrawTextW(dc, L"Words wrapped on more lines", -1, &needed, DT_CALCRECT | DT_NOPREFIX);
    DbgPrint("[text] DrawTextW(DT_CALCRECT): %d, %ld x %ld\n", height, needed.right, needed.bottom);
    height = DrawTextW(dc, L"Clipped text", -1, &cut, DT_SINGLELINE | DT_NOPREFIX);
    DbgPrint("[text] DrawTextW, cut: %d; TextOutW after it: %d\n", height, TextOutW(dc, 10, 150, L"After", 5));
}

/* IntersectClipRect alone, twice: the second rectangle crosses the clip
   region the first one made, which (seen by GetClipBox) is then from 100, 150
   to 140, 163 and cuts at 140 a text that TextOutW does not clip;
   SelectClipRgn(NULL) takes it back. */
static void clip_rect(HDC dc)
{
    RECT box;
    int first = IntersectClipRect(dc, 100, 140, 300, 163);
    int kind = IntersectClipRect(dc, 50, 150, 140, 170);

    GetClipBox(dc, &box);
    DbgPrint("[text] IntersectClipRect: %d, %d, box %ld %ld %ld %ld; TextOutW: %d\n", first, kind, box.left, box.top,
             box.right, box.bottom, TextOutW(dc, 100, 150, L"Clipped text", 12));
    kind = SelectClipRgn(dc, 0);
    GetClipBox(dc, &box);
    DbgPrint("[text] SelectClipRgn(NULL): %d, box %ld %ld %ld %ld\n", kind, box.left, box.top, box.right, box.bottom);
}

/* The outline metrics of the font chosen in the DC: as tall as
   GetTextMetricsW says. */
static void outline_metrics(HDC dc)
{
    static OUTLINETEXTMETRICW outline;
    TEXTMETRICW metrics;
    UINT size;

    memset(&metrics, 0, sizeof metrics);
    GetTextMetricsW(dc, &metrics);
    size = GetOutlineTextMetricsW(dc, sizeof outline, &outline);
    DbgPrint("[text] GetOutlineTextMetricsW(the bold font): %s, height %ld and %ld, em square %u\n",
             size ? "done" : "failed", outline.otmTextMetrics.tmHeight, metrics.tmHeight, outline.otmEMSquare);
}

/* The transforms of a DC whose viewport is at 12, 4 and window at 10, 20:
   world to page, world to device, page to device, device to world, and one
   that does not exist; then without room for the matrix. */
static void transforms(HDC dc)
{
    static const DWORD SPACES[] = {0x203, 0x204, 0x304, 0x402, 0x302};
    DWORD xform[6];
    BOOL got;
    UINT i;

    SetViewportOrgEx(dc, 12, 4, 0);
    SetWindowOrgEx(dc, 10, 20, 0);
    for (i = 0; i < sizeof SPACES / sizeof SPACES[0]; i++) {
        memset(xform, 0, sizeof xform);
        got = GetTransform(dc, SPACES[i], xform);
        DbgPrint("[text] GetTransform(%lx): %d, %08lx %08lx %08lx %08lx, %08lx %08lx\n", SPACES[i], got, xform[0],
                 xform[1], xform[2], xform[3], xform[4], xform[5]);
    }
    got = GetTransform(dc, 0x402, 0);
    DbgPrint("[text] GetTransform(402) to NULL: %d, error %lu\n", got, GetLastError());
    SetViewportOrgEx(dc, 0, 0, 0);
    SetWindowOrgEx(dc, 0, 0, 0);
}

/* The bits of the XFORM floats 1, 0, 2. */
static const DWORD IDENTITY[6] = {0x3f800000, 0, 0, 0x3f800000, 0, 0};
static const DWORD TWICE[6] = {0x40000000, 0, 0, 0x40000000, 0, 0};

/* The world transform of a DC: only one in GM_ADVANCED (gdi32), the identity
   taken, a scale refused, which changes nothing. */
static void world_transform(HDC dc)
{
    DWORD xform[6];
    BOOL early = SetWorldTransform(dc, IDENTITY);
    int mode = SetGraphicsMode(dc, GM_ADVANCED);
    BOOL identity = SetWorldTransform(dc, IDENTITY);
    BOOL twice = SetWorldTransform(dc, TWICE);
    BOOL nothing = ModifyWorldTransform(dc, 0, MWT_SET);
    BOOL reset = ModifyWorldTransform(dc, 0, MWT_IDENTITY);
    BOOL got;

    memset(xform, 0xFF, sizeof xform);
    got = GetWorldTransform(dc, xform);
    DbgPrint("[text] SetWorldTransform: %d before GM_ADVANCED (%d), identity %d, twice %d, NULL %d, reset %d\n", early,
             mode, identity, twice, nothing, reset);
    DbgPrint("[text] GetWorldTransform: %d, %08lx %08lx %08lx %08lx, %08lx %08lx\n", got, xform[0], xform[1], xform[2],
             xform[3], xform[4], xform[5]);
    SetGraphicsMode(dc, GM_COMPATIBLE);
}

/* The bits of the XFORM floats 1, 2 and 9. */
static const DWORD BY_2_9[6] = {0x3f800000, 0, 0, 0x3f800000, 0x40000000, 0x41100000};
static const DWORD BY_1_1[6] = {0x3f800000, 0, 0, 0x3f800000, 0x3f800000, 0x3f800000};

/* Where the point 0, 0 of `dc` falls, and which one falls at 0, 0. */
static void print_world(const char *when, HDC dc)
{
    POINT device = {0, 0}, logical = {0, 0};

    LPtoDP(dc, &device, 1);
    DPtoLP(dc, &logical, 1);
    DbgPrint("[text] the world %s: 0 0 at %ld %ld, %ld %ld at 0 0\n", when, device.x, device.y, logical.x, logical.y);
}

/* An x as Skia draws each glyph of Firefox 52 (HDCOffscreen::draw): alone, at
   0, 0 on the baseline, in a bitmap that holds it with 2 pixels around, where a
   translation of the world puts it. Skia does not look at what
   SetWorldTransform returned: refused, the glyph was cut to its feet. */
static void draw_like_skia(void)
{
    enum { WIDTH = 10, HEIGHT = 11 };
    HDC dc = CreateCompatibleDC(0);
    BITMAPINFOHEADER info;
    DWORD *bits = 0;
    HGDIOBJ bitmap, old_bitmap, old_font;
    RECT ink = {WIDTH, HEIGHT, 0, 0};
    WCHAR glyph = 0;
    BOOL moved, drawn, twice;
    int x, y, saved;

    memset(&info, 0, sizeof info);
    info.biSize = sizeof info;
    info.biWidth = WIDTH;
    info.biHeight = HEIGHT;
    info.biPlanes = 1;
    info.biBitCount = 32;
    bitmap = CreateDIBSection(dc, &info, 0, (void **)&bits, 0, 0);
    if (!bitmap || !bits) {
        DbgPrint("[text] like Skia: no bitmap (%lu)\n", GetLastError());
        return;
    }
    old_bitmap = SelectObject(dc, bitmap);
    SetGraphicsMode(dc, GM_ADVANCED);
    SetBkMode(dc, TRANSPARENT);
    SetTextAlign(dc, TA_BASELINE);
    old_font = SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    SetTextColor(dc, RGB(255, 255, 255));
    GetGlyphIndicesW(dc, L"x", 1, &glyph, 0);
    moved = SetWorldTransform(dc, BY_2_9);
    drawn = ExtTextOutW(dc, 0, 0, ETO_GLYPH_INDEX, 0, &glyph, 1, 0);
    GdiFlush();
    for (y = 0; y < HEIGHT; y++) {
        for (x = 0; x < WIDTH; x++) {
            /* A bitmap from the bottom up. */
            if (!(bits[(HEIGHT - 1 - y) * WIDTH + x] & 0xFFFFFF))
                continue;
            if (x < ink.left)
                ink.left = x;
            if (y < ink.top)
                ink.top = y;
            if (x >= ink.right)
                ink.right = x + 1;
            if (y >= ink.bottom)
                ink.bottom = y + 1;
        }
    }
    DbgPrint("[text] like Skia: SetWorldTransform %d, ExtTextOutW %d, ink %ld %ld %ld %ld\n", moved, drawn, ink.left,
             ink.top, ink.right, ink.bottom);

    print_world("moved", dc);
    twice = SetWorldTransform(dc, TWICE);
    print_world(twice ? "scaled" : "whose scale is refused", dc);
    saved = SaveDC(dc);
    ModifyWorldTransform(dc, BY_1_1, MWT_RIGHTMULTIPLY);
    print_world("moved again", dc);
    SetWindowOrgEx(dc, 10, 20, 0);
    print_world("under a window", dc);
    RestoreDC(dc, saved);
    print_world("restored", dc);
    ModifyWorldTransform(dc, 0, MWT_IDENTITY);
    print_world("still again", dc);

    SelectObject(dc, old_font);
    SelectObject(dc, old_bitmap);
    DeleteDC(dc);
    DeleteObject(bitmap);
}

/* The metrics of an x, of a g (which goes below the baseline) and of a space, in
   the font chosen in the DC; its bitmap, not yet drawn, is an error. */
static void glyph_outlines(HDC dc)
{
    static const DWORD MAT2[4] = {0x00010000, 0, 0, 0x00010000};
    static const char CODES[] = "xg ";
    GLYPHMETRICS metrics;
    DWORD got;
    int i;

    for (i = 0; CODES[i]; i++) {
        memset(&metrics, 0x55, sizeof metrics);
        got = GetGlyphOutlineW(dc, CODES[i], GGO_METRICS, &metrics, 0, 0, MAT2);
        DbgPrint("[text] GetGlyphOutlineW(%c): %ld, box %u x %u, origin %ld %ld, cell %d %d\n", CODES[i], got,
                 metrics.gmBlackBoxX, metrics.gmBlackBoxY, metrics.gmptGlyphOrigin.x, metrics.gmptGlyphOrigin.y,
                 metrics.gmCellIncX, metrics.gmCellIncY);
    }
    got = GetGlyphOutlineW(dc, 'x', GGO_BITMAP, &metrics, 0, 0, MAT2);
    DbgPrint("[text] GetGlyphOutlineW(x) as a bitmap: %ld\n", got);
}

/* The widths of the glyphs of "Mino", by their indices, then of the one of M
   alone, as Firefox 52 asks each (gfxGDIFont::GetGlyphWidth): without them, it
   drew all the letters of a word at the same place. */
static void glyph_widths(HDC dc)
{
    WCHAR glyphs[4] = {0, 0, 0, 0};
    int widths[4] = {-1, -1, -1, -1}, alone = -1;
    BOOL got, one;

    GetGlyphIndicesW(dc, L"Mino", 4, glyphs, 0);
    got = GetCharWidthI(dc, 0, 4, glyphs, widths);
    one = GetCharWidthI(dc, glyphs[0], 1, 0, &alone);
    DbgPrint("[text] GetCharWidthI(Mino): %d, %d %d %d %d; M alone: %d, %d\n", got, widths[0], widths[1], widths[2],
             widths[3], one, alone);
}

/* A region of 40 x 30 without its corner of 10 x 10, moved by -8, -28; then too
   far, which leaves it where it was. */
static void offset_region(void)
{
    HANDLE region = CreateRectRgn(0, 0, 40, 30);
    HANDLE corner = CreateRectRgn(0, 0, 10, 10);
    RECT box = {0, 0, 0, 0};
    int kind, far_away, hole;

    CombineRgn(region, region, corner, RGN_DIFF);
    kind = OffsetRgn(region, -8, -28);
    far_away = OffsetRgn(region, 0x07FFFFFF, 0);
    GetRgnBox(region, &box);
    /* The corner, moved as well (a rectangle: by gdi32 alone): not in it. */
    OffsetRgn(corner, -8, -28);
    hole = CombineRgn(corner, corner, region, RGN_AND);
    DbgPrint("[text] OffsetRgn: %d, too far %d, box %ld %ld %ld %ld, its corner %d\n", kind, far_away, box.left,
             box.top, box.right, box.bottom, hole);
    DeleteObject(corner);
    DeleteObject(region);
}

/* What the window paints: "Mino" in navy on its white background
   (transparent), "Opaque" on yellow cut to its rectangle, "Bold" in Tahoma
   Bold. */
static void draw_texts(HDC dc)
{
    RECT rect = {10, 40, 60, 60};
    HFONT bold;
    HGDIOBJ old;

    old = SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    SetTextColor(dc, RGB(0, 0, 128));
    SetBkMode(dc, TRANSPARENT);
    DbgPrint("[text] TextOutW: %d\n", TextOutW(dc, 10, 10, L"Mino", 4));
    SetBkMode(dc, OPAQUE);
    SetBkColor(dc, RGB(255, 255, 0));
    DbgPrint("[text] ExtTextOutW, opaque and clipped: %d\n",
             ExtTextOutW(dc, 12, 42, ETO_OPAQUE | ETO_CLIPPED, &rect, L"Opaque text", 11, 0));
    bold = bold_font();
    SelectObject(dc, bold);
    SetBkMode(dc, TRANSPARENT);
    DbgPrint("[text] TextOutW, bold: %d\n", TextOutW(dc, 10, 70, L"Bold", 4));
    SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    draw_text(dc);
    clip_rect(dc);
    SelectObject(dc, old);
    DeleteObject(bold);
    GdiFlush();
}

static LRESULT __stdcall text_procedure(HWND window, UINT message, WPARAM w, LPARAM l)
{
    PAINTSTRUCT paint;

    if (message == WM_PAINT) {
        HDC dc = BeginPaint(window, &paint);
        draw_texts(dc);
        EndPaint(window, &paint);
        painted = 1;
        return 0;
    }
    return DefWindowProcW(window, message, w, l);
}

/* The stock fonts: fonts, public, the DC's default the system font. */
static void check_stock_fonts(void)
{
    HGDIOBJ gui = GetStockObject(DEFAULT_GUI_FONT);
    HGDIOBJ system = GetStockObject(SYSTEM_FONT);

    DbgPrint("[text] GetStockObject: DEFAULT_GUI_FONT %s (type %lu), SYSTEM_FONT %s (type %lu)\n",
             gui ? "a font" : "none", GetObjectType(gui), system ? "a font" : "none", GetObjectType(system));
}

/* GetObjectW of a font: its LOGFONTW, as it was created (user32 makes a font
   from it to draw a button's text). `face` gets its name in ASCII. */
static int font_object(HGDIOBJ font, LOGFONTW *logfont, char *face, int room)
{
    int got, i;

    memset(logfont, 0, sizeof *logfont);
    got = GetObjectW(font, sizeof *logfont, logfont);
    for (i = 0; i < room - 1 && logfont->lfFaceName[i]; i++)
        face[i] = (char)logfont->lfFaceName[i];
    face[i] = 0;
    return got;
}

static void check_font_objects(HFONT bold)
{
    LOGFONTW logfont;
    char face[32];
    int got;

    got = font_object(bold, &logfont, face, sizeof face);
    DbgPrint("[text] GetObjectW(the bold font): %d, height %ld, weight %ld, %s\n", got, logfont.lfHeight,
             logfont.lfWeight, face);
    got = font_object(GetStockObject(DEFAULT_GUI_FONT), &logfont, face, sizeof face);
    DbgPrint("[text] GetObjectW(DEFAULT_GUI_FONT): %d, height %ld, %s\n", got, logfont.lfHeight, face);
}

/* The metrics and extents of the default GUI font (MS Shell Dlg, -11: Tahoma)
   and of a bold font. */
static void check_metrics(HWND window)
{
    TEXTMETRICW metrics;
    SIZE size, bold_size;
    HDC dc = GetDC(window);
    HGDIOBJ old;
    HFONT bold;

    old = SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    DbgPrint("[text] SelectObject: the old font is %s\n",
             old == GetStockObject(SYSTEM_FONT) ? "the system font" : "WRONG");
    memset(&metrics, 0, sizeof metrics);
    if (GetTextMetricsW(dc, &metrics))
        DbgPrint("[text] GetTextMetricsW: height %ld, ascent %ld, descent %ld, internal %ld, external %ld, "
                 "average %ld, maximum %ld, weight %ld, chars %04x-%04x, pitch %02x, charset %u\n",
                 metrics.tmHeight, metrics.tmAscent, metrics.tmDescent, metrics.tmInternalLeading,
                 metrics.tmExternalLeading, metrics.tmAveCharWidth, metrics.tmMaxCharWidth, metrics.tmWeight,
                 metrics.tmFirstChar, metrics.tmLastChar, metrics.tmPitchAndFamily, metrics.tmCharSet);
    else
        DbgPrint("[text] GetTextMetricsW failed (%lu)\n", GetLastError());
    memset(&size, 0, sizeof size);
    GetTextExtentPoint32W(dc, L"Mino", 4, &size);
    bold = bold_font();
    DbgPrint("[text] CreateFontW: %s (type %lu)\n", bold ? "a font" : "none", GetObjectType(bold));
    check_font_objects(bold);
    SelectObject(dc, bold);
    memset(&bold_size, 0, sizeof bold_size);
    GetTextExtentPoint32W(dc, L"Mino", 4, &bold_size);
    DbgPrint("[text] GetTextExtentPoint32W(Mino): %ld x %ld, bold %ld x %ld\n", size.cx, size.cy, bold_size.cx,
             bold_size.cy);
    outline_metrics(dc);
    transforms(dc);
    SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
    world_transform(dc);
    glyph_outlines(dc);
    glyph_widths(dc);
    draw_like_skia();
    offset_region();
    {
        int fit = -1, dx[4] = {0, 0, 0, 0};
        BOOL got = GetTextExtentExPointW(dc, L"Mino", 4, 12, &fit, dx, &size);
        DbgPrint("[text] GetTextExtentExPointW(Mino, 12): %d, fit %d, dx %d %d %d %d, %ld x %ld\n", got, fit, dx[0],
                 dx[1], dx[2], dx[3], size.cx, size.cy);
    }
    SelectObject(dc, old);
    DeleteObject(bold);
    ReleaseDC(window, dc);
}

DWORD __stdcall GuiStartup(void)
{
    WNDCLASSEXW class_info;
    HINSTANCE instance = GetModuleHandleW(0);
    HWND window;
    MSG message;
    int round;

    if (!take_a_desktop())
        ExitProcess(1);
    check_stock_fonts();
    memset(&class_info, 0, sizeof class_info);
    class_info.cbSize = sizeof class_info;
    class_info.lpfnWndProc = text_procedure;
    class_info.hInstance = instance;
    class_info.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    class_info.lpszClassName = CLASS_NAME;
    if (!RegisterClassExW(&class_info))
        ExitProcess(2);
    window = CreateWindowExW(0, CLASS_NAME, L"Text", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE, 300, 200,
                             360, 200, 0, 0, instance, 0);
    if (!window)
        ExitProcess(3);
    for (round = 0; round < 100 && !painted; round++)
        while (PeekMessageW(&message, 0, 0, 0, PM_REMOVE))
            DispatchMessageW(&message);
    DbgPrint("[text] painted: %s\n", painted ? "yes" : "no");
    check_metrics(window);

    DbgPrint("[text] done\n");
    /* Its windows go with the process: the scenario captures the screen
     * meanwhile. */
    Sleep(5000);
    ExitProcess(EXIT_STATUS);
    return 0;
}

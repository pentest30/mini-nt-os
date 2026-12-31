/* Polygons, ellipses, curves and regions of many pieces given to GDI: a
   Win32 program (subsystem WINDOWS), compiled with MinGW and linked to
   ReactOS's kernel32, user32 and gdi32, which the scenario `polygon-big`
   puts on the boot disk in the place of winlogon.exe, on a machine of 256
   MiB.

   A filled shape and a region are lists of rectangles, 16 bytes each, and a
   program chooses how many: a tooth that leans has a new rectangle on each
   row (upright teeth do not: the rows that look alike are one rectangle).
   win32k kept the whole list, and a kernel allocation that fails stops the
   system: each step but the first did, alone. Each call now works by pieces,
   or fails:
   1. CreatePolygonRgn of one leaning bar, 65534 rows high: a region of 65534
      rectangles, the most that a region of one piece a row has, still made;
   2. CreatePolygonRgn of 512 leaning teeth (32 million rectangles): refused;
   3. Polygon of 64 teeth in zigzag in a DIB section of 1 bit, 1024 x 65536
      (8 MiB; 4 million rectangles): painted, each pixel counted;
   4. Ellipse in a DIB section of 1 bit, 32 x 1100000 (4 MiB; 3 million
      rectangles): painted;
   5. CombineRgn of 4096 rows and 4096 columns, two regions of 64 KiB, whose
      common part has 16 million rectangles: refused, in each mode;
   6. GetRegionData of 3000 columns, each a row shorter than the one before
      it: refused, 4 million rectangles once in bands;
   7. PolyBezier of 17000 long curves (4 million segments): drawn;
   8. ExtSelectClipRgn of the rows on the columns: refused, the clipping
      region left as it was;
   9. regions of 65534 rectangles until the memory is short: the last one
      refused, and the others deleted, one more made;
   10. the same with SaveDC, which keeps the clipping region each time;
   11. with CombineRgn, RGN_COPY, into small regions;
   12. with SelectClipRgn in many device contexts;
   13. with GetClipRgn into small regions;
   14. 70 such regions given to windows by SetWindowRgn, which keeps two
       copies of each: one refused;
   15. two small regions, of 256 rows and of 256 columns, whose common part
       has 65536 rectangles, by ExtSelectClipRgn in many device contexts.
   After each step a small bitmap is drawn on and read back: the system
   still works. Each step goes to the debug port (DbgPrint), first when it
   starts ("..."): the last such line names the call that stopped the
   system. The program ends with 0.

   Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
   -nostdlib, entry point GuiStartup. */
#include "app_probe.h"

#define TAG "[bigpoly] "
/* The last coordinate that a region of polygons keeps. */
#define EDGE 32767

static HDC screen, memory, other;

static void *pages(DWORD size)
{
    void *block = VirtualAlloc(0, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    app_check(block != 0, "VirtualAlloc");
    return block;
}

/* The system still draws and reads: a bitmap of 2 x 2, painted green. */
static int alive(void)
{
    HBITMAP small = CreateCompatibleBitmap(screen, 2, 2);
    HGDIOBJ old = SelectObject(other, small);
    HBRUSH green = CreateSolidBrush(RGB(0, 255, 0));
    HGDIOBJ brush = SelectObject(other, green);
    PatBlt(other, 0, 0, 2, 2, PATCOPY);
    COLORREF seen = GetPixel(other, 1, 1);
    SelectObject(other, brush);
    SelectObject(other, old);
    DeleteObject(green);
    DeleteObject(small);
    return seen == RGB(0, 255, 0);
}

/* A DIB section of 1 bit from the top line down, black, chosen in `memory`. */
static HBITMAP mono(int width, int height, DWORD **bits)
{
    struct { BITMAPINFOHEADER header; RGBQUAD colors[2]; } bmi = {{0}, {{0, 0, 0, 0}, {0xFF, 0xFF, 0xFF, 0}}};
    bmi.header.biSize = sizeof(bmi.header);
    bmi.header.biWidth = width;
    bmi.header.biHeight = -height;
    bmi.header.biPlanes = 1;
    bmi.header.biBitCount = 1;
    HBITMAP bitmap = CreateDIBSection(screen, (BITMAPINFO *)&bmi, DIB_RGB_COLORS, (void **)bits, 0, 0);
    app_check(bitmap != 0 && *bits != 0, "CreateDIBSection");
    SelectObject(memory, bitmap);
    return bitmap;
}

static DWORD white(const DWORD *bits, DWORD words)
{
    DWORD count = 0;
    for (DWORD i = 0; i < words; ++i)
        for (DWORD word = bits[i]; word != 0; word &= word - 1) ++count;
    return count;
}

/* `teeth` bars of 2 pixels, 4 apart, in one polygon, from one side of a
   region to the other: they move by nearly a pixel a row. */
static HRGN leaning(int teeth, DWORD *error)
{
    POINT *points = pages(teeth * 4 * sizeof(POINT)), *next = points;
    int across = 2 * EDGE - 4 * teeth;
    for (int i = 0; i < teeth; ++i) {
        int left = -EDGE + 4 * i;
        *next++ = (POINT){left, -EDGE};
        *next++ = (POINT){left + across, EDGE};
        *next++ = (POINT){left + across + 2, EDGE};
        *next++ = (POINT){left + 2, -EDGE};
    }
    SetLastError(0);
    HRGN region = CreatePolygonRgn(points, teeth * 4, ALTERNATE);
    *error = GetLastError();
    VirtualFree(points, 0, MEM_RELEASE);
    return region;
}

/* 1. */
static void one_bar(void)
{
    DWORD error;
    RECT box = {0};
    DbgPrint(TAG "step 1: CreatePolygonRgn of a bar of 65534 rows...\n");
    HRGN region = leaning(1, &error);
    int kind = GetRgnBox(region, &box);
    DbgPrint(TAG "step 1: CreatePolygonRgn %d: complexity %d, box %ld,%ld,%ld,%ld, %lu bytes; alive %d\n",
             region != 0, kind, box.left, box.top, box.right, box.bottom, GetRegionData(region, 0, 0), alive());
    DeleteObject(region);
}

/* 2. */
static void many_teeth(void)
{
    DWORD error;
    DbgPrint(TAG "step 2: CreatePolygonRgn of 512 teeth...\n");
    HRGN region = leaning(512, &error);
    DbgPrint(TAG "step 2: CreatePolygonRgn %d (error %lu); alive %d\n", region != 0, error, alive());
    DeleteObject(region);
}

/* 3. Each tooth goes 512 pixels right in 512 rows, then back, 64 times. */
static void zigzag(void)
{
    enum { WIDTH = 1024, HEIGHT = 65536, TEETH = 64, TURN = 512, TURNS = HEIGHT / TURN };
    DWORD *bits;
    HBITMAP bitmap = mono(WIDTH, HEIGHT, &bits);
    int count = TEETH * 2 * (TURNS + 1);
    POINT *points = pages(count * sizeof(POINT)), *next = points;
    for (int i = 0; i < TEETH; ++i) {
        for (int k = 0; k <= TURNS; ++k) *next++ = (POINT){4 * i + k % 2 * TURN, k * TURN};
        for (int k = TURNS; k >= 0; --k) *next++ = (POINT){4 * i + 2 + k % 2 * TURN, k * TURN};
    }
    SelectObject(memory, GetStockObject(WHITE_BRUSH));
    SelectObject(memory, GetStockObject(NULL_PEN));
    DbgPrint(TAG "step 3: Polygon of 64 teeth...\n");
    DWORD start = GetTickCount();
    BOOL painted = Polygon(memory, points, count);
    GdiFlush();
    DWORD took = GetTickCount() - start;
    const BYTE *second = (const BYTE *)bits + 1 * WIDTH / 8;
    DbgPrint(TAG "step 3: Polygon %d: %lu white pixels, row 1: %02x %02x; alive %d\n", painted,
             white(bits, WIDTH / 32 * HEIGHT), second[0], second[31], alive());
    DbgPrint(TAG "step 3 took %lu ms\n", took);
    VirtualFree(points, 0, MEM_RELEASE);
    DeleteObject(bitmap);
}

/* 4. Pi / 4 of the rectangle that holds it: 785 pixels in 1000. */
static void tall_ellipse(void)
{
    enum { HEIGHT = 1100000 };
    DWORD *bits;
    HBITMAP bitmap = mono(32, HEIGHT, &bits);
    SelectObject(memory, GetStockObject(WHITE_BRUSH));
    SelectObject(memory, GetStockObject(WHITE_PEN));
    DbgPrint(TAG "step 4: Ellipse of 1100000 rows...\n");
    DWORD start = GetTickCount();
    BOOL painted = Ellipse(memory, 0, 0, 32, HEIGHT);
    GdiFlush();
    DWORD took = GetTickCount() - start;
    DbgPrint(TAG "step 4: Ellipse %d: %lu pixels in 1000, middle %08lx, ends %d %d; alive %d\n", painted,
             white(bits, HEIGHT) / (32 * HEIGHT / 1000), bits[HEIGHT / 2], bits[0] != 0, bits[HEIGHT - 1] != 0,
             alive());
    DbgPrint(TAG "step 4 took %lu ms\n", took);
    DeleteObject(bitmap);
}

/* `count` rectangles given by `place`, as a region. */
static HRGN region_of(int count, void (*place)(RECT *, int))
{
    DWORD size = sizeof(RGNDATAHEADER) + count * sizeof(RECT);
    RGNDATA *data = pages(size);
    data->rdh = (RGNDATAHEADER){sizeof(RGNDATAHEADER), RDH_RECTANGLES, count, count * sizeof(RECT), {0, 0, 0, 0}};
    for (int i = 0; i < count; ++i) place((RECT *)data->Buffer + i, i);
    HRGN region = ExtCreateRegion(0, size, data);
    app_check(region != 0, "ExtCreateRegion");
    VirtualFree(data, 0, MEM_RELEASE);
    return region;
}

static void row(RECT *rect, int i) { *rect = (RECT){0, 2 * i, 8192, 2 * i + 1}; }
static void column(RECT *rect, int i) { *rect = (RECT){2 * i, 0, 2 * i + 1, 8192}; }

/* 5. */
static void combined(void)
{
    static const int modes[] = {RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF};
    HRGN rows = region_of(4096, row), columns = region_of(4096, column), both = CreateRectRgn(0, 0, 1, 1);
    int done[4];
    DWORD error[4];
    for (int i = 0; i < 4; ++i) {
        DbgPrint(TAG "step 5: CombineRgn of 4096 rows and 4096 columns, mode %d...\n", modes[i]);
        DWORD start = GetTickCount();
        SetLastError(0);
        done[i] = CombineRgn(both, rows, columns, modes[i]);
        error[i] = GetLastError();
        DbgPrint(TAG "step 5 mode %d took %lu ms\n", modes[i], GetTickCount() - start);
    }
    RECT box = {0};
    int kind = GetRgnBox(both, &box);
    DbgPrint(TAG "step 5: CombineRgn %d %d %d %d (errors %lu %lu %lu %lu); the region still %d: %ld,%ld; alive %d\n",
             done[0], done[1], done[2], done[3], error[0], error[1], error[2], error[3], kind, box.right, box.bottom,
             alive());
    DeleteObject(both);
    DeleteObject(rows);
    DeleteObject(columns);
}

/* 6. The columns are 3000 rectangles; in bands, one more on each row. */
#define STAIRS 3000
static void step_of_stairs(RECT *rect, int i) { *rect = (RECT){2 * i, i, 2 * i + 1, STAIRS}; }

static void stairs(void)
{
    HRGN region = region_of(STAIRS, step_of_stairs);
    DbgPrint(TAG "step 6: GetRegionData of stairs...\n");
    SetLastError(0);
    DWORD size = GetRegionData(region, 0, 0), error = GetLastError();
    RECT box = {0};
    int kind = GetRgnBox(region, &box);
    DbgPrint(TAG "step 6: GetRegionData %lu (error %lu), complexity %d, box %ld,%ld; alive %d\n", size, error, kind,
             box.right, box.bottom, alive());
    DeleteObject(region);
}

/* 7. Each curve from one side to the other, on the line 1, but the last,
   which ends in (20, 8). */
static void curves(void)
{
    enum { CURVES = 17000, POINTS = 3 * CURVES + 1 };
    HBITMAP bitmap = CreateCompatibleBitmap(screen, 32, 32);
    POINT *points = pages(POINTS * sizeof(POINT));
    for (int i = 0; i < POINTS; ++i) points[i] = (POINT){(i + 2) / 3 % 2 * 1100, 1};
    points[POINTS - 1] = (POINT){20, 8};
    SelectObject(memory, bitmap);
    PatBlt(memory, 0, 0, 32, 32, BLACKNESS);
    SelectObject(memory, GetStockObject(WHITE_PEN));
    DbgPrint(TAG "step 7: PolyBezier of 17000 curves...\n");
    DWORD start = GetTickCount();
    BOOL drawn = PolyBezier(memory, points, POINTS);
    GdiFlush();
    DWORD took = GetTickCount() - start;
    DbgPrint(TAG "step 7: PolyBezier %d: %06lx %06lx, beside %06lx; alive %d\n", drawn, GetPixel(memory, 3, 1),
             GetPixel(memory, 31, 1), GetPixel(memory, 3, 20), alive());
    DbgPrint(TAG "step 7 took %lu ms\n", took);
    VirtualFree(points, 0, MEM_RELEASE);
    DeleteObject(bitmap);
}

/* 8. */
static void clipped(void)
{
    HBITMAP bitmap = CreateCompatibleBitmap(screen, 32, 32);
    HRGN rows = region_of(4096, row), columns = region_of(4096, column);
    SelectObject(memory, bitmap);
    PatBlt(memory, 0, 0, 32, 32, BLACKNESS);
    int first = SelectClipRgn(memory, columns);
    DbgPrint(TAG "step 8: ExtSelectClipRgn of 4096 rows on 4096 columns...\n");
    int second = ExtSelectClipRgn(memory, rows, RGN_AND);
    DbgPrint(TAG "step 8: ExtSelectClipRgn, RGN_DIFF...\n");
    int third = ExtSelectClipRgn(memory, rows, RGN_DIFF);
    PatBlt(memory, 0, 0, 32, 32, WHITENESS);
    SelectClipRgn(memory, 0);
    DbgPrint(TAG "step 8: SelectClipRgn %d, then %d %d; painted %06lx %06lx %06lx; alive %d\n", first, second, third,
             GetPixel(memory, 2, 2), GetPixel(memory, 2, 3), GetPixel(memory, 3, 2), alive());
    DeleteObject(rows);
    DeleteObject(columns);
    DeleteObject(bitmap);
}

/* 9. Regions of 1 MiB each: more than the machine's 256 MiB. */
static void until_it_is_short(void)
{
    static HRGN regions[256];
    int count = 0;
    DWORD error = 0;
    DbgPrint(TAG "step 9: regions of 1 MiB until the memory is short...\n");
    DWORD start = GetTickCount();
    while (count < 256 && (regions[count] = leaning(1, &error)) != 0) ++count;
    DbgPrint(TAG "step 9: %d made in %lu ms\n", count, GetTickCount() - start);
    int still = alive();
    DWORD ignored;
    for (int i = 0; i < count; ++i) DeleteObject(regions[i]);
    HRGN again = leaning(1, &ignored);
    DbgPrint(TAG "step 9: one refused %d (error %lu), alive %d; the others deleted, another %d; alive %d\n",
             count < 256, error, still, again != 0, alive());
    DeleteObject(again);
}

/* 10. The clipping region of 1 MiB saved with the rest of the DC. */
static void saved(void)
{
    DWORD error;
    HRGN region = leaning(1, &error);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, 32, 32);
    SelectObject(memory, bitmap);
    SelectClipRgn(memory, region);
    DbgPrint(TAG "step 10: SaveDC until the memory is short...\n");
    int count = 0;
    SetLastError(0);
    while (count < 256 && SaveDC(memory) != 0) ++count;
    error = GetLastError();
    int still = alive(), restored = count != 0 && RestoreDC(memory, 1);
    SelectClipRgn(memory, 0);
    DbgPrint(TAG "step 10: %d saved\n", count);
    DbgPrint(TAG "step 10: one SaveDC refused %d (error %lu), alive %d; restored %d; alive %d\n", count < 256, error,
             still, restored, alive());
    DeleteObject(region);
    DeleteObject(bitmap);
}

/* 11. A small region made, then given the 65534 rectangles of another. */
static void copied(void)
{
    static HRGN regions[256];
    DWORD error;
    HRGN region = leaning(1, &error);
    int count = 0;
    DbgPrint(TAG "step 11: CombineRgn, RGN_COPY, until the memory is short...\n");
    SetLastError(0);
    while (count < 256 && (regions[count] = CreateRectRgn(0, 0, 1, 1)) != 0) {
        ++count;
        if (CombineRgn(regions[count - 1], region, 0, RGN_COPY) == ERROR) break;
    }
    error = GetLastError();
    int still = alive();
    for (int i = 0; i < count; ++i) DeleteObject(regions[i]);
    DbgPrint(TAG "step 11: %d copied\n", count);
    DbgPrint(TAG "step 11: one refused %d (error %lu), alive %d; the others deleted, alive %d\n", count < 256, error,
             still, alive());
    DeleteObject(region);
}

/* 12. The clipping region of many device contexts. */
static void many_clips(void)
{
    static HDC dcs[256];
    DWORD error;
    HRGN region = leaning(1, &error);
    int count = 0;
    DbgPrint(TAG "step 12: SelectClipRgn in many device contexts...\n");
    SetLastError(0);
    while (count < 256 && (dcs[count] = CreateCompatibleDC(0)) != 0) {
        ++count;
        if (SelectClipRgn(dcs[count - 1], region) == ERROR) break;
    }
    error = GetLastError();
    int still = alive();
    for (int i = 0; i < count; ++i) DeleteDC(dcs[i]);
    DbgPrint(TAG "step 12: %d clipped\n", count);
    DbgPrint(TAG "step 12: one refused %d (error %lu), alive %d; the others deleted, alive %d\n", count < 256, error,
             still, alive());
    DeleteObject(region);
}

/* 13. */
static void clips_read(void)
{
    static HRGN regions[256];
    DWORD error;
    HRGN region = leaning(1, &error);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, 32, 32);
    SelectObject(memory, bitmap);
    SelectClipRgn(memory, region);
    int count = 0, read = 1;
    DbgPrint(TAG "step 13: GetClipRgn until the memory is short...\n");
    SetLastError(0);
    while (count < 256 && (regions[count] = CreateRectRgn(0, 0, 1, 1)) != 0) {
        ++count;
        if ((read = GetClipRgn(memory, regions[count - 1])) != 1) break;
    }
    error = GetLastError();
    int still = alive();
    for (int i = 0; i < count; ++i) DeleteObject(regions[i]);
    SelectClipRgn(memory, 0);
    DbgPrint(TAG "step 13: %d read\n", count);
    DbgPrint(TAG "step 13: one refused %d (%d, error %lu), alive %d; the others deleted, alive %d\n", count < 256,
             read, error, still, alive());
    DeleteObject(region);
    DeleteObject(bitmap);
}

/* 14. The windows are never shown. */
static void shaped_windows(void)
{
    enum { WINDOWS = 70 };
    static HWND windows[WINDOWS];
    static HRGN regions[WINDOWS];
    DWORD error;
    int made = 0, shaped = 0;
    for (int i = 0; i < WINDOWS; ++i) {
        windows[i] = CreateWindowExW(0, L"Static", 0, WS_POPUP, 0, 0, 100, 100, 0, 0, 0, 0);
        app_check(windows[i] != 0, "CreateWindowExW");
    }
    while (made < WINDOWS && (regions[made] = leaning(1, &error)) != 0) ++made;
    DbgPrint(TAG "step 14: SetWindowRgn of %d windows...\n", made);
    SetLastError(0);
    while (shaped < made && SetWindowRgn(windows[shaped], regions[shaped], FALSE)) ++shaped;
    error = GetLastError();
    int still = alive();
    for (int i = shaped; i < made; ++i) DeleteObject(regions[i]);
    for (int i = 0; i < WINDOWS; ++i) DestroyWindow(windows[i]);
    DbgPrint(TAG "step 14: %d shaped\n", shaped);
    DbgPrint(TAG "step 14: %d windows, one refused %d (error %lu), alive %d; the windows destroyed, alive %d\n", made,
             shaped < made, error, still, alive());
}

static void short_row(RECT *rect, int i) { *rect = (RECT){0, 2 * i, 512, 2 * i + 1}; }
static void short_column(RECT *rect, int i) { *rect = (RECT){2 * i, 0, 2 * i + 1, 512}; }

/* 15. What the device context keeps is far larger than what it is given. */
static void small_clips(void)
{
    static HDC dcs[256];
    HRGN rows = region_of(256, short_row), columns = region_of(256, short_column);
    int count = 0;
    DbgPrint(TAG "step 15: ExtSelectClipRgn of small regions in many device contexts...\n");
    SetLastError(0);
    while (count < 256 && (dcs[count] = CreateCompatibleDC(0)) != 0) {
        ++count;
        if (SelectClipRgn(dcs[count - 1], columns) == ERROR) break;
        if (ExtSelectClipRgn(dcs[count - 1], rows, RGN_AND) == ERROR) break;
    }
    DWORD error = GetLastError();
    int still = alive();
    for (int i = 0; i < count; ++i) DeleteDC(dcs[i]);
    DbgPrint(TAG "step 15: %d clipped\n", count);
    DbgPrint(TAG "step 15: one refused %d (error %lu), alive %d; the others deleted, alive %d\n", count < 256, error,
             still, alive());
    DeleteObject(rows);
    DeleteObject(columns);
}

DWORD WINAPI GuiStartup(void)
{
    static void (*const steps[])(void) = {one_bar, many_teeth, zigzag,     tall_ellipse,      combined,
                                          stairs,  curves,     clipped,    until_it_is_short, saved,
                                          copied,  many_clips, clips_read, shaped_windows,    small_clips};
    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    screen = GetDC(0), memory = CreateCompatibleDC(0), other = CreateCompatibleDC(0);
    HGDIOBJ none = GetCurrentObject(memory, OBJ_BITMAP);
    for (DWORD i = 0; i < sizeof(steps) / sizeof(steps[0]); ++i) {
        steps[i]();
        SelectObject(memory, none);
    }
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

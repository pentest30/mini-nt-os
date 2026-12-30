/* Big bitmaps and big sizes given to GDI: a Win32 program (subsystem
   WINDOWS), compiled with MinGW and linked to ReactOS's kernel32, user32 and
   gdi32, which the scenario `bitmap-big` puts on the boot disk in the place
   of winlogon.exe, on a machine of 256 MiB.

   The size of a bitmap, of the DIB that GetDIBits fills and of the rectangle
   that StretchBlt reads are the caller's. win32k took kernel memory for all
   of them at once, in 32 bits per pixel, and a kernel allocation that fails
   stops the system: 8 MiB of the program's memory (a DIB section of 1 bit,
   8192 x 8192) asked the kernel for 512 MiB to paint one pixel, and no
   memory at all was needed for the sizes of steps 5 to 7. Each call now
   works on what it touches, or fails:
   1. the DIB section of 1 bit, 8192 x 8192 (8 MiB), the process's own marks;
   2. one pixel painted (PatBlt), one read (GetPixel);
   3. GetDIBits of one of its lines, in 1 bit and in 32 bits;
   4. GetDIBits of a whole bitmap of 1 bit (4096 x 6144): its bytes back;
   5. GetDIBits of a bitmap of 2 x 2 into DIBs that no memory holds: refused;
   6. StretchBlt and GdiTransparentBlt from source rectangles that no memory
      holds, of which only the corner is on the bitmap;
   7. GdiAlphaBlend from the same rectangles: refused, they leave the bitmap;
   8. StretchDIBits and CreateDIBitmap from a DIB of 1 bit, 8192 x 8192;
   9. CreateCompatibleBitmap and a monochrome CreateBitmap of 4096 x 4096 (64
      MiB each: the engine keeps both in 32 bits);
  10. bitmaps of 64 MiB until the memory is short: the last one refused;
  11. GetIconInfo of an icon of 256 x 256; an icon of 4096 x 4096 refused;
  12. BitBlt of a bitmap of 1 bit onto itself, shifted: more pixels, then
      wider rows, than the engine reads at once.
   After each step a small bitmap is drawn on and read back: the system
   still works. Each step goes to the debug port (DbgPrint), first when it
   starts ("..."): the last such line names the call that stopped the
   system. The program ends with 0.

   Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
   -nostdlib, entry point GuiStartup. */
#include "app_probe.h"

#define TAG "[bigbmp] "
#define SIDE 8192

/* gdi32 exports it; the MinGW headers name it in msimg32. */
__declspec(dllimport) BOOL WINAPI GdiTransparentBlt(HDC, int, int, int, int, HDC, int, int, int, int, UINT);

typedef struct { BITMAPINFOHEADER header; RGBQUAD colors[2]; } MONO;

static HDC screen, memory, other;

static BITMAPINFO *info(void *bmi, int width, int height, int bit_count)
{
    BITMAPINFOHEADER *header = bmi;
    *header = (BITMAPINFOHEADER){0};
    header->biSize = sizeof(*header);
    header->biWidth = width;
    header->biHeight = height;
    header->biPlanes = 1;
    header->biBitCount = (WORD)bit_count;
    header->biCompression = BI_RGB;
    return bmi;
}

/* The description of a DIB of 1 bit, black and white. */
static BITMAPINFO *mono(MONO *bmi, int width, int height)
{
    bmi->colors[0] = (RGBQUAD){0, 0, 0, 0};
    bmi->colors[1] = (RGBQUAD){0xFF, 0xFF, 0xFF, 0};
    return info(bmi, width, height, 1);
}

static BYTE *pages(DWORD size)
{
    BYTE *block = VirtualAlloc(0, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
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

/* 1. A DIB section of 1 bit from the top line down, 1024 bytes a line. */
static BYTE *big_bits;
static HBITMAP big;
static void create_big(void)
{
    MONO bmi;
    big = CreateDIBSection(screen, mono(&bmi, SIDE, -SIDE), DIB_RGB_COLORS, (void **)&big_bits, 0, 0);
    app_check(big != 0 && big_bits != 0, "CreateDIBSection");
    big_bits[3000 * 1024] = 0x04; /* (5, 3000) white */
    DbgPrint(TAG "step 1: a DIB section of 1 bit, %dx%d: %d; alive %d\n", SIDE, SIDE, big != 0, alive());
}

/* 2. One pixel painted by the kernel, one of the process's read by it. */
static void one_pixel(void)
{
    DbgPrint(TAG "step 2: one pixel of it...\n");
    HGDIOBJ old = SelectObject(memory, big);
    BOOL painted = PatBlt(memory, 9, 4000, 1, 1, WHITENESS);
    GdiFlush();
    COLORREF mark = GetPixel(memory, 5, 3000), next = GetPixel(memory, 6, 3000);
    DbgPrint(TAG "step 2: PatBlt %d: %02x %02x %02x; GetPixel %06lx %06lx; alive %d\n", painted,
             big_bits[4000 * 1024], big_bits[4000 * 1024 + 1], big_bits[4000 * 1024 + 2], mark, next, alive());
    SelectObject(memory, old);
}

/* 3. The line 3000 alone: the scan lines of GetDIBits count from the
   bottom. */
static void one_line(void)
{
    MONO bmi;
    static DWORD wide[SIDE];
    static BYTE line[SIDE / 8];
    DbgPrint(TAG "step 3: GetDIBits of one line...\n");
    int copied = GetDIBits(screen, big, SIDE - 1 - 3000, 1, line, mono(&bmi, SIDE, SIDE), DIB_RGB_COLORS);
    int in_color = GetDIBits(screen, big, SIDE - 1 - 3000, 1, wide, info(&bmi, SIDE, SIDE, 32), DIB_RGB_COLORS);
    DbgPrint(TAG "step 3: GetDIBits %d: %02x %02x; in 32 bits %d: %06lx %06lx %06lx; alive %d\n", copied, line[0],
             line[1], in_color, wide[4] & 0xFFFFFF, wide[5] & 0xFFFFFF, wide[6] & 0xFFFFFF, alive());
}

/* 4. A whole bitmap of 1 bit, 4096 x 6144 (3 MiB; 96 MiB in 32 bits), each
   of its words its own; then its 100 lines from the scan line 1000. */
static void every_line(void)
{
    enum { WIDTH = 4096, HEIGHT = 6144, WORDS = WIDTH / 32 * HEIGHT };
    MONO bmi;
    DWORD *bits = 0;
    HBITMAP whole = CreateDIBSection(screen, mono(&bmi, WIDTH, HEIGHT), DIB_RGB_COLORS, (void **)&bits, 0, 0);
    app_check(whole != 0 && bits != 0, "CreateDIBSection");
    for (DWORD i = 0; i < WORDS; ++i) bits[i] = i * 0x9E3779B1u;
    DWORD *copy = (DWORD *)pages(WORDS * 4);
    DbgPrint(TAG "step 4: GetDIBits of the whole of a bitmap...\n");
    int copied = GetDIBits(screen, whole, 0, HEIGHT, copy, mono(&bmi, WIDTH, HEIGHT), DIB_RGB_COLORS);
    DWORD wrong = 0;
    for (DWORD i = 0; i < WORDS; ++i) wrong += copy[i] != bits[i];
    int some = GetDIBits(screen, whole, 1000, 100, copy, mono(&bmi, WIDTH, HEIGHT), DIB_RGB_COLORS);
    DWORD wrong_some = 0;
    for (DWORD i = 0; i < 100 * WIDTH / 32; ++i) wrong_some += copy[i] != bits[1000 * WIDTH / 32 + i];
    DbgPrint(TAG "step 4: GetDIBits %d lines, %lu words differ; %d lines, %lu words differ; alive %d\n", copied,
             wrong, some, wrong_some, alive());
    VirtualFree(copy, 0, MEM_RELEASE);
    DeleteObject(whole);
}

/* A bitmap of 2 x 2: red at its corner, black elsewhere. */
static HBITMAP small_red(void)
{
    static const DWORD pixels[4] = {0x00FF0000, 0, 0, 0};
    HBITMAP bitmap = CreateBitmap(2, 2, 1, 32, pixels);
    app_check(bitmap != 0, "CreateBitmap");
    return bitmap;
}

/* 5. DIBs of 1 GiB, then of 2^64 bytes, for 64 KiB of the process's. */
static void lines_of_nowhere(void)
{
    BITMAPINFO bmi;
    HBITMAP small = small_red();
    BYTE *out = pages(0x10000);
    DbgPrint(TAG "step 5: GetDIBits into a DIB of 16384 x 16384...\n");
    SetLastError(0);
    int copied = GetDIBits(screen, small, 0, 16384, out, info(&bmi, 16384, -16384, 32), DIB_RGB_COLORS);
    DWORD error = GetLastError();
    DbgPrint(TAG "step 5: GetDIBits into a DIB of 2147483647 x 2147483647...\n");
    int most = GetDIBits(screen, small, 0, 0x7FFFFFFF, out, info(&bmi, 0x7FFFFFFF, -0x7FFFFFFF, 32), DIB_RGB_COLORS);
    DbgPrint(TAG "step 5: GetDIBits %d (error %lu), %d; alive %d\n", copied, error, most, alive());
    VirtualFree(out, 0, MEM_RELEASE);
    DeleteObject(small);
}

/* 6. The corner of a source rectangle of 1 GiB, then of 9 GiB, on a pixel. */
static void sources_of_nowhere(void)
{
    static const int extents[2][2] = {{16384, 16384}, {40000, 60000}};
    HBITMAP small = small_red(), target = CreateCompatibleBitmap(screen, 2, 2);
    HGDIOBJ old = SelectObject(memory, small), old_target = SelectObject(other, target);
    for (int i = 0; i < 2; ++i) {
        int width = extents[i][0], height = extents[i][1];
        PatBlt(other, 0, 0, 2, 2, BLACKNESS);
        DbgPrint(TAG "step 6: StretchBlt from %d x %d...\n", width, height);
        BOOL stretched = StretchBlt(other, 0, 0, 1, 1, memory, 0, 0, width, height, SRCCOPY);
        COLORREF first = GetPixel(other, 0, 0);
        PatBlt(other, 0, 0, 2, 2, BLACKNESS);
        DbgPrint(TAG "step 6: GdiTransparentBlt from %d x %d...\n", width, height);
        BOOL shown = GdiTransparentBlt(other, 0, 0, 1, 1, memory, 0, 0, width, height, RGB(0, 0, 255));
        COLORREF second = GetPixel(other, 0, 0);
        DbgPrint(TAG "step 6: from %d x %d: StretchBlt %d: %06lx; GdiTransparentBlt %d: %06lx\n", width, height,
                 stretched, first, shown, second);
    }
    SelectObject(memory, old);
    SelectObject(other, old_target);
    DbgPrint(TAG "step 6: alive %d\n", alive());
    DeleteObject(target);
    DeleteObject(small);
}

/* 7. AlphaBlend's source must be on its bitmap. */
static void blends_of_nowhere(void)
{
    static const BLENDFUNCTION half = {AC_SRC_OVER, 0, 128, 0};
    HBITMAP small = small_red(), target = CreateCompatibleBitmap(screen, 2, 2);
    HGDIOBJ old = SelectObject(memory, small), old_target = SelectObject(other, target);
    DbgPrint(TAG "step 7: GdiAlphaBlend from 16384 x 16384...\n");
    SetLastError(0);
    BOOL first = GdiAlphaBlend(other, 0, 0, 1, 1, memory, 0, 0, 16384, 16384, half);
    DWORD error = GetLastError();
    DbgPrint(TAG "step 7: GdiAlphaBlend from 40000 x 60000...\n");
    BOOL second = GdiAlphaBlend(other, 0, 0, 1, 1, memory, 0, 0, 40000, 60000, half);
    BOOL within = GdiAlphaBlend(other, 0, 0, 2, 2, memory, 0, 0, 2, 2, half);
    COLORREF blended = GetPixel(other, 0, 0);
    SelectObject(memory, old);
    SelectObject(other, old_target);
    DbgPrint(TAG "step 7: GdiAlphaBlend %d (error %lu), %d; from 2 x 2 %d: %06lx; alive %d\n", first, error, second,
             within, blended, alive());
    DeleteObject(target);
    DeleteObject(small);
}

/* 8. A DIB of 1 bit in the process's memory: 8 MiB, its corner white. */
static void a_big_dib(void)
{
    MONO bmi, small_bmi;
    BYTE *bits = pages(SIDE / 8 * SIDE);
    bits[0] = 0x80;
    HBITMAP target = CreateCompatibleBitmap(screen, 2, 2);
    HGDIOBJ old = SelectObject(memory, target);
    DbgPrint(TAG "step 8: StretchDIBits from a DIB of 8192 x 8192...\n");
    int lines = StretchDIBits(memory, 0, 0, 1, 1, 0, 0, SIDE, SIDE, bits, mono(&bmi, SIDE, -SIDE), DIB_RGB_COLORS,
                              SRCCOPY);
    COLORREF first = GetPixel(memory, 0, 0);
    SelectObject(memory, old);
    DbgPrint(TAG "step 8: CreateDIBitmap from a DIB of 8192 x 8192...\n");
    info(&small_bmi, 2, 2, 1);
    HBITMAP made = CreateDIBitmap(screen, &small_bmi.header, CBM_INIT, bits, (BITMAPINFO *)&bmi, DIB_RGB_COLORS);
    old = SelectObject(memory, made);
    COLORREF corner = GetPixel(memory, 0, 0), next = GetPixel(memory, 1, 0);
    SelectObject(memory, old);
    DbgPrint(TAG "step 8: StretchDIBits %d: %06lx; CreateDIBitmap %d: %06lx %06lx; alive %d\n", lines, first,
             made != 0, corner, next, alive());
    DeleteObject(made);
    DeleteObject(target);
    VirtualFree(bits, 0, MEM_RELEASE);
}

/* 9. The largest bitmaps that the engine makes, one at a time. */
static void largest_bitmaps(void)
{
    COLORREF corner[2];
    int made[2];
    for (int i = 0; i < 2; ++i) {
        DbgPrint(TAG "step 9: a bitmap of 4096 x 4096, %d bits...\n", i ? 1 : 32);
        HBITMAP bitmap = i ? CreateBitmap(4096, 4096, 1, 1, 0) : CreateCompatibleBitmap(screen, 4096, 4096);
        HGDIOBJ old = SelectObject(memory, bitmap);
        PatBlt(memory, 4095, 4095, 1, 1, WHITENESS);
        corner[i] = GetPixel(memory, 4095, 4095);
        made[i] = bitmap != 0;
        SelectObject(memory, old);
        DeleteObject(bitmap);
    }
    DbgPrint(TAG "step 9: CreateCompatibleBitmap %d: %06lx; CreateBitmap of 1 bit %d: %06lx; alive %d\n", made[0],
             corner[0], made[1], corner[1], alive());
}

/* 10. More bitmaps of 64 MiB than the machine's 256 MiB. */
static void until_it_is_short(void)
{
    HBITMAP bitmaps[4];
    int count = 0;
    DWORD error = 0;
    DbgPrint(TAG "step 10: bitmaps of 64 MiB until the memory is short...\n");
    SetLastError(0);
    while (count < 4 && (bitmaps[count] = CreateCompatibleBitmap(screen, 4096, 4096)) != 0) ++count;
    error = GetLastError();
    DbgPrint(TAG "step 10: %d made\n", count);
    int still = alive();
    for (int i = 0; i < count; ++i) DeleteObject(bitmaps[i]);
    HBITMAP again = CreateCompatibleBitmap(screen, 4096, 4096);
    DbgPrint(TAG "step 10: one refused %d (error %lu), alive %d; the others deleted, another %d; alive %d\n",
             count < 4, error, still, again != 0, alive());
    DeleteObject(again);
}

/* 11. An icon of 256 x 256, all red; then masks of 4096 x 4096. */
static void icons(void)
{
    ICONINFO icon = {TRUE, 0, 0, 0, 0}, got = {0};
    BITMAP mask = {0}, color = {0};
    icon.hbmMask = CreateBitmap(256, 256, 1, 1, 0);
    icon.hbmColor = CreateCompatibleBitmap(screen, 256, 256);
    HGDIOBJ old = SelectObject(memory, icon.hbmColor);
    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    HGDIOBJ brush = SelectObject(memory, red);
    PatBlt(memory, 0, 0, 256, 256, PATCOPY);
    SelectObject(memory, brush);
    SelectObject(memory, old);
    HICON made = CreateIconIndirect(&icon);
    BOOL read = made && GetIconInfo(made, &got);
    GetObjectW(got.hbmMask, sizeof(mask), &mask);
    GetObjectW(got.hbmColor, sizeof(color), &color);
    old = SelectObject(memory, got.hbmColor);
    COLORREF last = GetPixel(memory, 255, 255);
    SelectObject(memory, old);
    DbgPrint(TAG "step 11: an icon %d, GetIconInfo %d: mask %ldx%ld, colours %ldx%ld: %06lx\n", made != 0, read,
             mask.bmWidth, mask.bmHeight, color.bmWidth, color.bmHeight, last);
    DeleteObject(got.hbmMask);
    DeleteObject(got.hbmColor);
    DestroyIcon(made);
    DeleteObject(icon.hbmMask);
    DeleteObject(icon.hbmColor);
    DeleteObject(red);
    DbgPrint(TAG "step 11: an icon of 4096 x 4096...\n");
    icon.hbmMask = CreateBitmap(4096, 4096, 1, 1, 0);
    icon.hbmColor = 0;
    made = CreateIconIndirect(&icon);
    DbgPrint(TAG "step 11: an icon of 4096 x 4096 %d; alive %d\n", made != 0, alive());
    DeleteObject(icon.hbmMask);
}

/* 12. The words of a DIB section of 1 bit that BitBlt onto itself, shifted
   by `dx` (a multiple of 32) and `dy` pixels, leaves wrong. */
static DWORD shifted(int width, int height, int dx, int dy)
{
    MONO bmi;
    int columns = width / 32;
    DWORD *bits = 0, wrong = 0;
    HBITMAP bitmap = CreateDIBSection(screen, mono(&bmi, width, -height), DIB_RGB_COLORS, (void **)&bits, 0, 0);
    app_check(bitmap != 0 && bits != 0, "CreateDIBSection");
    DWORD *before = (DWORD *)pages(columns * height * 4);
    for (int i = 0; i < columns * height; ++i) before[i] = bits[i] = (i + 1) * 0x9E3779B1u;
    HGDIOBJ old = SelectObject(memory, bitmap);
    app_check(BitBlt(memory, dx, dy, width, height, memory, 0, 0, SRCCOPY), "BitBlt");
    GdiFlush();
    SelectObject(memory, old);
    for (int y = 0; y < height; ++y)
        for (int x = 0; x < columns; ++x) {
            int from_x = x - dx / 32, from_y = y - dy;
            BOOL moved = from_x >= 0 && from_x < columns && from_y >= 0 && from_y < height;
            wrong += bits[y * columns + x] != (moved ? before[from_y * columns + from_x] : before[y * columns + x]);
        }
    VirtualFree(before, 0, MEM_RELEASE);
    DeleteObject(bitmap);
    return wrong;
}

static void onto_itself(void)
{
    DbgPrint(TAG "step 12: 1024x1024 onto itself, words wrong: %lu %lu %lu %lu; 65568x4: %lu %lu %lu; alive %d\n",
             shifted(1024, 1024, 32, 5), shifted(1024, 1024, -32, -5), shifted(1024, 1024, 0, 40),
             shifted(1024, 1024, 64, -1), shifted(65568, 4, 32, 0), shifted(65568, 4, -32, 0),
             shifted(65568, 4, 32, 1), alive());
}

DWORD WINAPI GuiStartup(void)
{
    app_desktop();
    DbgPrint(TAG "on WinSta0\\Default\n");
    screen = GetDC(0), memory = CreateCompatibleDC(0), other = CreateCompatibleDC(0);
    create_big();
    one_pixel();
    one_line();
    every_line();
    DeleteObject(big);
    lines_of_nowhere();
    sources_of_nowhere();
    blends_of_nowhere();
    a_big_dib();
    largest_bitmaps();
    until_it_is_short();
    icons();
    onto_itself();
    DbgPrint(TAG "done\n");
    ExitProcess(0);
    return 0;
}

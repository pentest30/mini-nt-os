/* GetRegionData: a Win32 program (subsystem WINDOWS), compiled with MinGW
   and linked to ReactOS's user32 and gdi32, which the scenario `region-data`
   puts on the boot disk in the place of winlogon.exe.
   gdiplus draws a bitmap through a clipping region: it asks for the size of
   the region's data, allocates it, asks for the data and copies the pixels
   of each rectangle. NtGdiGetRegionData had no handler and gave 0: gdiplus
   read the count of rectangles past an empty block, and the installer of a
   game died in it (an access violation in GDIPlus.DLL). As ReactOS
   (ntgdi/region.c) and XP:
   1. the size of the data of two squares that overlap: 32 + 3 * 16 bytes;
   2. the data: the header, and the rectangles in bands, from top to bottom;
   3. the same region made the other way round has the same data;
   4. a hole: two rectangles in the middle band, from left to right;
   5. an empty region: a header and no rectangle; then a rectangle that
      gdi32 set in the region's attributes, without a call to the kernel;
   6. a buffer one byte too small, one that cannot be written, a region
      deleted: 0 and an error; the small buffer is left as it was.
   Each result goes to the debug port (DbgPrint), where the scenario looks
   for it.

   Built by `cargo xtask` (xtask/src/native.rs) without a C runtime:
   -nostdlib, entry point GuiStartup. */
#include "app_probe.h"

#define TAG "[rgndata] "
#define FILL 0xEEEEEEEE

static union {
    RGNDATA data;
    DWORD words[64];
} buffer;

static void fill(void)
{
    for (int i = 0; i < 64; ++i) buffer.words[i] = FILL;
}

/* The data of `region`, on one line. */
static void show(const char *step, HRGN region)
{
    DWORD needed = GetRegionData(region, 0, 0);
    fill();
    DWORD got = GetRegionData(region, sizeof(buffer), &buffer.data);
    const RGNDATAHEADER *header = &buffer.data.rdh;
    const RECT *rects = (const RECT *)buffer.data.Buffer;

    DbgPrint(TAG "%s: size %lu, got %lu; header %lu, type %lu, %lu rectangles, %lu bytes, box %ld,%ld,%ld,%ld\n", step,
             needed, got, header->dwSize, header->iType, header->nCount, header->nRgnSize, header->rcBound.left,
             header->rcBound.top, header->rcBound.right, header->rcBound.bottom);
    for (DWORD i = 0; i < header->nCount && i < 8; ++i)
        DbgPrint(TAG "%s: rectangle %lu: %ld,%ld,%ld,%ld\n", step, i, rects[i].left, rects[i].top, rects[i].right,
                 rects[i].bottom);
}

void WINAPI GuiStartup(void)
{
    app_desktop();
    HRGN a = CreateRectRgn(0, 0, 20, 10), b = CreateRectRgn(10, 5, 30, 15), both = CreateRectRgn(0, 0, 0, 0);
    app_check(a && b && both, "CreateRectRgn");

    /* 1 and 2. */
    CombineRgn(both, a, b, RGN_OR);
    show("step 2", both);

    /* 3. */
    CombineRgn(both, b, a, RGN_OR);
    show("step 3", both);

    /* 4. */
    HRGN outside = CreateRectRgn(0, 0, 30, 30), inside = CreateRectRgn(10, 10, 20, 20);
    CombineRgn(outside, outside, inside, RGN_DIFF);
    show("step 4", outside);

    /* 5. */
    SetRectRgn(inside, 0, 0, 0, 0);
    show("step 5, empty", inside);
    SetRectRgn(inside, 1, 2, 3, 4);
    show("step 5, set", inside);

    /* 6. */
    fill();
    SetLastError(0);
    DWORD small = GetRegionData(both, 79, &buffer.data), small_error = GetLastError();
    SetLastError(0);
    DWORD outside_us = GetRegionData(both, 80, (RGNDATA *)0x10), outside_error = GetLastError();
    DbgPrint(TAG "step 6: too small %lu, error %lu, left alone %d; not writable %lu, error %lu\n", small, small_error,
             buffer.words[0] == FILL, outside_us, outside_error);
    DeleteObject(both);
    SetLastError(0);
    DWORD deleted = GetRegionData(both, sizeof(buffer), &buffer.data);
    DbgPrint(TAG "step 6: deleted %lu, error %lu\n", deleted, GetLastError());
    DbgPrint(TAG "done\n");
    ExitProcess(0);
}

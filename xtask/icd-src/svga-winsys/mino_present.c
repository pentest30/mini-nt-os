/* Mino: a frame of the card on the screen. The process does not own the
   screen (ADR-033): the frame comes back in the memory of its surface, and
   goes to the window by GDI, as llvmpipe's do (winsys/sw/gdi). */
#include "mino_winsys.h"

#include "pipe/p_context.h"
#include "pipe/p_screen.h"
#include "util/format/u_format.h"
#include "util/u_inlines.h"

/* A BITMAPINFO with the masks of 16-bit pixels. */
struct bitmap_info {
   BITMAPINFOHEADER header;
   DWORD masks[3];
};

static bool
describe(enum pipe_format format, struct bitmap_info *info)
{
   memset(info, 0, sizeof(*info));
   info->header.biSize = sizeof(info->header);
   info->header.biPlanes = 1;
   info->header.biBitCount = util_format_get_blocksizebits(format);
   switch (format) {
   case PIPE_FORMAT_B8G8R8A8_UNORM:
   case PIPE_FORMAT_B8G8R8X8_UNORM:
   case PIPE_FORMAT_B8G8R8A8_SRGB:
   case PIPE_FORMAT_B8G8R8X8_SRGB:
      info->header.biCompression = BI_RGB;
      return true;
   case PIPE_FORMAT_B5G6R5_UNORM:
      info->header.biCompression = BI_BITFIELDS;
      info->masks[0] = 0xF800;
      info->masks[1] = 0x07E0;
      info->masks[2] = 0x001F;
      return true;
   default:
      return false;
   }
}

void
mino_svga_present(struct pipe_screen *screen, struct pipe_context *context, struct pipe_resource *resource, HDC hdc)
{
   /* SwapBuffers without a current context: one of its own, for the time of
      the copy. */
   struct pipe_context *own = context ? NULL : screen->context_create(screen, NULL, 0);
   const unsigned width = resource->width0, height = resource->height0;
   struct pipe_transfer *transfer = NULL;
   struct bitmap_info info;
   const uint8_t *pixels;
   unsigned rows, y;

   if (own)
      context = own;
   if (!context)
      return;
   if (!describe(resource->format, &info)) {
      mino_log("present: no DIB for the format %s", util_format_short_name(resource->format));
      goto out;
   }
   pixels = pipe_texture_map(context, resource, 0, 0, PIPE_MAP_READ, 0, 0, width, height, &transfer);
   if (!pixels) {
      mino_log("present: the frame did not come back");
      goto out;
   }
   /* The rows as they lie, top down. A DIB has rows of a multiple of four
      bytes: those of 16-bit pixels may not be, and go one by one. */
   info.header.biWidth = transfer->stride / util_format_get_blocksize(resource->format);
   rows = transfer->stride % 4 == 0 ? height : 1;
   info.header.biHeight = -(LONG)rows;
   for (y = 0; y < height; y += rows)
      StretchDIBits(hdc, 0, y, width, rows, 0, 0, width, rows, pixels + y * transfer->stride,
                    (const BITMAPINFO *)&info, DIB_RGB_COLORS, SRCCOPY);
   pipe_texture_unmap(context, transfer);
out:
   if (own)
      own->destroy(own);
}

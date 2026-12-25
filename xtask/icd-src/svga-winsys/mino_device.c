/* Mino: the requests of \Device\Svga0, in the place of Mesa's
   vmw_screen_ioctl.c (whose interface, vmw_screen.h, the other files use).

   The kernel composes what reaches the memory of the machine (the memory
   objects, the surfaces, the contexts) and verifies the commands of the rest:
   an execution that holds one it does not know is refused whole. Nothing here
   goes around that; what is refused is told on the debug port. */
#include "mino_device.h"

#include "mino_winsys.h"
#include "pipebuffer/pb_bufmgr.h"
#include "svga3d_reg.h"
#include "util/u_math.h"
#include "util/u_memory.h"
#include "vmw_fence.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>

/* ntdll, which MinGW's <winternl.h> only declares in part. */
typedef struct {
   USHORT length, maximum;
   const WCHAR *buffer;
} NAME;
typedef struct {
   ULONG length;
   HANDLE root;
   const NAME *name;
   ULONG attributes;
   void *security, *qos;
} ATTRIBUTES;
typedef struct {
   LONG status;
   ULONG information;
} STATUS_BLOCK;

__declspec(dllimport) LONG WINAPI NtCreateFile(HANDLE *, ULONG, const ATTRIBUTES *, STATUS_BLOCK *, void *, ULONG,
                                               ULONG, ULONG, ULONG, void *, ULONG);
__declspec(dllimport) LONG WINAPI NtDeviceIoControlFile(HANDLE, HANDLE, void *, void *, STATUS_BLOCK *, ULONG,
                                                        const void *, ULONG, void *, ULONG);
__declspec(dllimport) ULONG __cdecl DbgPrint(const char *, ...);

#define OBJ_CASE_INSENSITIVE_ 0x40
#define FILE_OPEN_ 1

#define NT(code) ((LONG)(code))
#define STATUS_PENDING_ NT(0x00000103)
#define STATUS_NOT_FOUND_ NT(0xC0000034) /* STATUS_OBJECT_NAME_NOT_FOUND */
#define STATUS_NO_MEMORY_ NT(0xC0000017)
#define STATUS_NO_RESOURCES_ NT(0xC000009A) /* STATUS_INSUFFICIENT_RESOURCES */
#define STATUS_IO_TIMEOUT_ NT(0xC00000B5)
#define STATUS_DEVICE_BUSY_ NT(0x80000011)
#define STATUS_CANCELLED_ NT(0xC0000120)

/* The requests of abi::svga, and their structures. */
#define SVGA(function) (0x23E000u + (function) * 4u)
enum {
   GET_PARAMETER = SVGA(0),
   GET_CAPABILITIES = SVGA(1),
   CREATE_CONTEXT = SVGA(2),
   DESTROY_CONTEXT = SVGA(3),
   CREATE_BUFFER = SVGA(4),
   DESTROY_BUFFER = SVGA(5),
   CREATE_SURFACE = SVGA(6),
   DESTROY_SURFACE = SVGA(7),
   EXECUTE = SVGA(8),
   WAIT_FENCE = SVGA(9),
   QUERY_FENCE = SVGA(10),
};
enum { VERSION, CAPABILITIES, SHADER_MODEL, BUFFER_BYTES, MEMORY_BYTES, COMMAND_BYTES };

typedef struct {
   uint32_t handle, section;
} BUFFER;
typedef struct {
   uint32_t flags, format, width, height, depth, levels, layers;
} SURFACE_REQUEST;
typedef struct {
   uint32_t handle, bytes;
} SURFACE;
typedef struct {
   uint32_t commands, bytes, context, flags;
} EXECUTION;
typedef struct {
   uint64_t fence;
   uint32_t timeout_us, flags;
} WAIT;
typedef struct {
   uint64_t given, passed;
} FENCES;

_Static_assert(sizeof(WAIT) == 16 && sizeof(FENCES) == 16 && sizeof(EXECUTION) == 16, "the structures of abi::svga");

/* A memory object: a section that the card reaches too. */
struct vmw_region {
   struct mino_screen *screen;
   uint32_t handle;
   HANDLE section;
   uint32_t size;
   void *view;
};

/* The failures told one by one; a broken frame repeats itself. */
#define MOST_COMPLAINTS 20
/* One wait of the kernel; longer ones are made of several. */
#define WAIT_US 1000000u
/* Of an execution that finds no memory, a millisecond apart at least. */
#define MOST_TRIES 1000

void
mino_log(const char *format, ...)
{
   char line[400];
   va_list arguments;

   va_start(arguments, format);
   vsnprintf(line, sizeof(line), format, arguments);
   va_end(arguments);
   DbgPrint("mesaicd: %s\n", line);
}

static void
complain(struct mino_screen *screen, const char *what, LONG status)
{
   if (screen->complaints >= MOST_COMPLAINTS)
      return;
   if (++screen->complaints == MOST_COMPLAINTS)
      mino_log("%s: %08lx; what follows is not told", what, (unsigned long)status);
   else
      mino_log("%s: %08lx", what, (unsigned long)status);
}

/* The event of one request. The screen was made with one: when the system has
   no more to give, that of another thread comes back. */
static HANDLE
take_event(struct mino_screen *screen)
{
   for (;;) {
      HANDLE event;

      for (unsigned i = 0; i < ARRAY_SIZE(screen->events); ++i) {
         event = InterlockedExchangePointer(&screen->events[i], NULL);
         if (event)
            return event;
      }
      event = CreateEventW(NULL, TRUE, FALSE, NULL);
      if (event)
         return event;
      Sleep(1);
   }
}

static void
give_event(struct mino_screen *screen, HANDLE event)
{
   for (unsigned i = 0; i < ARRAY_SIZE(screen->events); ++i)
      if (!InterlockedCompareExchangePointer(&screen->events[i], event, NULL))
         return;
   CloseHandle(event);
}

/* A request, until its end. */
static LONG
request(struct mino_screen *screen, ULONG code, const void *input, ULONG input_bytes, void *output,
        ULONG output_bytes)
{
   STATUS_BLOCK block = {0, 0};
   HANDLE event = take_event(screen);
   LONG status;

   status = NtDeviceIoControlFile(screen->device, event, NULL, NULL, &block, code, input, input_bytes, output,
                                  output_bytes);
   if (status == STATUS_PENDING_) {
      WaitForSingleObject(event, INFINITE);
      status = *(volatile LONG *)&block.status;
   }
   give_event(screen, event);
   return status;
}

/* The kernel or the card has not enough of something now: later it may. */
static bool
is_short(LONG status)
{
   return status == STATUS_NO_MEMORY_ || status == STATUS_NO_RESOURCES_;
}

/* What a request says of the fences. */
static void
note_fences(struct mino_screen *screen, const FENCES *fences)
{
   mtx_lock(&screen->mutex);
   screen->given = MAX2(screen->given, fences->given);
   screen->passed = MAX2(screen->passed, fences->passed);
   mtx_unlock(&screen->mutex);
}

/* The kernel takes nothing more: said once. */
static void
lose(struct mino_screen *screen, LONG status)
{
   bool first;

   mtx_lock(&screen->mutex);
   first = !screen->lost;
   screen->lost = true;
   mtx_unlock(&screen->mutex);
   if (first)
      mino_log("the card is lost (%08lx): nothing more is drawn", (unsigned long)status);
}

static bool
known_passed(struct mino_screen *screen, uint64_t fence)
{
   bool passed;

   mtx_lock(&screen->mutex);
   passed = screen->lost || fence <= screen->passed;
   mtx_unlock(&screen->mutex);
   return passed;
}

bool
mino_fence_passed(struct mino_screen *screen, uint64_t fence)
{
   FENCES fences;
   LONG status;

   if (known_passed(screen, fence))
      return true;
   status = request(screen, QUERY_FENCE, NULL, 0, &fences, sizeof(fences));
   if (status == 0)
      note_fences(screen, &fences);
   else if (!is_short(status))
      lose(screen, status);
   return known_passed(screen, fence);
}

bool
mino_fence_wait(struct mino_screen *screen, uint64_t fence, uint64_t timeout_ns)
{
   uint64_t left_us = timeout_ns == PIPE_TIMEOUT_INFINITE ? UINT64_MAX : timeout_ns / 1000;

   while (!known_passed(screen, fence)) {
      const WAIT wait = {fence, (uint32_t)MIN2(left_us, WAIT_US), 0};
      FENCES fences;
      LONG status = request(screen, WAIT_FENCE, &wait, sizeof(wait), &fences, sizeof(fences));
      uint64_t waited_us = wait.timeout_us;

      if (status == 0) {
         note_fences(screen, &fences);
         continue;
      }
      if (is_short(status)) {
         /* Too many threads wait already. */
         Sleep(1);
         waited_us = 1000;
      } else if (status != STATUS_IO_TIMEOUT_) {
         lose(screen, status);
         continue;
      }
      if (left_us != UINT64_MAX)
         left_us -= MIN2(left_us, waited_us);
      if (!left_us)
         return false;
   }
   return true;
}

static LONG
execute(struct mino_screen *screen, uint32_t context, const void *commands, uint32_t bytes, FENCES *fences)
{
   const EXECUTION execution = {(uint32_t)(uintptr_t)commands, bytes, context, 0};
   LONG status;

   /* Too many executions wait already. */
   while ((status = request(screen, EXECUTE, &execution, sizeof(execution), fences, sizeof(*fences))) ==
          STATUS_DEVICE_BUSY_)
      Sleep(1);
   if (status == 0)
      note_fences(screen, fences);
   return status;
}

/* Memory and numbers come back once the card went past the commands that let
   them go: waits for all it was given. */
static void
catch_up(struct mino_screen *screen)
{
   FENCES fences;

   if (execute(screen, 0, NULL, 0, &fences) == 0)
      mino_fence_wait(screen, fences.given, PIPE_TIMEOUT_INFINITE);
}

/* A request that takes memory or a number of the card. */
static LONG
allocate(struct mino_screen *screen, ULONG code, const void *input, ULONG input_bytes, void *output,
         ULONG output_bytes)
{
   LONG status = request(screen, code, input, input_bytes, output, output_bytes);

   if (is_short(status)) {
      catch_up(screen);
      status = request(screen, code, input, input_bytes, output, output_bytes);
   }
   return status;
}

static void
destroy(struct mino_screen *screen, const char *what, ULONG code, uint32_t handle)
{
   LONG status = request(screen, code, &handle, sizeof(handle), NULL, 0);

   if (status != 0)
      complain(screen, what, status);
}

HANDLE
mino_device_open(void)
{
   static const WCHAR path[] = L"\\Device\\Svga0";
   const NAME name = {sizeof(path) - sizeof(WCHAR), sizeof(path), path};
   const ATTRIBUTES attributes = {sizeof(attributes), NULL, &name, OBJ_CASE_INSENSITIVE_, NULL, NULL};
   STATUS_BLOCK block;
   HANDLE device = NULL;
   /* Asynchronous: a thread that waits for a fence holds back none. */
   LONG status = NtCreateFile(&device, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &attributes, &block, NULL, 0,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_, 0, NULL, 0);

   if (status == 0)
      return device;
   if (status != STATUS_NOT_FOUND_)
      mino_log("\\Device\\Svga0 does not open: %08lx", (unsigned long)status);
   return NULL;
}

static bool
parameter(struct mino_screen *screen, uint32_t number, uint64_t *value)
{
   LONG status = request(screen, GET_PARAMETER, &number, sizeof(number), value, sizeof(*value));

   if (status != 0)
      mino_log("parameter %u of the card: %08lx", number, (unsigned long)status);
   return status == 0;
}

/* What the card offers, in the fields that vmw_screen_svga.c reads. */
boolean
vmw_ioctl_init(struct vmw_winsys_screen *vws)
{
   struct mino_screen *screen = mino_screen(vws);
   uint64_t version, model, buffer_bytes, memory_bytes, command_bytes;
   uint32_t values[SVGA3D_DEVCAP_MAX] = {0};
   LONG status;

   if (!parameter(screen, VERSION, &version) || !parameter(screen, SHADER_MODEL, &model) ||
       !parameter(screen, BUFFER_BYTES, &buffer_bytes) || !parameter(screen, MEMORY_BYTES, &memory_bytes) ||
       !parameter(screen, COMMAND_BYTES, &command_bytes))
      return FALSE;
   if (version != 1 || model < 40) {
      mino_log("\\Device\\Svga0 has the version %u and the shader model %u: not used", (unsigned)version,
               (unsigned)model);
      return FALSE;
   }
   status = request(screen, GET_CAPABILITIES, NULL, 0, values, sizeof(values));
   if (status != 0) {
      mino_log("the capabilities of the card: %08lx", (unsigned long)status);
      return FALSE;
   }
   vws->ioctl.cap_3d = CALLOC(SVGA3D_DEVCAP_MAX, sizeof(*vws->ioctl.cap_3d));
   if (!vws->ioctl.cap_3d)
      return FALSE;
   vws->ioctl.num_cap_3d = SVGA3D_DEVCAP_MAX;
   for (unsigned i = 0; i < SVGA3D_DEVCAP_MAX; ++i) {
      vws->ioctl.cap_3d[i].has_cap = TRUE;
      vws->ioctl.cap_3d[i].result.u = values[i];
   }
   screen->command_bytes = command_bytes;
   /* A batch that reaches half of it is given early (vmw_context.c). */
   vws->ioctl.max_mob_memory = MIN2(buffer_bytes, memory_bytes);
   /* One surface may take half of it. */
   vws->ioctl.max_texture_size = vws->ioctl.max_mob_memory / 2;
   vws->ioctl.max_surface_memory = UINT64_MAX;

   /* Direct3D 10 on memory objects, and only the commands that the kernel
      verifies (drivers/video/vmsvga, verifier.rs): neither SURFACE_DMA, nor
      INTRA_SURFACE_COPY, nor what came after the shader model 4.0. */
   vws->base.have_gb_objects = TRUE;
   vws->base.have_vgpu10 = TRUE;
   vws->base.have_generate_mipmap_cmd = TRUE;
   vws->base.have_set_predication_cmd = TRUE;
   vws->base.have_transfer_from_buffer_cmd = TRUE;
   vws->base.have_gb_dma = FALSE;
   vws->base.have_sm4_1 = FALSE;
   vws->base.have_sm5 = FALSE;
   vws->base.have_intra_surface_copy = FALSE;
   vws->base.have_constant_buffer_offset_cmd = FALSE;
   vws->base.have_coherent = FALSE;
   vws->base.have_fence_fd = FALSE;
   vws->base.need_to_rebind_resources = FALSE;
   return TRUE;
}

void
vmw_ioctl_cleanup(struct vmw_winsys_screen *vws)
{
   FREE(vws->ioctl.cap_3d);
   vws->ioctl.cap_3d = NULL;
}

/* Contexts. */

uint32
vmw_ioctl_extended_context_create(struct vmw_winsys_screen *vws, boolean vgpu10)
{
   struct mino_screen *screen = mino_screen(vws);
   uint32_t handle;
   LONG status = allocate(screen, CREATE_CONTEXT, NULL, 0, &handle, sizeof(handle));

   if (status == 0)
      return handle;
   complain(screen, "no context", status);
   return SVGA3D_INVALID_ID;
}

void
vmw_ioctl_context_destroy(struct vmw_winsys_screen *vws, uint32 cid)
{
   destroy(mino_screen(vws), "the end of a context", DESTROY_CONTEXT, cid);
}

/* Memory. */

struct vmw_region *
vmw_ioctl_region_create(struct vmw_winsys_screen *vws, uint32_t size)
{
   struct mino_screen *screen = mino_screen(vws);
   struct vmw_region *region = CALLOC_STRUCT(vmw_region);
   BUFFER buffer;
   LONG status;

   if (!region)
      return NULL;
   /* Refused for want of memory, the caller lets go of what Mesa keeps and
      asks again: not told. */
   status = allocate(screen, CREATE_BUFFER, &size, sizeof(size), &buffer, sizeof(buffer));
   if (status != 0) {
      if (!is_short(status))
         complain(screen, "no buffer", status);
      FREE(region);
      return NULL;
   }
   region->screen = screen;
   region->handle = buffer.handle;
   region->section = (HANDLE)(uintptr_t)buffer.section;
   region->size = size;
   return region;
}

void
vmw_ioctl_region_unmap(struct vmw_region *region)
{
   if (region->view)
      UnmapViewOfFile(region->view);
   region->view = NULL;
}

void
vmw_ioctl_region_destroy(struct vmw_region *region)
{
   vmw_ioctl_region_unmap(region);
   CloseHandle(region->section);
   destroy(region->screen, "the end of a buffer", DESTROY_BUFFER, region->handle);
   FREE(region);
}

void *
vmw_ioctl_region_map(struct vmw_region *region)
{
   if (!region->view)
      region->view = MapViewOfFile(region->section, FILE_MAP_WRITE, 0, 0, region->size);
   if (!region->view)
      complain(region->screen, "no view of a buffer: Win32 error", GetLastError());
   return region->view;
}

struct SVGAGuestPtr
vmw_ioctl_region_ptr(struct vmw_region *region)
{
   const struct SVGAGuestPtr pointer = {region->handle, 0};

   return pointer;
}

uint32_t
vmw_region_size(struct vmw_region *region)
{
   return region->size;
}

/* For a buffer that several processes share, which Mino has not: whatever was
   given is waited for. */
int
vmw_ioctl_syncforcpu(struct vmw_region *region, boolean dont_block, boolean readonly, boolean allow_cs)
{
   struct mino_screen *screen = region->screen;
   uint64_t given;

   mtx_lock(&screen->mutex);
   given = screen->given;
   mtx_unlock(&screen->mutex);
   if (dont_block)
      return mino_fence_passed(screen, given) ? 0 : -EBUSY;
   return mino_fence_wait(screen, given, PIPE_TIMEOUT_INFINITE) ? 0 : -EBUSY;
}

void
vmw_ioctl_releasefromcpu(struct vmw_region *region, boolean readonly, boolean allow_cs)
{
}

/* Surfaces. */

/* A surface in the memory of the buffer `buffer_handle`, or in that of a new
   one, given back in `region`. Linux's driver binds the two at once, and Mesa
   counts on it: here the command goes alone, before any that uses the
   surface. */
uint32
vmw_ioctl_gb_surface_create(struct vmw_winsys_screen *vws, SVGA3dSurfaceAllFlags flags, SVGA3dSurfaceFormat format,
                            unsigned usage, SVGA3dSize size, uint32 layers, uint32 levels, unsigned samples,
                            uint32 buffer_handle, SVGA3dMSPattern pattern, SVGA3dMSQualityLevel quality,
                            struct vmw_region **region)
{
   struct mino_screen *screen = mino_screen(vws);
   const SURFACE_REQUEST asked = {(uint32_t)flags, format, size.width, size.height, size.depth, levels, layers};
   struct vmw_region *own = NULL;
   SURFACE surface;
   FENCES fences;
   LONG status;

   if (flags >> 32 || samples > 1) {
      complain(screen, "a surface past the shader model 4.0", 0);
      return SVGA3D_INVALID_ID;
   }
   status = allocate(screen, CREATE_SURFACE, &asked, sizeof(asked), &surface, sizeof(surface));
   if (status != 0) {
      complain(screen, "no surface", status);
      return SVGA3D_INVALID_ID;
   }
   if (region) {
      /* A stream output keeps its position after the data, as Mesa counts
         it. */
      if (flags & SVGA3D_SURFACE_BIND_STREAM_OUTPUT)
         surface.bytes += sizeof(SVGA3dDXSOState);
      own = vmw_ioctl_region_create(vws, surface.bytes);
      if (!own) {
         /* The memory of the surfaces already deleted: Mesa keeps it until it
            looks at their fences, and some of it to use again. Its managers
            do this by themselves, but this buffer is not one of theirs. */
         vws->pools.mob_fenced->flush(vws->pools.mob_fenced);
         own = vmw_ioctl_region_create(vws, surface.bytes);
      }
      if (!own) {
         complain(screen, "no memory for a surface", STATUS_NO_MEMORY_);
         goto no_bind;
      }
      buffer_handle = own->handle;
   }
   {
      const struct {
         SVGA3dCmdHeader header;
         SVGA3dCmdBindGBSurface body;
      } bind = {{SVGA_3D_CMD_BIND_GB_SURFACE, sizeof(bind.body)}, {surface.handle, buffer_handle}};

      status = execute(screen, 0, &bind, sizeof(bind), &fences);
   }
   if (status != 0) {
      complain(screen, "a surface without its memory", status);
      goto no_bind;
   }
   if (region)
      *region = own;
   return surface.handle;

no_bind:
   if (own)
      vmw_ioctl_region_destroy(own);
   destroy(screen, "the end of a surface", DESTROY_SURFACE, surface.handle);
   return SVGA3D_INVALID_ID;
}

void
vmw_ioctl_surface_destroy(struct vmw_winsys_screen *vws, uint32 sid)
{
   destroy(mino_screen(vws), "the end of a surface", DESTROY_SURFACE, sid);
}

/* Commands. */

void
vmw_ioctl_command(struct vmw_winsys_screen *vws, int32_t cid, uint32_t throttle_us, void *commands, uint32_t size,
                  struct pipe_fence_handle **fence, int32_t imported_fence_fd, uint32_t flags)
{
   struct mino_screen *screen = mino_screen(vws);
   FENCES fences;
   bool lost;

   mtx_lock(&screen->mutex);
   lost = screen->lost;
   /* The end of commands that are not drawn: that of all those before. */
   fences.given = screen->given;
   mtx_unlock(&screen->mutex);
   if (!lost) {
      LONG status = execute(screen, cid, commands, size, &fences);

      for (unsigned tries = 0; is_short(status) && tries < MOST_TRIES; ++tries) {
         catch_up(screen);
         Sleep(1);
         status = execute(screen, cid, commands, size, &fences);
      }
      if (status != 0) {
         /* The kernel says which command, and why, in its own log. The driver
            never gives them again: it counts on shaders, on views and on
            surfaces bound to their memory that the card has not. Linux's
            winsys ends the process there; here nothing more is drawn. */
         mino_log("%u bytes of commands of the context %d refused: %08lx", size, cid, (unsigned long)status);
         lose(screen, status);
      } else if (screen->wait_each) {
         mino_fence_wait(screen, fences.given, PIPE_TIMEOUT_INFINITE);
      }
   }
   /* Always one: without a fence Mesa's buffers stay bound to this context,
      and another that wants them waits for ever (fenced_buffer_fence). */
   if (fence) {
      *fence = mino_fence_create(fences.given);
      if (!*fence)
         mino_fence_wait(screen, fences.given, PIPE_TIMEOUT_INFINITE);
   }
}

/* What only the cards without memory objects use, or Linux's shared surfaces:
   Mesa compiles calls to them, which `have_gb_objects` and `have_vgpu10`
   leave out. */

uint32
vmw_ioctl_context_create(struct vmw_winsys_screen *vws)
{
   return SVGA3D_INVALID_ID;
}

uint32
vmw_ioctl_surface_create(struct vmw_winsys_screen *vws, SVGA3dSurface1Flags flags, SVGA3dSurfaceFormat format,
                         unsigned usage, SVGA3dSize size, uint32 layers, uint32 levels, unsigned samples)
{
   return SVGA3D_INVALID_ID;
}

uint32
vmw_ioctl_shader_create(struct vmw_winsys_screen *vws, SVGA3dShaderType type, uint32 code_len)
{
   return SVGA3D_INVALID_ID;
}

void
vmw_ioctl_shader_destroy(struct vmw_winsys_screen *vws, uint32 shid)
{
}

/* Mino: the winsys screen of Mesa's `svga` driver on \Device\Svga0, in the
   place of Mesa's vmw_screen.c. The process has one: the WGL frontend makes
   its only screen at the first context or pixel format asked for. */
#include "mino_device.h"

#include "mino_winsys.h"
#include "pipe/p_screen.h"
#include "svga_public.h"
#include "util/u_memory.h"
#include "vmw_fence.h"
#include "vmw_msg.h"

/* An environment variable is set, and is not "0". Asked of the system:
   the C runtime keeps the environment of the start of the process. */
static bool
is_set(const char *name)
{
   char value[8];
   DWORD length = GetEnvironmentVariableA(name, value, sizeof(value));

   return length >= sizeof(value) || (length > 0 && strcmp(value, "0") != 0);
}

/* vmw_screen_svga.c gives it to the driver, which tells the host of its
   version and of its process: nothing goes there. */
void
vmw_svga_winsys_host_log(struct svga_winsys_screen *sws, const char *log)
{
}

void
vmw_winsys_destroy(struct vmw_winsys_screen *vws)
{
   struct mino_screen *screen = mino_screen(vws);

   vmw_pools_cleanup(vws);
   if (vws->fence_ops)
      vws->fence_ops->destroy(vws->fence_ops);
   vmw_ioctl_cleanup(vws);
   /* The kernel takes back what is left. */
   CloseHandle(screen->device);
   for (unsigned i = 0; i < ARRAY_SIZE(screen->events); ++i)
      if (screen->events[i])
         CloseHandle(screen->events[i]);
   mtx_destroy(&vws->cs_mutex);
   cnd_destroy(&vws->cs_cond);
   mtx_destroy(&screen->mutex);
   FREE(screen);
}

static struct vmw_winsys_screen *
create(HANDLE device)
{
   struct mino_screen *screen = CALLOC_STRUCT(mino_screen);
   struct vmw_winsys_screen *vws;

   if (!screen) {
      CloseHandle(device);
      return NULL;
   }
   vws = &screen->vws;
   vws->open_count = 1;
   /* A view of a buffer stays until the buffer goes. */
   vws->cache_maps = TRUE;
   screen->device = device;
   screen->wait_each = is_set("MINO_SVGA_WAIT");
   mtx_init(&screen->mutex, mtx_plain);
   mtx_init(&vws->cs_mutex, mtx_plain);
   cnd_init(&vws->cs_cond);
   screen->events[0] = CreateEventW(NULL, TRUE, FALSE, NULL);
   if (screen->events[0] && vmw_ioctl_init(vws) && (vws->fence_ops = vmw_fence_ops_create(vws)) != NULL) {
      if (!vmw_pools_init(vws))
         /* It destroyed them, and left its pointers. */
         memset(&vws->pools, 0, sizeof(vws->pools));
      else if (vmw_winsys_screen_init_svga(vws))
         return vws;
   }
   vmw_winsys_destroy(vws);
   return NULL;
}

struct pipe_screen *
mino_svga_screen_create(void)
{
   HANDLE device = mino_device_open();
   struct vmw_winsys_screen *vws = device ? create(device) : NULL;
   struct pipe_screen *screen;

   if (!vws)
      return NULL;
   screen = svga_screen_create(&vws->base);
   if (!screen) {
      mino_log("the svga driver does not take the card");
      vmw_winsys_destroy(vws);
      return NULL;
   }
   if (mino_screen(vws)->wait_each)
      mino_log("MINO_SVGA_WAIT: each execution is waited for");
   return screen;
}

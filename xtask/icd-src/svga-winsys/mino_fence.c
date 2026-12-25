/* Mino: the fences of the `svga` driver, in the place of Mesa's vmw_fence.c
   (whose interface, vmw_fence.h, the other files use). A fence of
   \Device\Svga0 is a number that grows, of 64 bits and for the whole card: it
   is passed when the kernel has seen a number as large. Nothing to list, to
   duplicate nor to give back. */
#include "mino_device.h"

#include "pipebuffer/pb_buffer_fenced.h"
#include "util/u_inlines.h"
#include "util/u_memory.h"
#include "vmw_fence.h"

struct mino_fence {
   struct pipe_reference reference;
   uint64_t number;
};

struct mino_fence_ops {
   struct pb_fence_ops base;
   struct vmw_winsys_screen *vws;
};

static inline struct mino_fence *
mino_fence(struct pipe_fence_handle *fence)
{
   return (struct mino_fence *)fence;
}

struct pipe_fence_handle *
mino_fence_create(uint64_t number)
{
   struct mino_fence *fence = CALLOC_STRUCT(mino_fence);

   if (!fence)
      return NULL;
   pipe_reference_init(&fence->reference, 1);
   fence->number = number;
   return (struct pipe_fence_handle *)fence;
}

/* Of a Linux fence: only for a file descriptor, never given here. */
struct pipe_fence_handle *
vmw_fence_create(struct pb_fence_ops *ops, uint32_t handle, uint32_t seqno, uint32_t mask, int32_t fd)
{
   return NULL;
}

int
vmw_fence_get_fd(struct pipe_fence_handle *fence)
{
   return -1;
}

void
vmw_fence_reference(struct vmw_winsys_screen *vws, struct pipe_fence_handle **ptr, struct pipe_fence_handle *fence)
{
   struct mino_fence *old = mino_fence(*ptr);
   struct mino_fence *new = mino_fence(fence);

   if (pipe_reference(old ? &old->reference : NULL, new ? &new->reference : NULL))
      FREE(old);
   *ptr = fence;
}

/* Zero if it is passed, as Mesa wants it. No fence at all is one passed. */
int
vmw_fence_signalled(struct vmw_winsys_screen *vws, struct pipe_fence_handle *fence, unsigned flag)
{
   return !fence || mino_fence_passed(mino_screen(vws), mino_fence(fence)->number) ? 0 : -1;
}

int
vmw_fence_finish(struct vmw_winsys_screen *vws, struct pipe_fence_handle *fence, uint64_t timeout, unsigned flag)
{
   return !fence || mino_fence_wait(mino_screen(vws), mino_fence(fence)->number, timeout) ? 0 : -1;
}

static void
ops_reference(struct pb_fence_ops *ops, struct pipe_fence_handle **ptr, struct pipe_fence_handle *fence)
{
   vmw_fence_reference(((struct mino_fence_ops *)ops)->vws, ptr, fence);
}

static int
ops_signalled(struct pb_fence_ops *ops, struct pipe_fence_handle *fence, unsigned flag)
{
   return vmw_fence_signalled(((struct mino_fence_ops *)ops)->vws, fence, flag);
}

static int
ops_finish(struct pb_fence_ops *ops, struct pipe_fence_handle *fence, unsigned flag)
{
   return vmw_fence_finish(((struct mino_fence_ops *)ops)->vws, fence, PIPE_TIMEOUT_INFINITE, flag);
}

static void
ops_destroy(struct pb_fence_ops *ops)
{
   FREE(ops);
}

struct pb_fence_ops *
vmw_fence_ops_create(struct vmw_winsys_screen *vws)
{
   struct mino_fence_ops *ops = CALLOC_STRUCT(mino_fence_ops);

   if (!ops)
      return NULL;
   ops->base.destroy = ops_destroy;
   ops->base.fence_reference = ops_reference;
   ops->base.fence_signalled = ops_signalled;
   ops->base.fence_finish = ops_finish;
   ops->vws = vws;
   return &ops->base;
}

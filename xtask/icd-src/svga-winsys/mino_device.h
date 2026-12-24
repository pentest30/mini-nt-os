/* Mino: the requests of \Device\Svga0, as the winsys makes them. The kernel's
   side is the crate `abi` (abi/src/svga.rs) and drivers/video/vmsvga. */
#ifndef MINO_DEVICE_H
#define MINO_DEVICE_H

#include <windows.h>
#include <stdbool.h>
#include <stdint.h>

#include "os/os_thread.h"
#include "vmw_screen.h"

/* The screen of the process: Mesa's structure first, which its files cast. */
struct mino_screen {
   struct vmw_winsys_screen vws;
   HANDLE device;
   /* The most commands of one execution, in bytes. */
   uint32_t command_bytes;
   /* MINO_SVGA_WAIT: each execution is waited for, and its failure told with
      its size: the diagnostic mode. */
   bool wait_each;
   /* Several threads make requests at once, each waiting on an event of its
      own: those that are not in use. */
   HANDLE volatile events[8];
   /* Protects what follows. */
   mtx_t mutex;
   /* The last fence given, and the last one known to be passed. */
   uint64_t given, passed;
   /* The kernel takes nothing more from this file. */
   bool lost;
   unsigned complaints;
};

static inline struct mino_screen *
mino_screen(struct vmw_winsys_screen *vws)
{
   return (struct mino_screen *)vws;
}

/* Opens \Device\Svga0; NULL if it is not there. */
HANDLE mino_device_open(void);

/* Is `fence` passed? Asks the kernel if it was not yet. */
bool mino_fence_passed(struct mino_screen *screen, uint64_t fence);

/* Waits until `fence` is passed, `timeout_ns` at most; false if it is not. A
   card that is lost passes everything: nothing it was given will be done, and
   nobody must wait for it. */
bool mino_fence_wait(struct mino_screen *screen, uint64_t fence, uint64_t timeout_ns);

/* A fence of Mesa for the number `fence`. */
struct pipe_fence_handle *mino_fence_create(uint64_t fence);

#endif

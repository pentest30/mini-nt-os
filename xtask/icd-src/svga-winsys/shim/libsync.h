/* Mino: Linux's sync files, which \Device\Svga0 does not have
   (`have_fence_fd` is false): vmw_screen_svga.c only compiles with this. */
#ifndef MINO_LIBSYNC_H
#define MINO_LIBSYNC_H

static inline int
sync_accumulate(const char *name, int *fd1, int fd2)
{
   (void)name;
   (void)fd1;
   (void)fd2;
   return -1;
}

#endif

/* Mino: what the WGL target takes from the system layer of the `svga` driver
   (ADR-033, docs/compat/m8-carte-3d.md). */
#ifndef MINO_WINSYS_H
#define MINO_WINSYS_H

#include <windows.h>

struct pipe_context;
struct pipe_resource;
struct pipe_screen;

/* The `svga` driver on the card of the virtual machine; NULL when
   \Device\Svga0 does not open (no such card, no 3D) or does not offer what the
   driver needs. */
struct pipe_screen *mino_svga_screen_create(void);

/* Shows `resource`, a colour buffer that `screen` drew, on `hdc`. `context` is
   the caller's, or NULL. */
void mino_svga_present(struct pipe_screen *screen, struct pipe_context *context, struct pipe_resource *resource,
                       HDC hdc);

/* A line of the ICD on the debug port. */
void mino_log(const char *format, ...) __attribute__((format(printf, 1, 2)));

#endif

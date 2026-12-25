# Mino: the system layer of Mesa's `svga` driver on \Device\Svga0 (ADR-033),
# copied by `cargo xtask icd-build` to src/gallium/winsys/svga/mino. Mesa's own
# files for VMware's cards (../drm, MIT licence, VMware) do the buffers, the
# surfaces, the queries and the batches; the files here take the place of those
# that speak to Linux: vmw_screen.c, vmw_screen_ioctl.c, vmw_fence.c, vmw_msg.c.

files_svgamino = files(
  '../drm/pb_buffer_simple_fenced.c',
  '../drm/vmw_buffer.c',
  '../drm/vmw_context.c',
  '../drm/vmw_query.c',
  '../drm/vmw_screen_pools.c',
  '../drm/vmw_screen_svga.c',
  '../drm/vmw_shader.c',
  '../drm/vmw_surface.c',
  'mino_device.c',
  'mino_fence.c',
  'mino_present.c',
  'mino_screen.c',
)

libsvgamino = static_library(
  'svgamino',
  files_svgamino,
  # <io.h>: `close`, for the file descriptors of fences, which never are.
  c_args : [c_msvc_compat_args, '-include', 'io.h'],
  gnu_symbol_visibility : 'hidden',
  include_directories : [
    inc_src, inc_include, inc_gallium, inc_gallium_aux,
    # The Linux headers that ../drm includes, reduced to what it uses here.
    include_directories('shim', '../drm', '../../../drivers/svga', '../../../drivers/svga/include'),
  ],
  dependencies : [idep_mesautil],
)

# NtCreateFile, NtDeviceIoControlFile, DbgPrint.
dep_mino_ntdll = cc.find_library('ntdll')

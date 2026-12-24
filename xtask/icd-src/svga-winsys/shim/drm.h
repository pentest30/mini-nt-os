/* Mino: the types that Mesa's vmwgfx_drm.h needs; none of its requests is
   made. */
#ifndef MINO_DRM_H
#define MINO_DRM_H

#include <stdint.h>

typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef int32_t __s32;
typedef uint64_t __u64;
typedef int64_t __s64;

struct drm_event {
   __u32 type;
   __u32 length;
};

#endif

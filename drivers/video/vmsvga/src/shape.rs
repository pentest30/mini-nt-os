//! La forme d'une surface : son format, sa taille, ses niveaux et ses couches,
//! et ce qu'elle occupe dans la mémoire de l'invité. C'est de là que le
//! vérificateur ([`crate::verifier`]) sait qu'un tampon est assez grand pour
//! la surface qu'on y lie, et qu'une boîte tient dans une image.
//!
//! Dans un tampon, les images d'une surface se suivent sans trou : couche par
//! couche et, dans une couche, du plus grand niveau au plus petit ; dans une
//! image, les lignes de blocs se suivent de même.
//!
//! Pas d'IRQL propre : du calcul, sans allocation.

use crate::vmware::d3::*;

/// The largest side of an image (SVGA3D_DEVCAP_MAX_TEXTURE_WIDTH of the card
/// that VirtualBox gives), and the deepest volume.
const MAX_SIDE: u32 = 16384;
const MAX_DEPTH: u32 = 2048;

/// What a process may ask of a surface. Not among them: the flags that change
/// how it lies in its memory (MOB_PITCH, ALIGN16), that show it on a screen
/// (SCREENTARGET: the presentation is not the process's, ADR-033), and those
/// of video.
const FLAGS: u32 = SURFACE_CUBEMAP
    | SURFACE_HINT_STATIC
    | SURFACE_HINT_DYNAMIC
    | SURFACE_HINT_INDEXBUFFER
    | SURFACE_HINT_VERTEXBUFFER
    | SURFACE_HINT_TEXTURE
    | SURFACE_HINT_RENDERTARGET
    | SURFACE_HINT_DEPTHSTENCIL
    | SURFACE_HINT_WRITEONLY
    | SURFACE_VOLUME
    | SURFACE_1D
    | SURFACE_ARRAY
    | SURFACE_BIND_VERTEX_BUFFER
    | SURFACE_BIND_INDEX_BUFFER
    | SURFACE_BIND_CONSTANT_BUFFER
    | SURFACE_BIND_SHADER_RESOURCE
    | SURFACE_BIND_RENDER_TARGET
    | SURFACE_BIND_DEPTH_STENCIL
    | SURFACE_BIND_STREAM_OUTPUT
    | SURFACE_STAGING_UPLOAD
    | SURFACE_STAGING_DOWNLOAD
    | SURFACE_HINT_INDIRECT_UPDATE
    | SURFACE_TRANSFER_FROM_BUFFER;

/// A surface as a process asks for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Description {
    pub flags: u32,
    pub format: u32,
    /// In pixels; of a buffer, its size in bytes, 1 and 1.
    pub size: [u32; 3],
    pub levels: u32,
    /// The faces of a cube count as layers.
    pub layers: u32,
}

/// A surface that can exist: [`Shape::new`] checked it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    description: Description,
    bytes: u32,
}

/// A part of an image: x, y, z, then width, height and depth, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub origin: [u32; 3],
    pub size: [u32; 3],
}

impl Region {
    /// Of the six words of an SVGA3dBox; `None` if there are fewer.
    pub fn from_words(words: &[u32]) -> Option<Self> {
        let &[x, y, z, width, height, depth] = words.first_chunk()?;
        Some(Self { origin: [x, y, z], size: [width, height, depth] })
    }
}

/// The side of a block of `format`, in pixels, and its size in bytes; `None`
/// for a format that no surface of a process may have.
fn block(format: u32) -> Option<(u32, u32)> {
    let &(side, bytes) = FORMAT_BLOCKS.get(usize::try_from(format).ok()?)?;
    (bytes != 0).then_some((u32::from(side), u32::from(bytes)))
}

impl Shape {
    /// `description` checked: a format whose blocks are known, flags of the
    /// list, sizes that go together, and a total that fits 32 bits. `None`
    /// otherwise.
    pub fn new(description: Description) -> Option<Self> {
        let Description { flags, format, size: [width, height, depth], levels, layers } = description;
        block(format)?;
        if flags & !FLAGS != 0 || width == 0 || height == 0 || depth == 0 || levels == 0 || layers == 0 {
            return None;
        }
        let fits = if format == FORMAT_BUFFER {
            [height, depth, levels, layers] == [1; 4] && flags & (SURFACE_CUBEMAP | SURFACE_VOLUME) == 0
        } else {
            width <= MAX_SIDE
                && height <= MAX_SIDE
                && depth <= MAX_DEPTH
                && layers <= MAX_LAYERS
                // Down to one pixel, no further.
                && levels <= 32 - width.max(height).max(depth).leading_zeros()
                && (depth == 1 || flags & SURFACE_VOLUME != 0 && layers == 1)
                && (flags & SURFACE_CUBEMAP == 0 || width == height && depth == 1 && layers % 6 == 0)
        };
        if !fits {
            return None;
        }
        let mut shape = Self { description, bytes: 0 };
        let layer = (0..levels).try_fold(0u64, |total, level| total.checked_add(shape.image_bytes(level)?))?;
        shape.bytes = u32::try_from(layer.checked_mul(layers.into())?).ok()?;
        Some(shape)
    }

    pub fn description(&self) -> &Description {
        &self.description
    }

    /// What all its images take in the guest's memory.
    pub fn bytes(&self) -> u32 {
        self.bytes
    }

    pub fn is_buffer(&self) -> bool {
        self.description.format == FORMAT_BUFFER
    }

    /// Its images: the levels of the layer 0, then those of the layer 1…
    pub fn images(&self) -> u32 {
        self.description.levels * self.description.layers
    }

    /// The level of the image `image`; `None` if there is no such image.
    pub fn level_of(&self, image: u32) -> Option<u32> {
        (image < self.images()).then(|| image % self.description.levels)
    }

    /// The size of an image of the level `level`, in pixels.
    fn level_size(&self, level: u32) -> [u32; 3] {
        self.description.size.map(|side| (side >> level).max(1))
    }

    /// `size` pixels in blocks: a block that is not full counts.
    fn in_blocks(&self, [width, height, depth]: [u32; 3]) -> [u64; 3] {
        let (side, _) = FORMAT_BLOCKS[self.description.format as usize];
        [width.div_ceil(side.into()).into(), height.div_ceil(side.into()).into(), depth.into()]
    }

    fn image_bytes(&self, level: u32) -> Option<u64> {
        let [columns, lines, planes] = self.in_blocks(self.level_size(level));
        let bytes = u64::from(FORMAT_BLOCKS[self.description.format as usize].1);
        columns.checked_mul(lines)?.checked_mul(planes)?.checked_mul(bytes)
    }

    /// `region` is not empty and lies in an image of the level `level`, whose
    /// last blocks count as full: a level of 2 pixels has a block of 4.
    pub fn contains(&self, level: u32, region: &Region) -> bool {
        let (side, _) = FORMAT_BLOCKS[self.description.format as usize];
        let [width, height, depth] = self.level_size(level);
        let limits = [width.next_multiple_of(side.into()), height.next_multiple_of(side.into()), depth];
        (0..3).all(|axis| {
            region.size[axis] != 0
                && u64::from(region.origin[axis]) + u64::from(region.size[axis]) <= u64::from(limits[axis])
        })
    }

    /// The bytes that the pixels of `region` span in a buffer whose lines are
    /// `pitch` bytes apart and its planes `slice_pitch`: up to the last byte
    /// of the last line.
    pub fn span(&self, region: &Region, pitch: u32, slice_pitch: u32) -> Option<u64> {
        let [columns, lines, planes] = self.in_blocks(region.size);
        let bytes = u64::from(FORMAT_BLOCKS[self.description.format as usize].1);
        let last_plane = planes.checked_sub(1)?.checked_mul(slice_pitch.into())?;
        let last_line = lines.checked_sub(1)?.checked_mul(pitch.into())?;
        last_plane.checked_add(last_line)?.checked_add(columns.checked_mul(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DXT1: u32 = 15;
    const NV12: u32 = 44;

    fn texture(format: u32, size: [u32; 3], levels: u32, layers: u32) -> Description {
        Description { flags: SURFACE_BIND_SHADER_RESOURCE, format, size, levels, layers }
    }

    fn buffer(bytes: u32) -> Description {
        texture(FORMAT_BUFFER, [bytes, 1, 1], 1, 1)
    }

    fn region(origin: [u32; 3], size: [u32; 3]) -> Region {
        Region { origin, size }
    }

    #[test]
    fn a_surface_takes_the_bytes_of_all_its_images() {
        let bytes = |description| Shape::new(description).expect("a shape").bytes();
        assert_eq!(bytes(texture(FORMAT_B8G8R8A8_UNORM, [256, 256, 1], 1, 1)), 256 * 256 * 4);
        assert_eq!(bytes(texture(FORMAT_B8G8R8A8_UNORM, [4, 2, 1], 3, 2)), 2 * 4 * (8 + 2 + 1));
        // 8 × 8, 4 × 4, 2 × 2 and 1 × 1 pixels: 4, 1, 1 and 1 blocks of 8 bytes.
        assert_eq!(bytes(texture(DXT1, [8, 8, 1], 4, 1)), 7 * 8);
        assert_eq!(bytes(buffer(12345)), 12345);
        let volume = Description { flags: SURFACE_VOLUME, ..texture(FORMAT_B8G8R8A8_UNORM, [4, 4, 4], 2, 1) };
        assert_eq!(bytes(volume), 4 * (64 + 8));
    }

    #[test]
    fn a_surface_that_cannot_exist_is_refused() {
        let good = texture(FORMAT_B8G8R8A8_UNORM, [16, 16, 1], 5, 6);
        assert!(Shape::new(good).is_some());
        for bad in [
            Description { format: 0, ..good },
            Description { format: 23, ..good },
            Description { format: NV12, ..good },
            Description { format: FORMAT_BLOCKS.len() as u32, ..good },
            Description { format: u32::MAX, ..good },
            Description { size: [0, 16, 1], ..good },
            Description { size: [16, 0, 1], ..good },
            Description { size: [16, 16, 0], ..good },
            Description { size: [MAX_SIDE + 1, 16, 1], ..good },
            Description { size: [16, u32::MAX, 1], ..good },
            // Deep without being a volume, or a volume with layers.
            Description { size: [16, 16, 2], layers: 1, ..good },
            Description { size: [16, 16, 2], flags: SURFACE_VOLUME, ..good },
            Description { levels: 0, ..good },
            Description { levels: 6, ..good },
            Description { levels: u32::MAX, ..good },
            Description { layers: 0, ..good },
            Description { layers: MAX_LAYERS + 1, ..good },
            // A cube of 5 faces, and one that is not square.
            Description { flags: SURFACE_CUBEMAP, layers: 5, ..good },
            Description { flags: SURFACE_CUBEMAP, size: [16, 8, 1], ..good },
            // MOB_PITCH, SCREENTARGET, ALIGN16 and VADECODE.
            Description { flags: 1 << 12, ..good },
            Description { flags: 1 << 16, ..good },
            Description { flags: 1 << 17, ..good },
            Description { flags: 1 << 31, ..good },
            Description { size: [64, 2, 1], ..buffer(64) },
            Description { levels: 2, ..buffer(64) },
            Description { layers: 2, ..buffer(64) },
            // 16384 × 16384 × 16 bytes: 4 GiB.
            texture(FORMAT_R32G32B32A32_FLOAT, [MAX_SIDE, MAX_SIDE, 1], 1, 1),
        ] {
            assert_eq!(Shape::new(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_region_stays_in_its_image() {
        let shape = Shape::new(texture(FORMAT_B8G8R8A8_UNORM, [16, 8, 1], 5, 1)).expect("a shape");
        assert!(shape.contains(0, &region([0, 0, 0], [16, 8, 1])));
        assert!(shape.contains(0, &region([15, 7, 0], [1, 1, 1])));
        assert!(shape.contains(4, &region([0, 0, 0], [1, 1, 1])));
        for (level, bad) in [
            (0, region([0, 0, 0], [17, 8, 1])),
            (0, region([1, 0, 0], [16, 8, 1])),
            (0, region([0, 0, 1], [1, 1, 1])),
            (0, region([0, 0, 0], [0, 8, 1])),
            (0, region([0, 0, 0], [16, 8, 0])),
            (0, region([u32::MAX, 0, 0], [2, 1, 1])),
            (0, region([1, 0, 0], [u32::MAX, 1, 1])),
            (1, region([0, 0, 0], [16, 8, 1])),
        ] {
            assert!(!shape.contains(level, &bad), "{level} {bad:?}");
        }
        // The level 2 of an 8 × 8 texture has 2 × 2 pixels, in one block.
        let compressed = Shape::new(texture(DXT1, [8, 8, 1], 4, 1)).expect("a shape");
        assert!(compressed.contains(2, &region([0, 0, 0], [4, 4, 1])));
        assert!(!compressed.contains(2, &region([0, 0, 0], [5, 4, 1])));
    }

    #[test]
    fn the_images_go_by_layer_then_by_level() {
        let shape = Shape::new(texture(FORMAT_B8G8R8A8_UNORM, [16, 16, 1], 3, 2)).expect("a shape");
        assert_eq!([0, 2, 3, 5, 6].map(|image| shape.level_of(image)), [Some(0), Some(2), Some(0), Some(2), None]);
        assert_eq!(shape.level_of(u32::MAX), None);
    }

    #[test]
    fn a_span_goes_to_the_last_byte_of_the_last_line() {
        let shape = Shape::new(texture(FORMAT_B8G8R8A8_UNORM, [16, 16, 1], 1, 1)).expect("a shape");
        assert_eq!(shape.span(&region([0, 0, 0], [4, 3, 1]), 100, 0), Some(2 * 100 + 16));
        assert_eq!(shape.span(&region([0, 0, 0], [4, 3, 2]), 100, 1000), Some(1000 + 2 * 100 + 16));
        let far = shape.span(&region([0, 0, 0], [4, u32::MAX, u32::MAX]), u32::MAX, u32::MAX);
        assert!(far.is_none_or(|bytes| bytes > u64::from(u32::MAX)));
        assert_eq!(shape.span(&region([0, 0, 0], [4, 0, 1]), 100, 0), None);
    }
}

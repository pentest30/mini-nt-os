//! The card of the virtual machine in the ICD (ADR-033): Mesa's `svga`
//! driver over `\Device\Svga0`, beside llvmpipe, which draws where the
//! device does not open (no such card, no 3D, `GALLIUM_DRIVER=llvmpipe`).
//!
//! The driver and most of its system layer are Mesa's own files (VMware,
//! MIT), changed by [`PATCHES`]. What spoke to Linux's driver is Mino's:
//! `xtask/icd-src/svga-winsys/` ([`FILES`]), copied into Mesa's tree. Both
//! are part of the ICD's stamp.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::Patch;
use crate::Result;

/// Where [`FILES`] go in Mesa's tree.
const WINSYS: &str = "src/gallium/winsys/svga/mino";

macro_rules! winsys {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../icd-src/svga-winsys/", $name)))),*]
    };
}

/// Mino's system layer of the `svga` driver, by name in [`WINSYS`].
const FILES: &[(&str, &str)] = winsys![
    "meson.build",
    "mino_device.c",
    "mino_device.h",
    "mino_fence.c",
    "mino_present.c",
    "mino_screen.c",
    "mino_winsys.h",
    "shim/drm.h",
    "shim/libsync.h",
    "shim/sys/ioctl.h",
    "shim/sys/mman.h",
    "shim/xf86drm.h",
];

/// A file's text whatever the checkout made of its line ends: the ICD's
/// stamp is the same on each host.
fn text(file: &str) -> String {
    file.replace("\r\n", "\n")
}

/// What the ICD's stamp takes of [`FILES`].
pub fn digest() -> String {
    let all: String = FILES.iter().map(|(name, file)| format!("{name}\0{}\0", text(file))).collect();
    crate::userland::digest(all.as_bytes())
}

/// Copies [`FILES`] into Mesa's tree. A file that has not changed keeps its
/// date: Ninja compiles only what did.
pub fn copy_winsys(mesa: &Path) -> Result<()> {
    for (name, file) in FILES {
        let path = mesa.join(WINSYS).join(name);
        let wanted = text(file);
        if fs::read_to_string(&path).is_ok_and(|there| there == wanted) {
            continue;
        }
        let parent = path.parent().expect("a directory");
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        fs::write(&path, wanted).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Mesa's tree, made to draw through `\Device\Svga0`.
pub const PATCHES: &[Patch] = &[
    // The build: Mesa takes the driver on this platform, without a system
    // layer.
    Patch {
        file: "src/gallium/meson.build",
        from: "     subdir('winsys/svga/drm')\n  endif\n",
        to: "     subdir('winsys/svga/drm')\n  else\n     subdir('winsys/svga/mino')\n  endif\n",
        count: 1,
    },
    Patch {
        file: "src/gallium/drivers/svga/meson.build",
        from: "  svga_deps += libsvgadrm\nendif\n",
        to: "  svga_deps += libsvgadrm\nelse\n  svga_deps += libsvgamino\nendif\n",
        count: 1,
    },
    Patch {
        file: "src/gallium/drivers/svga/meson.build",
        from: "  link_with : svga_deps,\n",
        to: "  link_with : svga_deps,\n  dependencies : with_platform_windows ? [dep_mino_ntdll] : [],\n",
        count: 1,
    },
    Patch {
        file: "src/gallium/targets/wgl/meson.build",
        from: "driver_d3d12, driver_zink, ",
        to: "driver_d3d12, driver_zink, driver_svga, ",
        count: 1,
    },
    // The choice of the driver: the card first, then Mesa's order (llvmpipe).
    // GALLIUM_DRIVER names one, LIBGL_ALWAYS_SOFTWARE leaves the card out.
    Patch {
        file: WGL,
        from: "static const char *created_driver_name = NULL;\n",
        to: "#ifdef GALLIUM_VMWGFX\n/* Mino: the card of the virtual machine, through \\Device\\Svga0. */\n\
             #include \"svga/mino/mino_winsys.h\"\nstatic boolean use_svga = FALSE;\n#endif\n\n\
             static const char *created_driver_name = NULL;\n",
        count: 1,
    },
    Patch {
        file: WGL,
        from: "   struct pipe_screen* screen = NULL;\n\n",
        to: "   struct pipe_screen* screen = NULL;\n\n#ifdef GALLIUM_VMWGFX\n   \
             if (strcmp(driver, \"svga\") == 0) {\n      screen = mino_svga_screen_create();\n      \
             if (screen)\n         use_svga = TRUE;\n   }\n#endif\n",
        count: 1,
    },
    Patch {
        file: WGL,
        from: "      debug_get_option(\"GALLIUM_DRIVER\", \"\"),\n",
        to: "      debug_get_option(\"GALLIUM_DRIVER\", \"\"),\n#ifdef GALLIUM_VMWGFX\n      \
             sw_only ? \"\" : \"svga\",\n#endif\n",
        count: 1,
    },
    Patch {
        file: WGL,
        from: "#ifdef GALLIUM_LLVMPIPE\n   if (use_llvmpipe) {\n",
        to: "#ifdef GALLIUM_VMWGFX\n   if (use_svga) {\n      mino_svga_present(screen, ctx, res, hDC);\n      \
             return;\n   }\n#endif\n\n#ifdef GALLIUM_LLVMPIPE\n   if (use_llvmpipe) {\n",
        count: 1,
    },
    // The kernel's limit of one execution (`vmsvga::verifier::MAX_BYTES`).
    Patch {
        file: "src/gallium/winsys/svga/drm/vmw_context.c",
        from: "#define VMW_COMMAND_SIZE (64*1024)\n",
        to: "#define VMW_COMMAND_SIZE (64*1024 - 64) /* Mino: the most of one execution of \\Device\\Svga0 */\n",
        count: 1,
    },
    // Without SURFACE_DMA there is no pool of DMA buffers: Mesa only asserts
    // that nobody asks for one, which a want of memory does.
    Patch {
        file: "src/gallium/winsys/svga/drm/vmw_screen_svga.c",
        from: "   assert(provider);\n   buffer = provider->create_buffer(provider, size, &desc.pb_desc);\n\n",
        to: "   /* Mino: no pool of DMA buffers without `have_gb_dma`. */\n   if (!provider)\n      return NULL;\n   \
             buffer = provider->create_buffer(provider, size, &desc.pb_desc);\n\n",
        count: 1,
    },
    // The image of a window is a surface shared with the window system, on
    // Linux: its memory comes from a pool without fences, and a read took
    // what the card had not written yet. Mino shares none.
    Patch {
        file: "src/gallium/winsys/svga/drm/vmw_screen_svga.c",
        from: "   surface->shared = !!(usage & SVGA_SURFACE_USAGE_SHARED);\n",
        to: "   /* Mino: no surface is shared; one that is would be read without waiting for the card. */\n   \
             surface->shared = FALSE;\n",
        count: 1,
    },
    // A program that asks again and again whether a query is over: on a card
    // that is lost its state never changes, and only its fence is passed.
    Patch {
        file: "src/gallium/drivers/svga/svga_pipe_query.c",
        from: "       queryState == SVGA3D_QUERYSTATE_NEW) {\n      if (!wait)\n         return false;\n",
        to: "       queryState == SVGA3D_QUERYSTATE_NEW) {\n      \
             /* Mino: a lost card passes the fence and never ends the query. */\n      \
             if (!wait && sws->fence_signalled(sws, sq->fence, SVGA_FENCE_FLAG_QUERY) != 0)\n         \
             return false;\n",
        count: 1,
    },
    // The two commands that the driver gives with Direct3D 10 and that the
    // kernel's list has not (`vmsvga::verifier`): the first is a hint, the
    // second is what PRED_COPY_REGION does.
    Patch {
        file: "src/gallium/drivers/svga/svga_resource_buffer_upload.c",
        from: "   if (sbuf->dma.flags.discard) {\n      struct svga_3d_invalidate_gb_image *cicmd",
        to: "   /* Mino: INVALIDATE_GB_IMAGE only tells that the old contents are not\n    \
             * wanted; \\Device\\Svga0 does not take it. */\n   \
             if (0 && sbuf->dma.flags.discard) {\n      struct svga_3d_invalidate_gb_image *cicmd",
        count: 1,
    },
    // Mesa gives a free buffer back after 0.1 s without a use. A slow frame
    // takes longer: a game of 2 000 small draws a frame lost its buffers before
    // it needed them again, and spent more than a third of its time to have the
    // kernel make others, which slowed it further
    // (docs/compat/m8-carte-3d.md). 64 MiB of them at most, as before.
    Patch {
        file: "src/gallium/winsys/svga/drm/vmw_screen_pools.c",
        from: "      pb_cache_manager_create(vws->pools.gmr, 100000, 2.0f,\n",
        to: "      /* Mino: 2 s, not 0.1 s, which a slow frame takes. */\n      \
             pb_cache_manager_create(vws->pools.gmr, 2000000, 2.0f,\n",
        count: 1,
    },
    // The driver rounds a buffer's size up to a power of two, and updates only
    // the program's part. VirtualBox updates a whole buffer at once, but a part
    // of one after its GPU has done all that comes before: some 0.4 ms at each
    // DrawPrimitiveUP of Direct3D 9, which throws away a buffer of 192 bytes in
    // 256 (docs/compat/m8-carte-3d.md). The rest of the buffer goes too, up to
    // 256 KiB of it: some 0.17 ms by what D3D3.EXE measures between 64 KiB and
    // 1 MiB, less than the wait.
    Patch {
        file: "src/gallium/drivers/svga/svga_resource_buffer_upload.c",
        from: "         box->d = 1;\n\n         assert(box->x <= sbuf->b.width0);\n         \
               assert(box->x + box->w <= sbuf->b.width0);\n",
        to: "         box->d = 1;\n\n         assert(box->x <= sbuf->b.width0);\n         \
             assert(box->x + box->w <= sbuf->b.width0);\n\n         \
             /* Mino: all that the program has of the buffer: all that the card has\n          \
             * too. VirtualBox waits for its GPU before it updates a part. */\n         \
             if (box->w == sbuf->b.width0 && sbuf->key.size.width - box->w <= 256 * 1024)\n            \
             box->w = sbuf->key.size.width;\n",
        count: 1,
    },
    Patch {
        file: "src/gallium/drivers/svga/svga_pipe_blit.c",
        from: "   struct svga_texture *dtex, *stex;\n\n   \
               /* Mimic the format tests in util_can_blit_via_copy_region(), but\n    \
               * skip the other tests that have already been performed.\n    */\n   \
               if (blit_info->src.format != blit_info->dst.format) {\n      \
               const struct util_format_description *src_desc, *dst_desc;\n\n      \
               src_desc = util_format_description(blit_info->src.resource->format);\n",
        to: "   struct svga_texture *dtex, *stex;\n\n   \
             /* Mino: \\Device\\Svga0 does not take SURFACE_COPY, a command of before\n    \
             * Direct3D 10: what PRED_COPY_REGION does not copy is drawn. */\n   \
             if (svga_have_vgpu10(svga))\n      return false;\n\n   \
             /* Mimic the format tests in util_can_blit_via_copy_region(), but\n    \
             * skip the other tests that have already been performed.\n    */\n   \
             if (blit_info->src.format != blit_info->dst.format) {\n      \
             const struct util_format_description *src_desc, *dst_desc;\n\n      \
             src_desc = util_format_description(blit_info->src.resource->format);\n",
        count: 1,
    },
    Patch {
        file: "src/gallium/drivers/svga/svga_surface.c",
        from: r"            if (src_tex->b.nr_samples > 1) {
               unsigned subResource = j * numMipLevels + i;
               svga_texture_copy_region(svga, src_tex->handle,
                                        subResource, 0, 0, zoffset,
                                        dst, subResource, 0, 0, 0,
                                        src_tex->b.width0, src_tex->b.height0, depth);
",
        to: r"            /* Mino: always so with Direct3D 10: \Device\Svga0 does not
             * take SURFACE_COPY. The places of the image in the two
             * surfaces, which may not have the same levels and layers. */
            if (svga_have_vgpu10(svga)) {
               svga_texture_copy_region(svga, src_tex->handle,
                                        (j + layeroffset) *
                                           (src_tex->b.last_level + 1) + miplevel,
                                        0, 0, zoffset,
                                        dst, j * numMipLevels + i, 0, 0, 0,
                                        u_minify(src_tex->b.width0, miplevel),
                                        u_minify(src_tex->b.height0, miplevel),
                                        depth);
",
        count: 1,
    },
];

/// The WGL driver of Mesa: which Gallium driver draws, and its frames.
const WGL: &str = "src/gallium/targets/wgl/wgl.c";

/// The directories of Mesa's tree that VMware wrote, now in the DLL.
const VMWARE: [&str; 4] = [
    "src/gallium/drivers/svga",
    "src/gallium/drivers/svga/include",
    "src/gallium/drivers/svga/svgadump",
    "src/gallium/winsys/svga/drm",
];

/// The notice of the `svga` driver for the disk (`SVGA.TXT`): the copyright
/// lines of its files, each licence text once. MIT asks for both in each
/// copy, and Mesa's own notice names other holders.
pub fn licence(mesa: &Path) -> Result<String> {
    let mut texts = Vec::new();
    for dir in VMWARE {
        let dir = mesa.join(dir);
        let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if path.extension().is_some_and(|kind| kind == "c" || kind == "h") {
                texts.push(fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?);
            }
        }
    }
    let notices = notices(texts.iter().map(String::as_str));
    if notices.is_empty() {
        return Err(format!("no licence notice in {} of {}", VMWARE.join(", "), mesa.display()));
    }
    Ok(format!(
        "The driver of VMware's SVGA II card in the ICD of Mino: Mesa's\n{}.\nMino changed some of these files \
         (xtask/src/icd/svga.rs) and wrote those of\n{WINSYS} (Apache License 2.0, as Mino).\n\n{notices}",
        VMWARE.join(",\n")
    ))
}

/// Of each file, the first comment that has a copyright and a permission:
/// the copyright lines sorted, before the licence they share.
fn notices<'a>(files: impl Iterator<Item = &'a str>) -> String {
    let mut by_licence: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in files {
        let comments = file.split("/*").skip(1).filter_map(|rest| rest.split_once("*/").map(|(comment, _)| comment));
        let Some(comment) = comments.into_iter().find(|text| text.contains("Copyright") && text.contains(PERMISSION))
        else {
            continue;
        };
        let line = |line: &str| line.trim_matches(|c: char| c.is_whitespace() || c == '*').to_string();
        let words = comment.lines().map(line).collect::<Vec<_>>().join(" ");
        let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
        let (copyright, licence) = words.split_at(words.find(PERMISSION).expect("contained above"));
        by_licence.entry(licence.to_string()).or_default().insert(copyright.trim().to_string());
    }
    let notice = |(licence, copyrights): (&String, &BTreeSet<String>)| {
        let copyrights: String = copyrights.iter().map(|line| format!("{line}\n")).collect();
        format!("{copyrights}\n{}\n", wrap(licence))
    };
    by_licence.iter().map(notice).collect::<Vec<_>>().join("\n")
}

const PERMISSION: &str = "Permission is hereby granted";

/// `text` in lines of 78 characters at most.
fn wrap(text: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.len() + word.len() < 78 => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_string()),
        }
    }
    lines.join("\n")
}

/// Checks that the DLL has both drivers: the name that its system layer
/// opens, and the renderer strings of `svga` and of llvmpipe. A build
/// option or a patch that no longer does its work would otherwise leave an
/// ICD that never tries the card, or that has nothing to draw without it.
pub fn check(dll: &[u8]) -> Result<()> {
    let device: Vec<u8> = r"\Device\Svga0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let missing: Vec<&str> =
        [(&device[..], r"the name \Device\Svga0"), (b"SVGA3D; ", "the svga driver"), (b"llvmpipe (LLVM ", "llvmpipe")]
            .into_iter()
            .filter(|(bytes, _)| !dll.windows(bytes.len()).any(|window| window == *bytes))
            .map(|(_, what)| what)
            .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("the ICD lacks {}", missing.join(" and ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command limit that Mesa is given is the kernel's: a larger batch
    /// would be refused whole.
    #[test]
    fn the_batches_of_mesa_fit_an_execution() {
        let verifier = include_str!("../../../drivers/video/vmsvga/src/verifier.rs");
        assert!(verifier.contains("pub const MAX_BYTES: usize = 64 * 1024 - 64;"), "the kernel's limit changed");
        let patch = PATCHES.iter().find(|patch| patch.file.ends_with("vmw_context.c")).unwrap();
        assert!(patch.to.starts_with("#define VMW_COMMAND_SIZE (64*1024 - 64) "));
    }

    /// The numbers and the sizes that the winsys writes by hand are those of
    /// `abi::svga`.
    #[test]
    fn the_winsys_makes_the_requests_of_the_abi() {
        let (_, device) = FILES.iter().find(|(name, _)| *name == "mino_device.c").unwrap();
        let abi = include_str!("../../../abi/src/svga.rs");
        for (function, name) in [
            "GET_PARAMETER",
            "GET_CAPABILITIES",
            "CREATE_CONTEXT",
            "DESTROY_CONTEXT",
            "CREATE_BUFFER",
            "DESTROY_BUFFER",
            "CREATE_SURFACE",
            "DESTROY_SURFACE",
            "EXECUTE",
            "WAIT_FENCE",
            "QUERY_FENCE",
        ]
        .iter()
        .enumerate()
        {
            assert!(device.contains(&format!("   {name} = SVGA({function}),")), "{name} of the winsys");
            assert!(
                abi.contains(&format!("pub const IOCTL_SVGA_{name}: u32 = svga_control({function});")),
                "{name} of the ABI"
            );
        }
    }

    #[test]
    fn the_winsys_is_copied_once() {
        let mesa = std::env::temp_dir().join(format!("mino-icd-svga-{}", std::process::id()));
        let _ = fs::remove_dir_all(&mesa);
        copy_winsys(&mesa).unwrap();
        let build = mesa.join(WINSYS).join("meson.build");
        let copied = fs::read_to_string(&build).unwrap();
        assert!(copied.contains("'mino_device.c',") && !copied.contains('\r'));
        assert!(mesa.join(WINSYS).join("shim/sys/ioctl.h").is_file());
        // Each C file that the build names is one of the copied files.
        for line in copied.lines().filter_map(|line| line.trim().strip_prefix("'mino_")) {
            let name = format!("mino_{}", line.trim_end_matches("',"));
            assert!(FILES.iter().any(|(file, _)| *file == name), "{name}");
        }
        let date = fs::metadata(&build).unwrap().modified().unwrap();
        copy_winsys(&mesa).unwrap();
        assert_eq!(fs::metadata(&build).unwrap().modified().unwrap(), date, "Ninja has nothing to compile");
        fs::write(&build, "changed").unwrap();
        copy_winsys(&mesa).unwrap();
        assert_eq!(fs::read_to_string(&build).unwrap(), copied);
        let _ = fs::remove_dir_all(&mesa);
    }

    #[test]
    fn the_notices_name_each_holder_and_each_licence_once() {
        let files = [
            "/**********\n * Copyright 2009 VMware, Inc.  All rights reserved.\n *\n * Permission is hereby granted, free\n \
             * of charge.\n **********/\nint a;",
            "/* a file */\n/* Copyright 2008 VMware, Inc.  All rights reserved.\n   Permission is hereby granted, \
             free of charge. */",
            "/* Copyright 2016 VMware, Inc.\n * Permission is hereby granted, with a condition. */",
            "/* dummy file */",
        ];
        assert_eq!(
            notices(files.into_iter()),
            "Copyright 2008 VMware, Inc. All rights reserved.\nCopyright 2009 VMware, Inc. All rights reserved.\n\n\
             Permission is hereby granted, free of charge.\n\n\
             Copyright 2016 VMware, Inc.\n\nPermission is hereby granted, with a condition.\n"
        );
        assert_eq!(wrap(&"word ".repeat(40)).lines().map(str::len).max(), Some(74));
    }

    #[test]
    fn an_icd_without_one_of_its_drivers_is_refused() {
        let device: Vec<u8> = r"\Device\Svga0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let both = [&device[..], b"SVGA3D; %s", b"llvmpipe (LLVM 11"].concat();
        assert_eq!(check(&both), Ok(()));
        assert!(check(b"llvmpipe (LLVM 11").unwrap_err().contains(r"\Device\Svga0 and the svga driver"));
        let without = [&device[..], b"SVGA3D; %s"].concat();
        assert_eq!(check(&without).unwrap_err(), "the ICD lacks llvmpipe");
    }
}

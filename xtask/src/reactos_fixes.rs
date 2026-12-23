//! The fixes that Mino applies to the pinned ReactOS binaries (ADR-032).
//!
//! `third_party/reactos/` keeps the files as ReactOS published them. A fix
//! goes to a copy, in `target/xtask/reactos-fixes/`, which the system disks
//! take in place of the pinned file ([`apply`], next to the Mino layer of the
//! hives, `userland::layer_hives`). Only a defect of ReactOS that the kernel
//! cannot correct on its side of the ABI has a fix here; each one says what
//! the function should do, and where the defect is reported.
//!
//! A fix names its file by SHA-256: another version of ReactOS stops the
//! build until the fix is looked at again. It replaces code by code of the
//! same length, written for Mino (no byte of ReactOS is copied here), where no
//! base relocation points; the image's checksum follows, since `smss` checks
//! that of each KnownDLL (LdrVerifyImageMatchesChecksum).

use std::fs;
use std::ops::Range;
use std::path::PathBuf;

use crate::userland::digest;
use crate::{Result, Workspace};

/// A defect of a file of `system32`, corrected.
struct Fix {
    /// The file, in capitals as on the system disk.
    file: &'static str,
    /// The SHA-256 of the pinned file.
    sha256: &'static str,
    /// The defect and where ReactOS knows of it, for the build's output.
    what: &'static str,
    /// The code replaced: its RVAs, then what goes there, filled up with NOPs.
    replaced: Range<u32>,
    code: &'static [&'static [u8]],
}

/// EnumDisplayDevicesA writes the fields that the caller's `cb` covers, and
/// no others: `DISPLAY_DEVICEA` had no `DeviceID` nor `DeviceKey` before
/// NT 5 (168 bytes instead of 424), and programs built for it still pass that
/// size. ReactOS (`win32ss/user/user32/misc/display.c`, 0.4.16 and its master
/// branch of 2026-12-23) writes both fields whatever `cb` says, 256 bytes past
/// the end: on the stack, over the return address. In C, what the code below
/// does before each of the two conversions (as `user32` of Wine does):
///
/// ```c
/// if (lpDisplayDevice->cb >= FIELD_OFFSET(DISPLAY_DEVICEA, DeviceKey)) // DeviceID whole
///     WideCharToMultiByte(CP_ACP, 0, DisplayDeviceW.DeviceID, -1, lpDisplayDevice->DeviceID, 128, NULL, NULL);
/// if (lpDisplayDevice->cb >= sizeof(DISPLAY_DEVICEA)) // DeviceKey whole
///     WideCharToMultiByte(CP_ACP, 0, DisplayDeviceW.DeviceKey, -1, lpDisplayDevice->DeviceKey, 128, NULL, NULL);
/// ```
///
/// `esi` is `lpDisplayDevice`; 0x2CFC9 frees the name and returns `ebx`, the
/// result; 0x72580 is WideCharToMultiByte. The pushes take the place of the
/// moves to the arguments' area, which left no room for the comparisons.
const ENUM_DISPLAY_DEVICES_A: Fix = Fix {
    file: "USER32.DLL",
    sha256: "8ddd64afb96b576f899e3d73ea3a44355474f6c74a3ccd3ff75caa696b711958",
    what: "EnumDisplayDevicesA wrote past a DISPLAY_DEVICEA of NT 4 (CORE-12989)",
    replaced: 0x2D096..0x2D12E,
    code: &[
        &[0x81, 0x3E, 0x28, 0x01, 0x00, 0x00], // cmp dword ptr [esi], 0x128: `cb` covers DeviceID?
        &[0x0F, 0x82, 0x27, 0xFF, 0xFF, 0xFF], // jb 0x2CFC9
        &[0x6A, 0x00],                         // push NULL
        &[0x6A, 0x00],                         // push NULL
        &[0x68, 0x80, 0x00, 0x00, 0x00],       // push 128
        &[0x8D, 0x86, 0xA8, 0x00, 0x00, 0x00], // lea eax, [esi + 0xa8]: lpDisplayDevice->DeviceID
        &[0x50],                               // push eax
        &[0x6A, 0xFF],                         // push -1
        &[0x8D, 0x85, 0xE8, 0xFD, 0xFF, 0xFF], // lea eax, [ebp - 0x218]: DisplayDeviceW.DeviceID
        &[0x50],                               // push eax
        &[0x6A, 0x00],                         // push 0
        &[0x6A, 0x00],                         // push CP_ACP
        &[0xE8, 0xBC, 0x54, 0x04, 0x00],       // call WideCharToMultiByte
        &[0x81, 0x3E, 0xA8, 0x01, 0x00, 0x00], // cmp dword ptr [esi], 0x1a8: `cb` covers DeviceKey?
        &[0x0F, 0x82, 0xF9, 0xFE, 0xFF, 0xFF], // jb 0x2CFC9
        &[0x6A, 0x00],                         // push NULL
        &[0x6A, 0x00],                         // push NULL
        &[0x68, 0x80, 0x00, 0x00, 0x00],       // push 128
        &[0x8D, 0x86, 0x28, 0x01, 0x00, 0x00], // lea eax, [esi + 0x128]: lpDisplayDevice->DeviceKey
        &[0x50],                               // push eax
        &[0x6A, 0xFF],                         // push -1
        &[0x8D, 0x85, 0xE8, 0xFE, 0xFF, 0xFF], // lea eax, [ebp - 0x118]: DisplayDeviceW.DeviceKey
        &[0x50],                               // push eax
        &[0x6A, 0x00],                         // push 0
        &[0x6A, 0x00],                         // push CP_ACP
        &[0xE8, 0x8E, 0x54, 0x04, 0x00],       // call WideCharToMultiByte
        &[0xE9, 0xD2, 0xFE, 0xFF, 0xFF],       // jmp 0x2CFC9
    ],
};

/// Every fix.
const FIXES: [Fix; 1] = [ENUM_DISPLAY_DEVICES_A];

/// The files of a system disk, `files`, with the fixed copy of each file that
/// has a [`Fix`] in place of the pinned one.
pub fn apply(ws: &Workspace, files: &mut [(PathBuf, String)]) -> Result<()> {
    let out = ws.target.join("xtask").join("reactos-fixes");
    fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for fix in &FIXES {
        let name = format!("WINDOWS/SYSTEM32/{}", fix.file);
        let entry = files
            .iter_mut()
            .find(|(_, fat)| *fat == name)
            .ok_or_else(|| format!("{name}: not on the system disk, for its fix"))?;
        let original = fs::read(&entry.0).map_err(|e| format!("{}: {e}", entry.0.display()))?;
        let fixed = fix.applied_to(&original).map_err(|e| format!("{}: {} ({e})", entry.0.display(), fix.what))?;
        let path = out.join(fix.file);
        fs::write(&path, fixed).map_err(|e| format!("{}: {e}", path.display()))?;
        entry.0 = path;
    }
    Ok(())
}

impl Fix {
    /// The fixed copy of `original`, the pinned file.
    fn applied_to(&self, original: &[u8]) -> Result<Vec<u8>> {
        let found = digest(original);
        if found != self.sha256 {
            return Err(format!("another file: SHA-256 {found}, the fix is for {}", self.sha256));
        }
        replace(original, &self.replaced, &self.code.concat())
    }
}

/// The PE32 `image` with `code`, then NOPs, at the RVAs `replaced`, and its
/// checksum.
fn replace(image: &[u8], replaced: &Range<u32>, code: &[u8]) -> Result<Vec<u8>> {
    const NOP: u8 = 0x90;
    let pe = pe::Pe32::parse(image).map_err(|e| format!("not a PE32: {e:?}"))?;
    let length = replaced.len();
    if code.len() > length {
        return Err(format!("{} bytes of code for {length}", code.len()));
    }
    let section = pe
        .sections()
        .find(|s| s.virtual_address <= replaced.start && replaced.end <= s.virtual_address + s.size_of_raw_data)
        .ok_or("no section holds the code to replace")?;
    if let Some(rva) = relocations(&pe).ok_or("bad base relocations")?.iter().find(|&&rva| {
        // A relocation covers 4 bytes (IMAGE_REL_BASED_HIGHLOW).
        rva < replaced.end && replaced.start < rva + 4
    }) {
        return Err(format!("the loader relocates {rva:#x}, in the code to replace"));
    }
    let start = (section.pointer_to_raw_data + (replaced.start - section.virtual_address)) as usize;
    let mut fixed = image.to_vec();
    let place = fixed.get_mut(start..start + length).ok_or("the code to replace is past the file's end")?;
    place.fill(NOP);
    place[..code.len()].copy_from_slice(code);
    let at = checksum_offset(image);
    let sum = checksum(&fixed, at);
    fixed[at..at + 4].copy_from_slice(&sum.to_le_bytes());
    Ok(fixed)
}

/// The RVAs that the loader relocates (IMAGE_DIRECTORY_ENTRY_BASERELOC);
/// `None` if the directory is damaged.
fn relocations(pe: &pe::Pe32<'_>) -> Option<Vec<u32>> {
    const BASERELOC: usize = 5;
    let directory = pe.optional_header().data_directory[BASERELOC];
    let (mut block, end) = (directory.virtual_address, directory.virtual_address.checked_add(directory.size)?);
    let mut found = Vec::new();
    while block < end {
        let header = pe.read_rva(block, 8)?;
        let page = pe::read_u32(header, 0).ok()?;
        let size = pe::read_u32(header, 4).ok()?;
        let entries = pe.read_rva(block + 8, size.checked_sub(8)? as usize)?;
        // IMAGE_REL_BASED_ABSOLUTE (0) only fills the block up.
        let entries = entries.chunks_exact(2).map(|e| u16::from_le_bytes([e[0], e[1]])).filter(|e| e >> 12 != 0);
        found.extend(entries.map(|e| page + u32::from(e & 0xFFF)));
        block += size;
    }
    Some(found)
}

/// Where the checksum of the PE32 `image` is: `OptionalHeader.CheckSum`.
fn checksum_offset(image: &[u8]) -> usize {
    let nt_headers = u32::from_le_bytes([image[0x3C], image[0x3D], image[0x3E], image[0x3F]]) as usize;
    nt_headers + 4 + 20 + 64
}

/// The checksum of a PE image, that of the SDK's CheckSumMappedFile: its
/// 16-bit words added with their carries, the checksum's own field (at `at`)
/// counted as 0, then its length.
fn checksum(image: &[u8], at: usize) -> u32 {
    let mut sum = 0u32;
    for (index, word) in image.chunks(2).enumerate() {
        if !(at..at + 4).contains(&(index * 2)) {
            sum += u32::from(u16::from_le_bytes([word[0], *word.get(1).unwrap_or(&0)]));
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
    }
    sum + image.len() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PE32 whose section `.text`, at 0x1000, holds 0x40 bytes of 0xCC, and
    /// whose base relocations (`.reloc`) are at `relocated`.
    fn image(relocated: &[u16]) -> Vec<u8> {
        const CODE: u32 = 0x6000_0020;
        const DATA: u32 = 0x4200_0040;
        let mut relocs = 0x1000u32.to_le_bytes().to_vec();
        relocs.extend((8 + 2 * relocated.len() as u32).to_le_bytes());
        relocs.extend(relocated.iter().flat_map(|offset| (0x3000 | offset).to_le_bytes()));
        let size = relocs.len() as u32;
        let mut image = pe::builder::Pe32Builder::new(0x1000_0000)
            .section(".text", 0x1000, 0x40, &[0xCC; 0x40], CODE)
            .section(".reloc", 0x2000, size, &relocs, DATA)
            .build();
        // The builder writes no base relocation directory: entry 5.
        let directory = checksum_offset(&image) - 64 + 96 + 5 * 8;
        image[directory..directory + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        image[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
        image
    }

    #[test]
    fn code_goes_to_its_rvas_and_nops_fill_the_rest() {
        let original = image(&[0x00, 0x1C, 0x28]);
        let fixed = replace(&original, &(0x1020..0x1028), &[1, 2, 3]).unwrap();
        let pe = pe::Pe32::parse(&fixed).unwrap();
        assert_eq!(pe.read_rva(0x101E, 12).unwrap(), [0xCC, 0xCC, 1, 2, 3, 0x90, 0x90, 0x90, 0x90, 0x90, 0xCC, 0xCC]);
        // Nothing else changes but the checksum, which is right.
        let at = checksum_offset(&original);
        assert_eq!(fixed.len(), original.len());
        let changed: Vec<usize> = (0..fixed.len()).filter(|&i| fixed[i] != original[i]).collect();
        let text = changed.iter().filter(|&&i| !(at..at + 4).contains(&i)).count();
        assert_eq!(text, 8);
        assert_eq!({ pe.optional_header().checksum }, checksum(&fixed, at));
    }

    #[test]
    fn a_fix_refuses_what_it_was_not_written_for() {
        // Relocations just before (0x101D..0x1021) and in the last byte.
        for relocated in [0x1D, 0x20, 0x27] {
            let error = replace(&image(&[relocated]), &(0x1020..0x1028), &[1]).unwrap_err();
            assert!(error.contains("relocates"), "{relocated:#x}: {error}");
        }
        let original = image(&[]);
        assert!(replace(&original, &(0x1020..0x1022), &[1, 2, 3]).unwrap_err().contains("3 bytes of code"));
        assert!(replace(&original, &(0x5000..0x5008), &[1]).unwrap_err().contains("no section"));
        assert!(replace(b"not an image", &(0..1), &[]).is_err());
        let error = ENUM_DISPLAY_DEVICES_A.applied_to(&original).unwrap_err();
        assert!(error.contains("another file"), "{error}");
    }

    #[test]
    fn the_checksum_adds_the_carries_and_the_length() {
        // 0xFFFF + 0x0002 = 0x1_0001, folded to 2; the field at 4 counts as 0;
        // the last, odd byte alone; then the 9 bytes.
        assert_eq!(checksum(&[0xFF, 0xFF, 2, 0, 9, 9, 9, 9, 5], 4), 2 + 5 + 9);
    }

    /// Where the branch at `offset` of `code`, placed at the RVA `base`, goes:
    /// its last 4 bytes count from the end of the instruction, `length` long.
    fn target(code: &[u8], base: u32, offset: usize, length: usize) -> u32 {
        let end = offset + length;
        let distance = i32::from_le_bytes(code[end - 4..end].try_into().unwrap());
        (base + end as u32).wrapping_add_signed(distance)
    }

    #[test]
    fn the_branches_of_enum_display_devices_go_where_they_should() {
        const RELEASE_THE_NAME: u32 = 0x2CFC9;
        const WIDE_CHAR_TO_MULTI_BYTE: u32 = 0x72580;
        let fix = &ENUM_DISPLAY_DEVICES_A;
        let code = fix.code.concat();
        assert!(code.len() <= fix.replaced.len());
        let mut offset = 0;
        let mut targets = Vec::new();
        for instruction in fix.code {
            if matches!(instruction, [0x0F, 0x82, ..] | [0xE8 | 0xE9, ..]) {
                targets.push(target(&code, fix.replaced.start, offset, instruction.len()));
            }
            offset += instruction.len();
        }
        let (out, convert) = (RELEASE_THE_NAME, WIDE_CHAR_TO_MULTI_BYTE);
        assert_eq!(targets, [out, convert, out, convert, out]);
    }

    /// With the fetched userland (skipped without it): each fix goes in, and
    /// the pinned file's own checksum is the one computed here.
    #[test]
    fn the_fixes_apply_to_the_pinned_files() {
        let ws = Workspace::locate();
        for fix in &FIXES {
            let Some(path) = crate::userland::system32_file(&ws, &fix.file.to_ascii_lowercase()) else {
                eprintln!("{}: no fetched userland, not checked", fix.file);
                continue;
            };
            let original = fs::read(path).unwrap();
            let at = checksum_offset(&original);
            assert_eq!(checksum(&original, at).to_le_bytes(), original[at..at + 4]);
            let fixed = fix.applied_to(&original).unwrap();
            assert_eq!(fixed.len(), original.len());
            assert_eq!(checksum(&fixed, at).to_le_bytes(), fixed[at..at + 4]);
        }
    }
}

//! Tests of NtSetInformationFile(FileRenameInformation) on a FAT32 volume
//! (`File::rename`, `Volume::rename`, `FatVolume::move_entry`): what
//! kernel32's MoveFileWithProgressW asks before it falls back to a copy.
//! Volumes of at least 65 525 clusters are checked by `fsck.vfat -n` when
//! dosfstools is installed.

extern crate std;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use abi::ntstatus::*;
use ob::{AccessMask, Handle, HandleAttributes, HandleTable};

use crate::file_lock::LockOwner;
use crate::write_tests::{fsck, mounted, RwDisk, Shared, FSCK_CLUSTERS};
use crate::{File, Volume};

/// Opens `path` with a handle in `table`, as NtCreateFile does.
fn open(volume: &Arc<Volume>, table: &HandleTable, path: &str) -> (Arc<ob::Object<File>>, Handle) {
    let file = File::open(volume, path).unwrap();
    file.begin_open(0).unwrap();
    let handle = table.insert(file.clone(), AccessMask(0x001F_01FF), HandleAttributes::default()).unwrap();
    (file, handle)
}

fn pattern(length: usize, seed: u8) -> Vec<u8> {
    (0..length).map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed)).collect()
}

fn check_clean(volume: &Volume, disk: &RwDisk) {
    volume.flush().expect("flush the cached FAT before fsck");
    let bytes = disk.0.lock().clone();
    match fsck(&bytes) {
        Some(result) => result.unwrap_or_else(|report| panic!("fsck.vfat: {report}")),
        None => std::eprintln!("fsck.vfat not found: the volume is not checked (dosfstools)"),
    }
}

#[test]
fn a_file_moves_to_its_new_name_with_its_content_and_its_handle() {
    // InstallShield extracts each file to a temporary name, then MoveFile
    // gives it its name in the game's folder: kernel32 copied all of them
    // ("Forcing copy, renaming not supported by FSD").
    let (volume, disk) = mounted(FSCK_CLUSTERS);
    let table = HandleTable::new();
    let root = File::open(&volume, "\\").unwrap();
    let temp = root.create_child("Temp", true, 0).unwrap();
    let game = root.create_child("Ghost Recon", true, 0).unwrap();
    let content = pattern(3000, 1);
    temp.create_child("_ist1.tmp", false, 0).unwrap().write(0, &content).unwrap();
    let (file, handle) = open(&volume, &table, "\\Temp\\_ist1.tmp");
    let free = volume.space().unwrap().free_clusters;

    file.rename(Some(&game), "Ghost Recon Data.dll", false).unwrap();
    assert_eq!(&*file.path(), "\\Ghost Recon\\Ghost Recon Data.dll");
    assert_eq!(volume.space().unwrap().free_clusters, free, "moved, not copied");
    assert_eq!(File::open(&volume, "\\Temp\\_ist1.tmp").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    assert!(temp.list().unwrap().is_empty());
    assert_eq!(game.list().unwrap(), ["Ghost Recon Data.dll"]);
    let other = File::open(&volume, "\\ghost recon\\GHOST RECON DATA.DLL").unwrap();
    assert_eq!(other.read_all().unwrap(), content);
    // The handle follows its file: what it writes, every open sees.
    assert_eq!(file.read_all().unwrap(), content);
    file.write(3000, b"more").unwrap();
    assert_eq!(other.node().unwrap().size, 3004);
    drop(other);

    // In its own directory: a name 8.3 holds (one entry and the NT case
    // flags), then a new case for the same name.
    file.rename(None, "short.dll", false).unwrap();
    assert_eq!((&*file.path(), game.list().unwrap()), ("\\Ghost Recon\\short.dll", vec!["short.dll".into()]));
    file.rename(None, "Short.DLL", false).unwrap();
    assert_eq!(game.list().unwrap(), ["Short.DLL"]);
    // Back to the root.
    file.rename(Some(&root), "LAST.DLL", false).unwrap();
    assert_eq!(&*file.path(), "\\LAST.DLL");
    assert!(game.list().unwrap().is_empty());
    let mut expected = content.clone();
    expected.extend_from_slice(b"more");
    assert_eq!(File::open(&volume, "\\last.dll").unwrap().read_all().unwrap(), expected);
    table.close(handle).unwrap();
    drop((root, temp, game, file));
    check_clean(&volume, &disk);
}

#[test]
fn a_rename_replaces_only_what_it_may() {
    // VfatSetRenameInformation: without ReplaceIfExists, a name taken is a
    // collision; with it, a directory or a read-only file still is, and an
    // open file is refused.
    let (volume, disk) = mounted(FSCK_CLUSTERS);
    let table = HandleTable::new();
    let root = File::open(&volume, "\\").unwrap();
    root.create_child("A.TXT", false, 0).unwrap().write(0, b"new").unwrap();
    root.create_child("Old setup.ini", false, 0).unwrap().write(0, &pattern(2000, 3)).unwrap();
    root.create_child("RO.TXT", false, abi::file::FILE_ATTRIBUTE_READONLY).unwrap();
    root.create_child("DIR", true, 0).unwrap();
    let (file, handle) = open(&volume, &table, "\\A.TXT");

    assert_eq!(file.rename(None, "old SETUP.ini", false), Err(STATUS_OBJECT_NAME_COLLISION));
    assert_eq!(file.rename(None, "ro.txt", true), Err(STATUS_OBJECT_NAME_COLLISION));
    assert_eq!(file.rename(None, "dir", true), Err(STATUS_OBJECT_NAME_COLLISION));
    // A file object designates the target, with a handle or without.
    let (target, target_handle) = open(&volume, &table, "\\Old setup.ini");
    assert_eq!(file.rename(None, "Old setup.ini", true), Err(STATUS_ACCESS_DENIED));
    table.close(target_handle).unwrap();
    assert_eq!(file.rename(None, "Old setup.ini", true), Err(STATUS_ACCESS_DENIED), "no handle, still there");
    drop(target);

    let free = volume.space().unwrap().free_clusters;
    file.rename(None, "Old setup.ini", true).unwrap();
    assert_eq!(volume.space().unwrap().free_clusters, free + 4, "the replaced file's clusters given back");
    assert_eq!(File::open(&volume, "\\OLD SETUP.INI").unwrap().read_all().unwrap(), b"new");
    assert_eq!(File::open(&volume, "\\A.TXT").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND));
    let mut names = root.list().unwrap();
    names.sort();
    assert_eq!(names, ["DIR", "Old setup.ini", "RO.TXT"]);
    table.close(handle).unwrap();
    drop((root, file));
    check_clean(&volume, &disk);
}

#[test]
fn what_a_rename_does_not_move_yet_is_left_to_the_copy() {
    // STATUS_NOT_IMPLEMENTED: kernel32 copies, then deletes, as before.
    let (volume, other_volume) = (mounted(256).0, mounted(256).0);
    let root = File::open(&volume, "\\").unwrap();
    let dir = root.create_child("Folder", true, 0).unwrap();
    let file = root.create_child("FILE.TXT", false, 0).unwrap();
    file.write(0, b"MZ").unwrap();

    assert_eq!(dir.rename(None, "Renamed", false), Err(STATUS_NOT_IMPLEMENTED), "a directory");
    let second = File::open(&volume, "\\file.txt").unwrap();
    assert_eq!(file.rename(None, "B.TXT", false), Err(STATUS_NOT_IMPLEMENTED), "another file object");
    drop(second);
    let (_, hold) = file.image_head().unwrap();
    assert_eq!(file.rename(None, "B.TXT", false), Err(STATUS_NOT_IMPLEMENTED), "an image section");
    drop(hold);

    assert_eq!(root.rename(None, "ROOT", false), Err(STATUS_INVALID_PARAMETER), "the root");
    let elsewhere = File::open(&other_volume, "\\").unwrap();
    assert_eq!(file.rename(Some(&elsewhere), "B.TXT", false), Err(STATUS_NOT_SAME_DEVICE));
    let not_a_directory = root.create_child("C.TXT", false, 0).unwrap();
    assert_eq!(file.rename(Some(&not_a_directory), "B.TXT", false), Err(STATUS_OBJECT_PATH_NOT_FOUND));
    for name in ["bad*name", "..", ""] {
        assert_eq!(file.rename(None, name, false), Err(STATUS_OBJECT_NAME_INVALID), "{name:?}");
    }
    assert_eq!(root.list().unwrap(), ["Folder", "FILE.TXT", "C.TXT"], "nothing moved");
    // Its new entry is written before the old one is deleted: in the first
    // free slots, after C.TXT.
    file.rename(None, "B.TXT", false).unwrap();
    assert_eq!(root.list().unwrap(), ["Folder", "C.TXT", "B.TXT"]);
}

#[test]
fn a_rename_carries_the_opens_the_locks_and_an_entry_held_in_memory() {
    let (volume, disk) = mounted(FSCK_CLUSTERS);
    let table = HandleTable::new();
    let root = File::open(&volume, "\\").unwrap();
    root.create_child("DATA.TMP", false, 0).unwrap().write(0, &[1u8; 100]).unwrap();
    let (file, handle) = open(&volume, &table, "\\DATA.TMP");
    // Within its cluster: the entry waits in memory with the new size.
    file.write(100, &[2u8; 50]).unwrap();
    let owner = LockOwner { file_object: 1, process: 4, key: 0 };
    file.lock(0, 10, true, owner).unwrap();

    file.rename(None, "Kept data.bin", false).unwrap();
    let other = File::open(&volume, "\\Kept data.bin").unwrap();
    assert_eq!(other.node().unwrap().size, 150, "the size held in memory moved with the entry");
    let stranger = LockOwner { file_object: 2, process: 8, key: 0 };
    assert_eq!(other.check_write(0, 10, stranger), Err(STATUS_FILE_LOCK_CONFLICT), "the lock followed");
    drop(other);

    // The open counted under the old entry still counts: a second open,
    // closed first, does not end the file.
    let (_second, second_handle) = open(&volume, &table, "\\Kept data.bin");
    file.set_delete_pending(true).unwrap();
    table.close(second_handle).unwrap();
    assert!(File::open(&volume, "\\Kept data.bin").is_ok(), "the renamed handle still holds it");
    table.close(handle).unwrap();
    assert_eq!(File::open(&volume, "\\Kept data.bin").err(), Some(STATUS_OBJECT_NAME_NOT_FOUND), "deleted");
    root.create_child("SIZE.TMP", false, 0).unwrap().write(0, &[1u8; 100]).unwrap();
    let (sized, sized_handle) = open(&volume, &table, "\\SIZE.TMP");
    sized.write(100, &[2u8; 50]).unwrap();
    sized.rename(None, "SIZE.BIN", false).unwrap();
    table.close(sized_handle).unwrap();
    drop((root, file, sized));

    // On the disk, as another mount reads it.
    volume.flush().unwrap();
    let again = Arc::new(Volume::mount(Box::new(Shared(disk.clone()))).unwrap());
    let reread = File::open(&again, "\\SIZE.BIN").unwrap().read_all().unwrap();
    let mut expected = vec![1u8; 100];
    expected.extend_from_slice(&[2u8; 50]);
    assert_eq!(reread, expected);
    check_clean(&volume, &disk);
}

#[test]
fn two_renames_by_one_file_object_at_once_leave_it_one_entry() {
    // Two threads that rename through the same handle: the file object must
    // name the entry the last rename left, and a rename must start from the
    // entry the one before it left, both under the FCB lock. Given after the
    // lock, the place of the first could overwrite the second's; read before
    // it, the old entry, deleted but still holding its cluster and size,
    // would be moved again into a second live entry on the same clusters
    // (revue de Vortex, PR 259). Each trial starts both threads together.
    let (volume, disk) = mounted(FSCK_CLUSTERS);
    let root = File::open(&volume, "\\").unwrap();
    let file = root.create_child("START.TXT", false, 0).unwrap();
    let data = pattern(5000, 3);
    file.write(0, &data).unwrap();
    for trial in 0..200 {
        let start = Arc::new(std::sync::Barrier::new(2));
        let threads: Vec<_> = (0..2u8)
            .map(|thread| {
                let (file, start) = (file.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    for round in 0..4 {
                        file.rename(None, &alloc::format!("T{trial}{thread}{round}.TXT"), false).unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let names = root.list().unwrap();
        assert_eq!(names.len(), 1, "trial {trial}, one entry: {names:?}");
        assert_eq!(&*file.path(), alloc::format!("\\{}", names[0]), "trial {trial}: the file object names it");
    }
    assert_eq!(File::open(&volume, &file.path()).unwrap().read_all().unwrap(), data);
    drop((root, file));
    check_clean(&volume, &disk);
}

//! The resource directory of an image (`.rsrc`): written for
//! [`Pe32Builder::resources`](crate::builder::Pe32Builder::resources), and
//! read back the way the loader of ntdll looks a resource up.
//!
//! Three levels, each a directory: the type, the name, the language. The
//! loader finds an entry by a **binary search** (`find_entry_by_name` and
//! `find_entry_by_id` in ReactOS's `sdk/lib/rtl/res.c`, as the
//! specification): names first, in upper case and in order, then identifiers
//! in order. Out of order, a resource is there and is not found.

use alloc::{string::String, vec::Vec};

use crate::{read_u16, read_u32, Pe32};

/// The type or the name of a resource: a string, or an identifier. Names sort
/// before identifiers, as in a directory.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResourceId {
    /// In upper case (see [`ResourceId::name`]).
    Name(String),
    Id(u16),
}

impl ResourceId {
    /// The name `text`, in upper case, as a resource compiler stores it.
    ///
    /// # Panics
    /// If it is empty or not ASCII.
    pub fn name(text: &str) -> Self {
        assert!(!text.is_empty() && text.is_ascii(), "the name of a resource is ASCII: {text:?}");
        Self::Name(text.to_ascii_uppercase())
    }
}

/// A resource to put in an image.
#[derive(Clone, Debug)]
pub struct Resource {
    pub kind: ResourceId,
    pub name: ResourceId,
    /// Its language (LANGID), 0 for any.
    pub language: u16,
    pub data: Vec<u8>,
}

/// The size of IMAGE_RESOURCE_DIRECTORY.
const DIRECTORY: usize = 16;
/// The size of IMAGE_RESOURCE_DIRECTORY_ENTRY.
const ENTRY: usize = 8;
/// The size of IMAGE_RESOURCE_DATA_ENTRY.
const DATA_ENTRY: usize = 16;
/// The high bit of an entry: its name is a string, its target a directory.
const HIGH_BIT: u32 = 0x8000_0000;

/// The resource section of `resources`, loaded at `rva`: the directories,
/// the data entries, the names, then the data, each aligned on 8 bytes.
///
/// # Panics
/// If two resources have the same type, name and language.
pub(crate) fn resource_directory(rva: u32, resources: &[Resource]) -> Vec<u8> {
    let mut sorted: Vec<&Resource> = resources.iter().collect();
    sorted.sort_by(|a, b| (&a.kind, &a.name, a.language).cmp(&(&b.kind, &b.name, b.language)));
    // The kinds, and in each its names, and in each its languages.
    let kinds: Vec<Vec<Vec<&Resource>>> = group(&sorted, |r| &r.kind)
        .into_iter()
        .map(|kind| group(&kind, |r| &r.name).into_iter().collect::<Vec<_>>())
        .collect();

    let mut section = Vec::new();
    // Where each directory of a level goes: the root, the kinds, the names.
    let root = reserve(&mut section, DIRECTORY + ENTRY * kinds.len());
    let name_directories: Vec<usize> =
        kinds.iter().map(|names| reserve(&mut section, DIRECTORY + ENTRY * names.len())).collect();
    let language_directories: Vec<Vec<usize>> = kinds
        .iter()
        .map(|names| names.iter().map(|l| reserve(&mut section, DIRECTORY + ENTRY * l.len())).collect())
        .collect();
    let mut data_entries = section.len();
    reserve(&mut section, DATA_ENTRY * sorted.len());

    let ids: Vec<&ResourceId> = kinds.iter().map(|names| &names[0][0].kind).collect();
    write_directory(&mut section, root, &ids, &name_directories);
    for (names, (&at, directories)) in kinds.iter().zip(name_directories.iter().zip(&language_directories)) {
        let ids: Vec<&ResourceId> = names.iter().map(|languages| &languages[0].name).collect();
        write_directory(&mut section, at, &ids, directories);
        for (languages, &at) in names.iter().zip(directories) {
            put16(&mut section, at + 14, languages.len() as u16);
            for (i, resource) in languages.iter().enumerate() {
                assert!(i == 0 || languages[i - 1].language != resource.language, "twice the same resource");
                put32(&mut section, at + DIRECTORY + ENTRY * i, u32::from(resource.language));
                put32(&mut section, at + DIRECTORY + ENTRY * i + 4, data_entries as u32);
                data_entries += DATA_ENTRY;
            }
        }
    }
    let mut entry = data_entries - DATA_ENTRY * sorted.len();
    for resource in kinds.iter().flatten().flatten() {
        section.resize(section.len().next_multiple_of(8), 0);
        let at = section.len();
        put32(&mut section, entry, rva + at as u32);
        put32(&mut section, entry + 4, resource.data.len() as u32);
        section.extend_from_slice(&resource.data);
        entry += DATA_ENTRY;
    }
    section
}

/// The runs of `resources` that have the same `key`.
fn group<'a>(resources: &[&'a Resource], key: impl Fn(&'a Resource) -> &'a ResourceId) -> Vec<Vec<&'a Resource>> {
    let mut groups: Vec<Vec<&Resource>> = Vec::new();
    for &resource in resources {
        match groups.last_mut().filter(|g| key(g[0]) == key(resource)) {
            Some(last) => last.push(resource),
            None => groups.push(alloc::vec![resource]),
        }
    }
    groups
}

/// `size` more bytes at zero; where they start.
fn reserve(section: &mut Vec<u8>, size: usize) -> usize {
    let at = section.len();
    section.resize(at + size, 0);
    at
}

/// Writes at `at` the directory of the entries `ids`, already in order, each
/// leading to the directory at `targets`; the names go at the end.
fn write_directory(section: &mut Vec<u8>, at: usize, ids: &[&ResourceId], targets: &[usize]) {
    let named = ids.iter().filter(|id| matches!(id, ResourceId::Name(_))).count();
    put16(section, at + 12, named as u16);
    put16(section, at + 14, (ids.len() - named) as u16);
    for (i, (id, &target)) in ids.iter().zip(targets).enumerate() {
        let name = match id {
            ResourceId::Id(id) => u32::from(*id),
            ResourceId::Name(text) => {
                let start = section.len();
                section.extend_from_slice(&(text.len() as u16).to_le_bytes());
                section.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
                HIGH_BIT | start as u32
            }
        };
        put32(section, at + DIRECTORY + ENTRY * i, name);
        put32(section, at + DIRECTORY + ENTRY * i + 4, HIGH_BIT | target as u32);
    }
}

impl<'a> Pe32<'a> {
    /// The data of the resource `name` of type `kind`, in its first language,
    /// looked up as the loader does; `None` if the loader would not find it.
    pub fn resource(&self, kind: &ResourceId, name: &ResourceId) -> Option<&'a [u8]> {
        let directory = self.optional_header().data_directory[2];
        let section = self.read_rva(directory.virtual_address, directory.size as usize)?;
        let names = search(section, 0, kind)?;
        let languages = search(section, names, name)?;
        let entry = read_u32(section, languages + DIRECTORY + 4).ok()? as usize;
        self.read_rva(read_u32(section, entry).ok()?, read_u32(section, entry + 4).ok()? as usize)
    }
}

/// Where the entry `id` of the directory at `at` leads, by the loader's
/// binary search among the names, or among the identifiers.
fn search(section: &[u8], at: usize, id: &ResourceId) -> Option<usize> {
    let named = usize::from(read_u16(section, at + 12).ok()?);
    let numbered = usize::from(read_u16(section, at + 14).ok()?);
    let (mut low, mut high) = match id {
        ResourceId::Name(_) => (0, named),
        ResourceId::Id(_) => (named, named + numbered),
    };
    while low < high {
        // The middle of the loader, whose upper bound is included.
        let middle = (low + high - 1) / 2;
        let entry = at + DIRECTORY + ENTRY * middle;
        let found = entry_id(section, read_u32(section, entry).ok()?)?;
        match id.cmp(&found) {
            core::cmp::Ordering::Equal => return Some((read_u32(section, entry + 4).ok()? & !HIGH_BIT) as usize),
            core::cmp::Ordering::Less => high = middle,
            core::cmp::Ordering::Greater => low = middle + 1,
        }
    }
    None
}

/// The name or the identifier of an entry.
fn entry_id(section: &[u8], name: u32) -> Option<ResourceId> {
    if name & HIGH_BIT == 0 {
        return Some(ResourceId::Id(name as u16));
    }
    let at = (name & !HIGH_BIT) as usize;
    let length = usize::from(read_u16(section, at).ok()?);
    let units = (0..length).map(|i| read_u16(section, at + 2 + 2 * i).ok()).collect::<Option<Vec<u16>>>()?;
    String::from_utf16(&units).ok().map(ResourceId::Name)
}

fn put16(section: &mut [u8], offset: usize, value: u16) {
    section[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(section: &mut [u8], offset: usize, value: u32) {
    section[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{builder::Pe32Builder, FILE_DLL};
    use alloc::format;

    fn resource(kind: ResourceId, name: ResourceId, data: &[u8]) -> Resource {
        Resource { kind, name, language: 0, data: data.to_vec() }
    }

    /// Given out of order, in lower case, with a type and names of each sort.
    #[test]
    fn resources_are_found_by_the_loaders_search() {
        let mut resources = alloc::vec![
            resource(ResourceId::Id(16), ResourceId::Id(1), b"version"),
            resource(ResourceId::name("packthem_version"), ResourceId::Id(1), &[3, 0]),
            resource(ResourceId::name("TEXTFILE"), ResourceId::name("sillage_ini"), b"ini"),
            resource(ResourceId::Id(6), ResourceId::Id(313), b"strings"),
            resource(ResourceId::Id(6), ResourceId::Id(63), b"colours"),
        ];
        // Names where '_' decides: it sorts after the letters in upper case.
        for name in ["tab_bmp", "taba_bmp", "tab2_bmp", "z_bmp", "a_bmp", "tabz_bmp"] {
            resources.push(resource(ResourceId::Id(2), ResourceId::name(name), name.as_bytes()));
        }
        let file = Pe32Builder::new(0x1000_0000).dll().resources(&resources).build();
        let pe = Pe32::parse(&file).unwrap();
        assert_ne!({ pe.file_header().characteristics } & FILE_DLL, 0);
        assert_eq!(pe.sections().next().unwrap().name_str(), ".rsrc");
        for r in &resources {
            assert_eq!(pe.resource(&r.kind, &r.name), Some(&r.data[..]), "{:?} {:?}", r.kind, r.name);
        }
        assert_eq!(pe.resource(&ResourceId::Id(2), &ResourceId::name("tabb_bmp")), None);
        assert_eq!(pe.resource(&ResourceId::Id(3), &ResourceId::name("tab_bmp")), None);
        assert_eq!(pe.resource(&ResourceId::Id(6), &ResourceId::Id(64)), None);
    }

    #[test]
    fn the_directory_is_in_the_order_that_the_search_needs() {
        let kind = || ResourceId::Id(2);
        let resources: Vec<Resource> = ["b_bmp", "ba_bmp", "b1_bmp"]
            .iter()
            .map(|n| resource(kind(), ResourceId::name(n), b"x"))
            .chain([resource(kind(), ResourceId::Id(9), b"y"), resource(kind(), ResourceId::Id(4), b"z")])
            .collect();
        let section = resource_directory(0x1000, &resources);
        let names = (read_u32(&section, DIRECTORY + 4).unwrap() & !HIGH_BIT) as usize;
        let ids: Vec<_> = (0..5)
            .map(|i| entry_id(&section, read_u32(&section, names + DIRECTORY + ENTRY * i).unwrap()).unwrap())
            .collect();
        let written = ids.iter().map(|id| format!("{id:?}")).collect::<Vec<_>>();
        assert_eq!(written, ["Name(\"B1_BMP\")", "Name(\"BA_BMP\")", "Name(\"B_BMP\")", "Id(4)", "Id(9)"]);
    }

    #[test]
    #[should_panic(expected = "twice the same resource")]
    fn a_resource_given_twice_is_refused() {
        let twice = resource(ResourceId::Id(2), ResourceId::name("a"), b"x");
        resource_directory(0x1000, &[twice.clone(), twice]);
    }
}

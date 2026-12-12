//! Minimal single-file paks. No game files, encryption key or Oodle runtime required.
use repak::PakBuilder;
use sha1::{Digest, Sha1};
use std::io::Cursor;

const DATA: &[u8] = b"sample payload";

fn string(out: &mut Vec<u8>, value: &str) {
    out.extend(((value.len() + 1) as u32).to_le_bytes());
    out.extend(value.as_bytes());
    out.push(0);
}

fn directory(name: Option<&str>) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(u32::from(name.is_some()).to_le_bytes());
    if let Some(name) = name {
        string(&mut bytes, "Content/");
        bytes.extend(1u32.to_le_bytes());
        string(&mut bytes, name);
        bytes.extend(0u32.to_le_bytes()); // first encoded entry
    }
    bytes
}

fn descriptor(pak: &mut Vec<u8>, index: &mut Vec<u8>, data: &[u8]) {
    index.extend(1u32.to_le_bytes());
    index.extend((pak.len() as u64).to_le_bytes());
    index.extend((data.len() as u64).to_le_bytes());
    index.extend(Sha1::digest(data));
    pak.extend(data);
}

enum Layout {
    Standard(u32),
    Resurgence(Option<&'static str>),
}

fn check(layout: Layout, primary: Option<&str>, expected: &str) {
    // Write the wire format independently of the standard pak writer.
    let mut pak = Vec::new();
    pak.extend(0u64.to_le_bytes());
    pak.extend((DATA.len() as u64).to_le_bytes().repeat(2));
    pak.extend(0u32.to_le_bytes()); // uncompressed
    pak.extend(Sha1::digest(DATA));
    pak.extend([0; 5]); // flags and block size
    pak.extend(DATA);

    let mut index = Vec::new();
    string(&mut index, "../../../");
    index.extend(1u32.to_le_bytes());
    index.extend(0u64.to_le_bytes()); // path hash seed
    descriptor(&mut pak, &mut index, &[0; 4]); // empty path hash table
    descriptor(&mut pak, &mut index, &directory(primary));
    let version = match layout {
        Layout::Standard(version) => version,
        Layout::Resurgence(secondary) => {
            match secondary {
                Some(name) => descriptor(&mut pak, &mut index, &directory(Some(name))),
                None => index.extend(0u32.to_le_bytes()), // explicitly absent
            }
            12
        }
    };
    index.extend(12u32.to_le_bytes()); // encoded entry length
    index.extend(0xc0000000u32.to_le_bytes()); // 32-bit offset and size
    index.extend(0u32.to_le_bytes());
    index.extend((DATA.len() as u32).to_le_bytes());
    index.extend(0u32.to_le_bytes()); // no non-encoded entries

    let offset = pak.len() as u64;
    pak.extend(&index);
    pak.extend([0; 17]); // key GUID and encryption flag
    pak.extend(repak::MAGIC.to_le_bytes());
    pak.extend(version.to_le_bytes());
    pak.extend(offset.to_le_bytes());
    pak.extend((index.len() as u64).to_le_bytes());
    pak.extend(Sha1::digest(index));
    pak.extend([0; 160]); // compression names

    let mut input = Cursor::new(pak);
    let reader = PakBuilder::new().reader(&mut input).unwrap();
    assert_eq!(reader.version().version_major() as u32, version);
    let path = format!("Content/{expected}");
    assert_eq!(reader.files(), vec![path.clone()]);
    assert_eq!(reader.get(&path, &mut input).unwrap(), DATA);
}

#[test]
fn uses_secondary_when_primary_is_empty() {
    check(Layout::Resurgence(Some("fallback.txt")), None, "fallback.txt");
}

#[test]
fn keeps_primary_when_both_directories_have_names() {
    check(
        Layout::Resurgence(Some("other.txt")),
        Some("first.txt"),
        "first.txt",
    );
}

#[test]
fn consumes_absent_secondary_flag_before_encoded_entries() {
    check(Layout::Resurgence(None), Some("first.txt"), "first.txt");
}

#[test]
fn standard_v11_has_no_secondary_flag() {
    check(Layout::Standard(11), Some("standard.txt"), "standard.txt");
}

#[test]
fn standard_v12_has_no_secondary_flag() {
    check(Layout::Standard(12), Some("standard.txt"), "standard.txt");
}

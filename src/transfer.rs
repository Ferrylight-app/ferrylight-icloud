//! Bounded range transport. The caller supplies a trusted resource and byte source.
use crate::library::{status, Error, Resource};
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::io::ErrorKind;
use std::path::Path;

pub struct Reply {
    pub status: u64,
    pub offset: usize,
    pub total: usize,
    pub bytes: Vec<u8>,
}

pub(crate) fn verify(expected: &Resource, data: &[u8]) -> Result<(), Error> {
    if data.len() != expected.size || crate::hex(&Sha256::digest(data)) != expected.sha256 {
        return Err(Error::Integrity);
    }
    Ok(())
}

/// Ask the injected transport for the next byte offset. Never return unchecked bytes.
/// The source must cap each response before allocating and never follow redirects.
pub fn download(
    expected: &Resource,
    mut part: Vec<u8>,
    fetch: impl FnMut(usize) -> Result<Reply, Error>,
    cancelled: impl FnMut() -> bool,
) -> Result<Vec<u8>, Error> {
    resume(expected, &mut part, fetch, cancelled)?;
    Ok(part)
}

/// Resume a partial buffer after interruption. Only Ok guarantees the buffer is verified.
/// Keep partials private and keyed by account, zone and expected digest. A failed hash clears the buffer.
pub fn resume(
    expected: &Resource,
    part: &mut Vec<u8>,
    mut fetch: impl FnMut(usize) -> Result<Reply, Error>,
    mut cancelled: impl FnMut() -> bool,
) -> Result<(), Error> {
    if expected.size > 16 * 1024 * 1024 {
        return Err(Error::Limit);
    }
    if part.len() > expected.size {
        return Err(Error::Range);
    }
    let mut restarted = false;
    for attempt in 0..=64 {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        if part.len() == expected.size {
            return verify(expected, part).inspect_err(|_| part.clear());
        }
        if attempt == 64 {
            return Err(Error::Limit);
        }
        let reply = fetch(part.len())?;
        match reply.status {
            200 | 206 if reply.offset == 0 && !restarted => (),
            206 if reply.offset == part.len() => (),
            200 | 206 | 416 => return Err(Error::Range),
            code => status(code)?,
        }
        if reply.total != expected.size
            || reply.bytes.is_empty()
            || reply.bytes.len() > expected.size - reply.offset
        {
            return Err(Error::Range);
        }
        if reply.offset == 0 && !part.is_empty() {
            restarted = true;
            part.clear();
        }
        part.extend(reply.bytes);
    }
    Err(Error::Limit)
}

pub fn safe(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    !device
        && !name.is_empty()
        && name.len() <= 120
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Conservative opt-in for single Unicode leaf names. No marks, controls,
/// lookalike path delimiters, leading dots or ASCII device names.
pub fn unicode_leaf(name: &str) -> bool {
    !name.is_ascii()
        && name.len() <= 120
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "._-".contains(c))
        && safe(
            &name
                .chars()
                .map(|c| if c.is_ascii() { c } else { '_' })
                .collect::<String>(),
        )
}

#[cfg(target_os = "linux")]
fn io(error: std::io::Error) -> Error {
    if error.kind() == ErrorKind::AlreadyExists {
        Error::Conflict
    } else {
        Error::Io
    }
}

mod directory;
pub use directory::Directory;

/// Publish to a pinned directory without replacing existing entries.
pub fn publish(root: &Path, name: &str, expected: &Resource, data: &[u8]) -> Result<(), Error> {
    Directory::open(root)?.publish(name, expected, data)
}

/// Write a synthetic JPEG and capture epoch into an exclusive private directory.
/// On Linux a missing single-component directory may be created in the working
/// directory. Publication never replaces existing entries. The epoch is last.
pub fn write_fixture(root: &Path) -> Result<String, Error> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?;
    let (name, image, epoch) =
        crate::metadata::fixture(i64::try_from(now.as_secs()).map_err(|_| Error::Invalid)?)?;
    #[cfg(target_os = "linux")]
    if root.to_str().is_some_and(safe) {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(root) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(io(e)),
            _ => (),
        }
    }
    let dir = Directory::private(root)?;
    if dir.read("capture-epoch", 64)?.is_some() {
        return Err(Error::Conflict);
    }
    let put = |file: &str, bytes: &[u8]| {
        dir.publish(
            file,
            &Resource {
                size: bytes.len(),
                sha256: crate::hex(&Sha256::digest(bytes)),
            },
            bytes,
        )
    };
    put(&name, &image)?;
    put("capture-epoch", epoch.as_bytes())?;
    Ok(name)
}

/// Checkpoint creation and removal share the same reserved suffixes. A
/// checkpoint must never resemble a media asset or one of its sidecars.
pub fn checkpoint_suffix(value: &str) -> bool {
    matches!(
        value,
        ".part"
            | ".partial"
            | ".tmp"
            | ".temp"
            | ".download"
            | ".downloading"
            | ".incomplete"
            | ".crdownload"
    )
}

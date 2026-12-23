//! Bounded range transport. The caller supplies a trusted resource and byte source.
use crate::library::{status, Error, Resource};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::Path,
};

pub struct Reply {
    pub status: u64,
    pub offset: usize,
    pub total: usize,
    pub bytes: Vec<u8>,
}

fn verify(expected: &Resource, data: &[u8]) -> Result<(), Error> {
    if data.len() != expected.size || format!("{:x}", Sha256::digest(data)) != expected.sha256 {
        return Err(Error::Integrity);
    }
    Ok(())
}

/// Ask the injected transport for the next byte offset. Never return unchecked bytes.
/// The source must cap each response before allocating and never follow redirects.
pub fn download(
    expected: &Resource,
    mut part: Vec<u8>,
    mut fetch: impl FnMut(usize) -> Result<Reply, Error>,
    mut cancelled: impl FnMut() -> bool,
) -> Result<Vec<u8>, Error> {
    if expected.size > 16 * 1024 * 1024 {
        return Err(Error::Limit);
    }
    if part.len() > expected.size {
        return Err(Error::Range);
    }
    for _ in 0..64 {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        if part.len() == expected.size {
            verify(expected, &part)?;
            return Ok(part);
        }
        let reply = fetch(part.len())?;
        match reply.status {
            200 if reply.offset == 0 => part.clear(),
            206 if reply.offset == part.len() => (),
            200 | 206 | 416 => return Err(Error::Range),
            code => status(code)?,
        }
        if reply.total != expected.size
            || reply.bytes.is_empty()
            || reply.bytes.len() > expected.size - part.len()
        {
            return Err(Error::Range);
        }
        part.extend(reply.bytes);
    }
    if cancelled() {
        return Err(Error::Cancelled);
    }
    if part.len() != expected.size {
        return Err(Error::Limit);
    }
    verify(expected, &part)?;
    Ok(part)
}

fn safe(name: &str) -> bool {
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

fn io(error: std::io::Error) -> Error {
    if error.kind() == ErrorKind::AlreadyExists {
        Error::Conflict
    } else {
        Error::Io
    }
}

/// Commit one verified file in an existing private directory controlled by the caller.
/// Requires hard links. The directory and its ancestors must remain trusted and stable.
pub fn publish(root: &Path, name: &str, expected: &Resource, data: &[u8]) -> Result<(), Error> {
    if !safe(name) || !root.symlink_metadata().map_err(io)?.is_dir() {
        return Err(Error::UnsafePath);
    }
    verify(expected, data)?;
    let temp = root.join(format!(".{name}.part"));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(io)?;
    let result = file
        .write_all(data)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::hard_link(&temp, root.join(name)));
    drop(file);
    let cleanup = fs::remove_file(temp);
    result.and(cleanup).map_err(io)
}

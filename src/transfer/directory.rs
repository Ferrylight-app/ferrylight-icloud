//! Linux publication anchored at an open directory, with no symlink traversal.
#[cfg(target_os = "linux")]
use super::{io, safe, verify};
use super::{Error, Resource};
use std::path::Path;

pub struct Directory {
    #[cfg(target_os = "linux")]
    dir: std::fs::File,
}

#[cfg(not(target_os = "linux"))]
impl Directory {
    pub fn bind_scope(&self, _: &[u8], _: bool) -> Result<(), Error> {
        Err(Error::UnsafePath)
    }
    pub(crate) fn stream(
        &self,
        _: &[String],
        _: &str,
        _: &Resource,
        _: impl FnMut(usize, usize) -> Result<Vec<u8>, Error>,
    ) -> Result<String, Error> {
        Err(Error::UnsafePath)
    }
    pub(crate) fn relocate(&self, _: &str, _: &str, _: &Resource) -> Result<(), Error> {
        Err(Error::Denied)
    }
    pub(crate) fn private(_: &Path) -> Result<Self, Error> {
        Err(Error::UnsafePath)
    }
    pub(crate) fn replace_state(&self, _: &[u8]) -> Result<(), Error> {
        Err(Error::UnsafePath)
    }
    pub fn has_upload_media(&self) -> Result<bool, Error> {
        Err(Error::UnsafePath)
    }
    pub fn dated(&self, _: &str, _: bool) -> Result<Option<Self>, Error> {
        Err(Error::UnsafePath)
    }
    pub fn open(_: &Path) -> Result<Self, Error> {
        Err(Error::UnsafePath)
    }
    pub fn publish(&self, _: &str, _: &Resource, _: &[u8]) -> Result<(), Error> {
        Err(Error::UnsafePath)
    }
    pub fn read(&self, _: &str, _: usize) -> Result<Option<Vec<u8>>, Error> {
        Err(Error::UnsafePath)
    }
    pub fn remove_checkpoint(&self, _: &str) -> Result<(), Error> {
        Err(Error::UnsafePath)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        ffi::CString,
        fs::{self, File, OpenOptions},
        io::{ErrorKind, Read, Write},
        os::{
            fd::AsRawFd,
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
        path::{Component, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };
    fn pinned(f: &File) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
    }
    fn checked(name: &str) -> Result<(), Error> {
        if safe(name) || super::super::unicode_leaf(name) {
            Ok(())
        } else {
            Err(Error::UnsafePath)
        }
    }

    struct Staging {
        file: File,
        path: Option<PathBuf>,
    }
    impl Staging {
        fn named(root: &Path) -> Result<Self, Error> {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).mode(0o600);
            for _ in 0..64 {
                let path = root.join(format!(
                    ".fl-{}-{}.tmp",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                match opts
                    .custom_flags(libc::O_NOFOLLOW)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(file) => {
                        return Ok(Self {
                            file,
                            path: Some(path),
                        })
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(io(e)),
                }
            }
            Err(Error::Conflict)
        }
        fn new(dir: &File) -> Result<Self, Error> {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).mode(0o600);
            let root = pinned(dir);
            match opts.custom_flags(libc::O_TMPFILE).open(&root) {
                Ok(file) => Ok(Self { file, path: None }),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EOPNOTSUPP | libc::EINVAL | libc::EISDIR)
                    ) =>
                {
                    Self::named(&root)
                }
                Err(e) => Err(io(e)),
            }
        }
    }
    impl Drop for Staging {
        fn drop(&mut self) {
            if let Some(path) = &self.path {
                if let (Ok(a), Ok(b)) = (self.file.metadata(), path.symlink_metadata()) {
                    if a.ino() == b.ino() && a.dev() == b.dev() {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
    }
    impl Directory {
        /// Pin the destination identity without adding a non-media file to
        /// new gallery directories. Keep legacy markers authoritative too.
        pub fn bind_scope(&self, scope: &[u8], read_only: bool) -> Result<(), Error> {
            if scope.len() != 32 {
                return Err(Error::Invalid);
            }
            let old = self.read("ferrylight.scope", 32)?;
            if old.as_deref().is_some_and(|s| s != scope) {
                return Err(Error::Scope);
            }
            let name = c"user.ferrylight.scope";
            let mut stored = [0u8; 32];
            // SAFETY: the live directory owns the fd, name is NUL terminated,
            // and the kernel writes at most the length of the stack buffer.
            let n = unsafe {
                libc::fgetxattr(
                    self.dir.as_raw_fd(),
                    name.as_ptr(),
                    stored.as_mut_ptr().cast(),
                    stored.len(),
                )
            };
            if n >= 0 {
                return if n == 32 && stored == scope {
                    Ok(())
                } else {
                    Err(Error::Scope)
                };
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENODATA) => (),
                Some(libc::ENOTSUP) if old.is_some() => return Ok(()),
                _ => return Err(Error::Scope),
            }
            if read_only || old.is_some() {
                return Ok(());
            }
            // SAFETY: all inputs remain live until the syscall returns. The
            // create-only flag prevents two owners racing to replace a claim.
            let rc = unsafe {
                libc::fsetxattr(
                    self.dir.as_raw_fd(),
                    name.as_ptr(),
                    scope.as_ptr().cast(),
                    scope.len(),
                    libc::XATTR_CREATE,
                )
            };
            if rc != 0 {
                return Err(Error::Scope);
            }
            self.dir.sync_all().map_err(io)
        }

        /// Descend only into capture date components through pinned descriptors.
        pub fn dated(&self, relative: &str, create: bool) -> Result<Option<Self>, Error> {
            use std::os::unix::fs::DirBuilderExt;
            let mut dir = self.dir.try_clone().map_err(io)?;
            for (i, key) in relative.split('/').enumerate() {
                let month = i == 1
                    && relative.split('/').count() == 2
                    && !key.is_empty()
                    && key.len() <= 48
                    && key.chars().all(char::is_alphabetic);
                if i >= 3
                    || (!month
                        && (key.len() != if i == 0 { 4 } else { 2 }
                            || !key.bytes().all(|b| b.is_ascii_digit())))
                {
                    return Err(Error::UnsafePath);
                }
                let path = pinned(&dir).join(key);
                if create {
                    match fs::DirBuilder::new().mode(0o700).create(&path) {
                        Ok(()) => dir.sync_all().map_err(io)?,
                        Err(err) if err.kind() == ErrorKind::AlreadyExists => (),
                        Err(err) => return Err(io(err)),
                    }
                }
                dir = match OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                    .open(path)
                {
                    Ok(next) => next,
                    Err(err) if !create && err.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(_) => return Err(Error::UnsafePath),
                };
            }
            Ok(Some(Self { dir }))
        }
        pub fn open(root: &Path) -> Result<Self, Error> {
            if root.as_os_str().is_empty() {
                return Err(Error::UnsafePath);
            }
            let mut dir = File::open(if root.is_absolute() { "/" } else { "." }).map_err(io)?;
            for part in root.components() {
                match part {
                    Component::RootDir | Component::CurDir => (),
                    Component::Normal(name) => {
                        dir = OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                            .open(pinned(&dir).join(name))
                            .map_err(|_| Error::UnsafePath)?;
                    }
                    _ => return Err(Error::UnsafePath),
                }
            }
            Ok(Self { dir })
        }

        /// Each name is claimed by an immutable receipt before any bytes are requested.
        pub(crate) fn stream(
            &self,
            names: &[String],
            key: &str,
            expected: &Resource,
            mut fetch: impl FnMut(usize, usize) -> Result<Vec<u8>, Error>,
        ) -> Result<String, Error> {
            use sha2::{Digest, Sha256};
            use std::io::{Seek, SeekFrom};
            fn hash(file: &mut File) -> Result<String, Error> {
                file.rewind().map_err(io)?;
                let mut h = Sha256::new();
                let mut buffer = [0; 65536];
                loop {
                    let n = std::io::Read::read(file, &mut buffer).map_err(io)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buffer[..n]);
                }
                Ok(crate::hex(&h.finalize()))
            }
            if key.len() != 64 || !key.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::Invalid);
            }
            let root = pinned(&self.dir);
            for name in names {
                checked(name)?;
                if name.starts_with("ferrylight.") || name.starts_with("ferrylight-") {
                    return Err(Error::UnsafePath);
                }
                let target = root.join(name);
                let receipt = format!(
                    "ferrylight-{}.claim",
                    crate::hex(&Sha256::digest(name.as_bytes()))
                );
                match self.read(&receipt, 64)? {
                    Some(owner) if owner != key.as_bytes() => continue,
                    None => {
                        match target.symlink_metadata() {
                            Ok(m) if m.is_file() => continue,
                            Ok(_) => return Err(Error::UnsafePath),
                            Err(e) if e.kind() == ErrorKind::NotFound => (),
                            Err(e) => return Err(io(e)),
                        }
                        self.publish(
                            &receipt,
                            &Resource {
                                size: key.len(),
                                sha256: crate::hex(&Sha256::digest(key)),
                            },
                            key.as_bytes(),
                        )?;
                    }
                    Some(_) => (),
                }
                let part = root.join(format!(".fl-{key}.part"));
                match OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&target)
                {
                    Ok(mut file) => {
                        let m = file.metadata().map_err(io)?;
                        if !m.is_file()
                            || m.len() != expected.size as u64
                            || hash(&mut file)? != expected.sha256
                        {
                            return Err(Error::Integrity);
                        }
                        if let Ok(other) = part.symlink_metadata() {
                            if m.dev() == other.dev() && m.ino() == other.ino() {
                                fs::remove_file(&part).map_err(io)?;
                                self.dir.sync_all().map_err(io)?
                            }
                        }
                        return Ok(name.clone());
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => (),
                    Err(_) => return Err(Error::UnsafePath),
                }
                let mut file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&part)
                    .map_err(io)?;
                let m = file.metadata().map_err(io)?;
                if !m.is_file()
                    || m.nlink() != 1
                    || m.mode() & 0o077 != 0
                    || m.len() > expected.size as u64
                {
                    return Err(Error::UnsafePath);
                }
                let mut offset = file.seek(SeekFrom::End(0)).map_err(io)? as usize;
                while offset < expected.size {
                    let end = expected.size.min(offset + 1024 * 1024);
                    let block = fetch(offset, end)?;
                    if block.len() != end - offset {
                        return Err(Error::Range);
                    }
                    file.write_all(&block).map_err(io)?;
                    file.sync_data().map_err(io)?;
                    offset = end;
                }
                if hash(&mut file)? != expected.sha256 {
                    fs::remove_file(part).map_err(io)?;
                    return Err(Error::Integrity);
                }
                file.sync_all().map_err(io)?;
                let info = part.symlink_metadata().map_err(io)?;
                if info.ino() != m.ino() || info.dev() != m.dev() || info.nlink() != 1 {
                    return Err(Error::Conflict);
                }
                fs::hard_link(&part, target).map_err(io)?;
                fs::remove_file(part).map_err(io)?;
                self.dir.sync_all().map_err(io)?;
                return Ok(name.clone());
            }
            Err(Error::Conflict)
        }
        /// Move a verified single-link file inside the leased private directory.
        /// Neither direction may replace another directory entry.
        pub(crate) fn relocate(
            &self,
            src: &str,
            dst: &str,
            resource: &Resource,
        ) -> Result<(), Error> {
            checked(src)?;
            checked(dst)?;
            let root = pinned(&self.dir);
            let validate = |path: &str| -> Result<_, Error> {
                let info = root.join(path).symlink_metadata().map_err(io)?;
                // SAFETY: geteuid takes no arguments.
                if !info.is_file() || info.nlink() != 1 || info.uid() != unsafe { libc::geteuid() }
                {
                    return Err(Error::Conflict);
                }
                let bytes = self.read(path, resource.size)?.ok_or(Error::Missing)?;
                verify(resource, &bytes)?;
                Ok((info.dev(), info.ino()))
            };
            let identity = validate(src)?;
            let old = CString::new(src).map_err(|_| Error::Invalid)?;
            let new = CString::new(dst).map_err(|_| Error::Invalid)?;
            let fd = self.dir.as_raw_fd();
            // SAFETY: both single-component paths are NUL-terminated and the directory remains borrowed.
            if unsafe {
                libc::renameat2(fd, old.as_ptr(), fd, new.as_ptr(), libc::RENAME_NOREPLACE)
            } != 0
            {
                return Err(io(std::io::Error::last_os_error()));
            }
            self.dir.sync_all().map_err(io)?;
            if validate(dst)? != identity {
                return Err(Error::Conflict);
            }
            Ok(())
        }
        pub(crate) fn private(root: &Path) -> Result<Self, Error> {
            let handle = Self::open(root)?;
            let info = handle.dir.metadata().map_err(io)?;
            // SAFETY: geteuid takes no arguments and has no failure path.
            if info.mode() & 0o077 != 0 || info.uid() != unsafe { libc::geteuid() } {
                return Err(Error::Denied);
            }
            handle.dir.try_lock().map_err(|_| Error::Conflict)?;
            Ok(handle)
        }

        pub(crate) fn replace_state(&self, bytes: &[u8]) -> Result<(), Error> {
            self.replace(bytes, |_| {})
        }

        fn replace(&self, bytes: &[u8], mut at: impl FnMut(&str)) -> Result<(), Error> {
            if bytes.len() > 16 * 1024 * 1024 {
                return Err(Error::Limit);
            }
            let root = pinned(&self.dir);
            let mut stage = Staging::named(&root)?;
            let path = stage.path.as_ref().ok_or(Error::Io)?;
            let (left, right) = bytes.split_at(bytes.len() / 2);
            stage.file.write_all(left).map_err(io)?;
            at("half");
            stage.file.write_all(right).map_err(io)?;
            stage.file.sync_all().map_err(io)?;
            at("synced");
            let info = path.symlink_metadata().map_err(io)?;
            let opened = stage.file.metadata().map_err(io)?;
            if info.ino() != opened.ino() || info.dev() != opened.dev() || info.nlink() != 1 {
                return Err(Error::Conflict);
            }
            fs::rename(path, root.join("ferrylight.state")).map_err(io)?;
            stage.path = None;
            at("renamed");
            self.dir.sync_all().map_err(io)?;
            at("durable");
            Ok(())
        }
        /// Validate a bounded list of regular upload candidates without opening their contents.
        pub fn has_upload_media(&self) -> Result<bool, Error> {
            let mut found = false;
            for (index, entry) in fs::read_dir(pinned(&self.dir)).map_err(io)?.enumerate() {
                if index >= 4096 {
                    return Err(Error::Limit);
                }
                let entry = entry.map_err(io)?;
                let name = entry.file_name();
                let name = name.to_str().ok_or(Error::UnsafePath)?;
                if name.rsplit_once('.').is_some_and(|(_, ext)| {
                    ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("mp4")
                }) {
                    checked(name)?;
                    let meta = entry.metadata().map_err(io)?;
                    if !meta.is_file() || meta.nlink() != 1 {
                        return Err(Error::UnsafePath);
                    }
                    found = true;
                }
            }
            Ok(found)
        }

        pub fn read(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, Error> {
            checked(name)?;
            if max > 16 * 1024 * 1024 + 32 {
                return Err(Error::Limit);
            }
            let file = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(pinned(&self.dir).join(name))
            {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(Error::UnsafePath),
            };
            let m = file.metadata().map_err(io)?;
            if !m.is_file() || m.len() > max as u64 {
                return Err(Error::Conflict);
            }
            let mut bytes = Vec::new();
            file.take(max as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(io)?;
            if bytes.len() as u64 != m.len() {
                return Err(Error::Conflict);
            }
            Ok(Some(bytes))
        }

        pub fn remove_checkpoint(&self, name: &str) -> Result<(), Error> {
            checked(name)?;
            let key = name
                .strip_prefix("ferrylight-")
                .and_then(|s| s.split_once('.'))
                .ok_or(Error::UnsafePath)?;
            if key.0.len() != 64
                || !key.0.bytes().all(|v| v.is_ascii_hexdigit())
                || key.1.contains('.')
                || !crate::transfer::checkpoint_suffix(&name["ferrylight-".len() + key.0.len()..])
            {
                return Err(Error::UnsafePath);
            }
            fs::remove_file(pinned(&self.dir).join(name)).map_err(io)?;
            self.dir.sync_all().map_err(io)
        }

        pub fn publish(&self, name: &str, expected: &Resource, data: &[u8]) -> Result<(), Error> {
            self.commit(name, expected, data, |_| {})
        }
        fn commit(
            &self,
            name: &str,
            expected: &Resource,
            data: &[u8],
            mut boundary: impl FnMut(&str),
        ) -> Result<(), Error> {
            checked(name)?;
            verify(expected, data)?;
            let mut staging = Staging::new(&self.dir)?;
            boundary("open");
            let (left, right) = data.split_at(data.len() / 2);
            staging.file.write_all(left).map_err(io)?;
            boundary("partial");
            staging.file.write_all(right).map_err(io)?;
            boundary("complete");
            staging.file.sync_all().map_err(io)?;
            boundary("sync");
            let source = CString::new(pinned(&staging.file).as_os_str().as_encoded_bytes())
                .map_err(|_| Error::Invalid)?;
            let dest = CString::new(name).map_err(|_| Error::UnsafePath)?;
            // SAFETY: both C strings and descriptors remain live for linkat. Only the source
            // procfs descriptor is followed. The destination is one checked name relative to dir.
            let rc = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    self.dir.as_raw_fd(),
                    dest.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            if rc != 0 {
                return Err(io(std::io::Error::last_os_error()));
            }
            boundary("linked");
            drop(staging);
            boundary("unlinked");
            self.dir.sync_all().map_err(io)?;
            boundary("durable");
            Ok(())
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        fn spec() -> Resource {
            Resource {
                size: 3,
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
            }
        }
        #[test]
        fn pinned_root_survives_replacement() {
            let root = std::env::temp_dir().join(format!("pin-{}", std::process::id()));
            fs::create_dir_all(root.join("inside")).unwrap();
            fs::create_dir(root.join("outside")).unwrap();
            let d = Directory::open(&root.join("inside")).unwrap();
            d.commit("item", &spec(), b"abc", |stage| {
                if stage == "sync" {
                    fs::rename(root.join("inside"), root.join("old")).unwrap();
                    std::os::unix::fs::symlink(root.join("outside"), root.join("inside")).unwrap();
                }
            })
            .unwrap();
            assert_eq!(fs::read(root.join("old/item")).unwrap(), b"abc");
            assert!(!root.join("outside/item").exists());
            fs::remove_dir_all(root).unwrap();
        }

        #[test]
        fn state_replacement_crashes() {
            if let Ok(stage) = std::env::var("FL_STATE_STAGE") {
                let dir = Directory::private(Path::new(".")).unwrap();
                dir.replace(b"new-snapshot+new-token", |s| {
                    if s == stage {
                        std::process::exit(86)
                    }
                })
                .unwrap();
                panic!("boundary not reached")
            }
            use std::os::unix::fs::DirBuilderExt;
            for stage in ["half", "synced", "renamed", "durable"] {
                let root =
                    std::env::temp_dir().join(format!("state-{}-{stage}", std::process::id()));
                fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
                Directory::private(&root)
                    .unwrap()
                    .replace_state(b"previous")
                    .unwrap();
                let result = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "transfer::directory::linux::tests::state_replacement_crashes",
                    ])
                    .current_dir(&root)
                    .env("FL_STATE_STAGE", stage)
                    .output()
                    .unwrap();
                assert_eq!(result.status.code(), Some(86));
                let dir = Directory::private(&root).unwrap();
                let data = dir.read("ferrylight.state", 128).unwrap().unwrap();
                assert_eq!(
                    data,
                    if matches!(stage, "half" | "synced") {
                        b"previous".to_vec()
                    } else {
                        b"new-snapshot+new-token".to_vec()
                    }
                );
                assert!(matches!(Directory::private(&root), Err(Error::Conflict)));
                dir.replace_state(b"new-snapshot+new-token").unwrap();
                fs::remove_dir_all(root).unwrap();
            }
        }

        #[test]
        fn crash_boundaries() {
            if let Ok(stage) = std::env::var("FL_TEST_STAGE") {
                let dir = Directory::open(Path::new(".")).unwrap();
                dir.commit("item", &spec(), b"abc", |s| {
                    if s == stage {
                        std::process::exit(86)
                    }
                })
                .unwrap();
                panic!("boundary not reached")
            }
            for stage in [
                "open", "partial", "complete", "sync", "linked", "unlinked", "durable",
            ] {
                let root =
                    std::env::temp_dir().join(format!("crash-{}-{stage}", std::process::id()));
                fs::create_dir(&root).unwrap();
                let result = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "transfer::directory::linux::tests::crash_boundaries",
                    ])
                    .current_dir(&root)
                    .env("FL_TEST_STAGE", stage)
                    .output()
                    .unwrap();
                assert_eq!(result.status.code(), Some(86));
                let dir = Directory::open(&root).unwrap();
                if root.join("item").exists() {
                    assert_eq!(fs::read(root.join("item")).unwrap(), b"abc");
                    assert_eq!(dir.publish("item", &spec(), b"abc"), Err(Error::Conflict));
                } else {
                    dir.publish("item", &spec(), b"abc").unwrap();
                }
                assert_eq!(fs::read(root.join("item")).unwrap(), b"abc");
                assert_eq!(dir.read("item", 3).unwrap().unwrap(), b"abc");
                fs::remove_dir_all(root).unwrap();
            }
        }
    }
}

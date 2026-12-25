//! Unix client for a host-provisioned gateway. See docs/network.md.
#[path = "shared/account.rs"]
mod account;
#[path = "shared/filter.rs"]
mod filter;
use base64::{engine::general_purpose::STANDARD, Engine};
use ferrylight_icloud::{
    client::{Cancellation, Client, Session, Store, Vault},
    library::{Catalog, Error, Resource},
    transfer::{safe, Directory},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    owner: String,
    origin: String,
    expires: u64,
    #[serde(default)]
    trash: Vec<String>,
}

type Probes = BTreeMap<String, (String, String)>;

struct FileStore {
    probe: (String, String),
    path: PathBuf,
    lease: Option<File>,
    approval: std::sync::Arc<std::sync::OnceLock<Vec<String>>>,
}
#[cfg(unix)]
impl Store for FileStore {
    fn load(&mut self, owner: &str) -> Result<Session, Error> {
        use std::os::unix::fs::MetadataExt;
        let meta = self.path.symlink_metadata().map_err(|_| Error::Io)?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.nlink() != 1 || meta.len() > 4096 {
            return Err(Error::Denied);
        }
        let f = File::open(&self.path).map_err(|_| Error::Io)?;
        f.try_lock().map_err(|_| Error::Conflict)?;
        let current = f.metadata().map_err(|_| Error::Io)?;
        if (meta.dev(), meta.ino()) != (current.dev(), current.ino()) {
            return Err(Error::Conflict);
        }
        let s: Fixture = serde_json::from_reader((&f).take(4097)).map_err(|_| Error::Invalid)?;
        if owner != s.owner || self.probe.0 != s.origin {
            return Err(Error::Scope);
        }
        if !s.trash.is_empty() && current.uid() != unsafe { libc::geteuid() } {
            return Err(Error::Denied);
        }
        self.approval.set(s.trash).map_err(|_| Error::Denied)?;
        self.lease = Some(f);
        Ok(Session {
            owner: s.owner,
            origin: s.origin,
            token: self.probe.1.clone(),
            expires: s.expires,
            address: None,
        })
    }
    fn clear(&mut self, _: &str) -> Result<(), Error> {
        use std::os::unix::fs::MetadataExt;
        let a = self.path.symlink_metadata().map_err(|_| Error::Io)?;
        let b = self
            .lease
            .as_ref()
            .ok_or(Error::Expired)?
            .metadata()
            .map_err(|_| Error::Io)?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(Error::Conflict);
        }
        fs::remove_file(&self.path).map_err(|_| Error::Io)
    }
}
#[cfg(not(unix))]
impl Store for FileStore {
    fn load(&mut self, _: &str) -> Result<Session, Error> {
        Err(Error::Denied)
    }
    fn clear(&mut self, _: &str) -> Result<(), Error> {
        Err(Error::Denied)
    }
}

const ROOTS: [&str; 4] = [
    "--directory",
    "--live-photo-directory",
    "--video-directory",
    "--screenshot-directory",
];

const HELP: &str =
    "ferrylight-fetch -u OWNER [--allow-loopback --session TEST_FILE] [--timeout-ms 5000]
Choose --auth-only, --logout, --list-libraries, -l/--list-albums or -d/--directory DIR
[--library ZONE] [-a/--album NAME]... [--size VERSION]... [--recent N] [--until-found N]
[--live-photo-directory DIR] [--video-directory DIR] [--screenshot-directory DIR]
[--exclude-filename GLOB]... [--skip-created-before ISO] [--skip-created-after ISO]
[--file-match-policy name-id7|name-size-dedup-with-suffix]
[--folder-structure none] [--align-raw as-is] [--live-photo-mov-filename-policy suffix]
[--set-exif-datetime] [--skip-screenshots] [--xmp-sidecar] [--xmp-sidecar-only] [--keep-existing-xmp] [--temp-suffix .part]
[--skip-videos] [--skip-photos] [--skip-live-photos] [--live-photo-size VERSION]
[--ignore-indexing-state] [--threads-num 1] [--watch-with-interval SECONDS] [--resume] [--force-size] [--dry-run [--probe-media]] [--only-print-filenames] [--no-progress-bar]
Repeat -u OWNER with distinct directories for a serial batch. Options before -u are defaults.
Loopback test markers must be piped on stdin. Requires a provisioned gateway session. Never supply passwords or Apple cookies.";
#[derive(Default)]
struct Options {
    values: BTreeMap<String, String>,
    sizes: Vec<String>,
    albums: Vec<String>,
    excludes: Vec<String>,
    recent: Option<usize>,
    until: Option<usize>,
    timeout: u64,
    interval: u32,
}
impl Options {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    // Only fixed messages cross the presentation boundary. Owner aliases,
    // paths, server responses and session values stay private.
    fn event(&self, level: &'static str, text: &'static str) {
        let Some(filter) = self.get("--log-level") else {
            return;
        };
        if self.has("--only-print-filenames")
            || !matches!(
                (filter, level),
                ("debug", _)
                    | ("info", "INFO" | "WARNING" | "ERROR")
                    | ("warning", "WARNING" | "ERROR")
                    | ("error", "ERROR")
            )
        {
            return;
        }
        let now = unsafe { libc::time(std::ptr::null_mut()) };
        let mut stamp = std::mem::MaybeUninit::uninit();
        // SAFETY: localtime_r writes one tm and does not retain either pointer.
        if unsafe { libc::localtime_r(&now, stamp.as_mut_ptr()) }.is_null() {
            return;
        }
        let tm = unsafe { stamp.assume_init() };
        println!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {level:<8} {text}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        );
    }
    fn parse(args: Vec<String>) -> Result<Vec<Self>, Option<String>> {
        let mut defaults = Self::default();
        let mut global = BTreeMap::new();
        let mut users = Vec::<Self>::new();
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(a, b)| (a, Some(b.to_string())));
            let key = match flag {
                "-u" => "--username",
                "-l" => "--list-albums",
                "-d" => "--directory",
                "-a" => "--album",
                k => k,
            };
            let mut value = match key {
                "--username"
                | "--directory"
                | "--video-directory"
                | "--live-photo-directory"
                | "--screenshot-directory"
                | "--temp-suffix"
                | "--align-raw"
                | "--folder-structure"
                | "--exclude-filename"
                | "--skip-created-before"
                | "--skip-created-after"
                | "--file-match-policy"
                | "--live-photo-mov-filename-policy"
                | "--session"
                | "--library"
                | "--album"
                | "--size"
                | "--live-photo-size"
                | "--recent"
                | "--until-found"
                | "--threads-num"
                | "--watch-with-interval"
                | "--log-level"
                | "--timeout-ms" => inline
                    .or_else(|| args.next())
                    .filter(|v| {
                        !v.is_empty()
                            && !v.starts_with('-')
                            && v.len() <= 4096
                            && !v.chars().any(char::is_control)
                    })
                    .ok_or(None)?,
                "--logout"
                | "--auto-delete"
                | "--prune-orphans"
                | "--prune-orphans-adopt-existing"
                | "--delete-after-download"
                | "--auth-only"
                | "--allow-loopback"
                | "--list-libraries"
                | "--list-albums"
                | "--keep-unicode-in-filenames"
                | "--skip-photos"
                | "--skip-screenshots"
                | "--set-exif-datetime"
                | "--xmp-sidecar"
                | "--keep-existing-xmp"
                | "--xmp-sidecar-only"
                | "--skip-videos"
                | "--skip-live-photos"
                | "--ignore-indexing-state"
                | "--resume"
                | "--force-size"
                | "--only-print-filenames"
                | "--dry-run"
                | "--probe-media"
                | "--no-progress-bar"
                    if inline.is_none() =>
                {
                    String::new()
                }
                _ => return Err(None),
            };
            if matches!(
                key,
                "--size"
                    | "--live-photo-size"
                    | "--username"
                    | "--align-raw"
                    | "--live-photo-mov-filename-policy"
            ) {
                value.make_ascii_lowercase()
            }
            if matches!(key, "--size" | "--live-photo-size")
                && !matches!(value.as_str(), "original" | "medium" | "thumb" | "adjusted")
                && !(key == "--size" && value == "alternative")
            {
                return Err(None);
            }
            if key == "--log-level"
                && !matches!(value.as_str(), "debug" | "info" | "warning" | "error")
            {
                return Err(None);
            }
            if matches!(
                key,
                "--allow-loopback"
                    | "--log-level"
                    | "--keep-existing-xmp"
                    | "--timeout-ms"
                    | "--threads-num"
                    | "--watch-with-interval"
                    | "--no-progress-bar"
                    | "--only-print-filenames"
            ) {
                if global.insert(key.to_owned(), value).is_some() {
                    return Err(None);
                }
                continue;
            }
            if key == "--username" {
                if users.len() >= 64 {
                    return Err(None);
                }
                users.push(Self::default());
            }
            let o = users.last_mut().unwrap_or(&mut defaults);
            match key {
                "--album" => o.albums.push(value),
                "--exclude-filename" => o.excludes.push(value),
                "--size" => {
                    if !o.sizes.contains(&value) {
                        o.sizes.push(value)
                    }
                }
                "--auth-only" | "--list-albums" | "--list-libraries" | "--skip-photos"
                | "--skip-videos" | "--skip-live-photos" | "--skip-screenshots" | "--dry-run"
                | "--probe-media" => {
                    // Repeating a read filter in the same profile is idempotent.
                    o.values.entry(key.to_owned()).or_insert(value);
                }
                _ => {
                    if o.values.insert(key.to_owned(), value).is_some() {
                        return Err(None);
                    }
                }
            }
        }
        // An explicit sequence of auth probes for a single owner can
        // safely reuse one session. Each probe reacquires the lease.
        let repeated_probe = users.len() > 1
            && users.iter().all(|u| {
                u.get("--username") == users[0].get("--username")
                    && u.has("--auth-only")
                    && !u.has("--session")
                    && u.values == users[0].values
            });
        if users.is_empty() || (users.len() > 1 && defaults.has("--session") && !repeated_probe) {
            return Err(None);
        }
        let mut owners = HashSet::new();
        let mut destinations = Vec::<PathBuf>::new();
        let mut sessions = HashSet::new();
        let multiple = users.len() > 1;
        for o in &mut users {
            o.values.extend(global.clone());
            for (key, value) in &defaults.values {
                o.values.entry(key.clone()).or_insert_with(|| value.clone());
            }
            o.excludes.splice(0..0, defaults.excludes.clone());
            o.albums.splice(0..0, defaults.albums.clone());
            let mut sizes = defaults.sizes.clone();
            for size in o.sizes.drain(..) {
                if !sizes.contains(&size) {
                    sizes.push(size);
                }
            }
            o.sizes = sizes;
            if let Some(reason) = o.conflict() {
                return Err(Some(reason));
            }
            o.validate().map_err(|_| None)?;
            if !repeated_probe && !owners.insert(o.get("--username").ok_or(None)?.to_owned()) {
                return Err(None);
            }
            if multiple && o.gallery() {
                return Err(None);
            }
            if multiple && !repeated_probe {
                if o.has("--logout") {
                    return Err(None);
                }
                for path in ROOTS.iter().filter_map(|k| o.get(k)) {
                    let path = fs::canonicalize(path).map_err(|_| None)?;
                    // A read-only batch may plan paths below another root.
                    // Identical roots and every overlapping write stay forbidden.
                    if destinations.iter().any(|d| {
                        d == &path
                            || (!o.has("--only-print-filenames")
                                && (d.starts_with(&path) || path.starts_with(d)))
                    }) {
                        return Err(None);
                    }
                    destinations.push(path);
                }
                if let Some(path) = o.get("--session") {
                    if !sessions.insert(fs::canonicalize(path).map_err(|_| None)?) {
                        return Err(None);
                    }
                }
            }
        }
        Ok(users)
    }
    // Conflict messages are built only from recognized flags. Never echo values.
    fn conflict(&self) -> Option<String> {
        if self.has("--skip-photos") && self.has("--skip-videos") {
            return Some("Only one of --skip-videos and --skip-photos can be used at a time for each configuration".into());
        }
        for (dir, skip) in [
            ("--live-photo-directory", "--skip-live-photos"),
            ("--screenshot-directory", "--skip-screenshots"),
            ("--video-directory", "--skip-videos"),
        ] {
            if self.has(dir) && self.has(skip) {
                return Some(format!(
                    "{dir} can't be combined with {skip} or --prune-orphans"
                ));
            }
        }
        if self.has("--xmp-sidecar-only")
            && (self.has("--until-found") || self.has("--only-print-filenames"))
        {
            return Some(concat!("--xmp-sidecar-only cannot be combined with --prune-orphans, --delete-after-download, ",
                "--keep-icloud-recent-days, --until-found or --only-print-filenames").into());
        }
        if self
            .get("--watch-with-interval")
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|v| v > 0)
            && [
                "--list-albums",
                "--list-libraries",
                "--auth-only",
                "--only-print-filenames",
            ]
            .iter()
            .any(|k| self.has(k))
        {
            return Some(concat!("--watch-with-interval is not compatible with --list-albums, --list-libraries, ",
                "--only-print-filenames, and --auth-only").into());
        }
        None
    }

    fn gallery(&self) -> bool {
        self.has("--auto-delete")
            || self.has("--prune-orphans")
            || self.has("--prune-orphans-adopt-existing")
    }
    fn validate(&mut self) -> Result<(), ()> {
        let o = self;
        if o.excludes.len() > 32
            || o.excludes
                .iter()
                .any(|s| s.is_empty() || !s.is_ascii() || s.len() > 128 || s.contains(['[', ']']))
            || !matches!(
                o.get("--file-match-policy"),
                None | Some("name-id7" | "name-size-dedup-with-suffix")
            )
        {
            return Err(());
        }
        for flag in ["--skip-created-before", "--skip-created-after"] {
            o.get(flag).map(filter::timestamp).transpose()?;
        }
        if o.has("--probe-media") && !o.has("--dry-run") {
            return Err(());
        }
        if o.has("--xmp-sidecar-only") && o.has("--set-exif-datetime") {
            return Err(());
        }
        if !matches!(
            o.get("--folder-structure"),
            None | Some("none" | "{:%Y/%B}" | "{:%Y}" | "{:%Y/%m}" | "{:%Y/%m/%d}")
        ) || !matches!(
            o.get("--align-raw"),
            None | Some("as-is" | "alternative" | "original")
        ) || !matches!(
            o.get("--live-photo-mov-filename-policy"),
            None | Some("original" | "suffix")
        ) {
            return Err(());
        }
        if let Some(suffix) = o.get("--temp-suffix") {
            if !ferrylight_icloud::transfer::checkpoint_suffix(suffix) {
                return Err(());
            }
        }
        if o.gallery() {
            let prune = o.has("--prune-orphans");
            if o.has("--auto-delete") == prune
                || o.has("--prune-orphans-adopt-existing") && !prune
                || !o.has("--allow-loopback")
                || !o.has("--session")
                || !o.has("--directory")
                || o.get("--folder-structure") != Some("none")
                || !o.sizes.is_empty()
                || !o.albums.is_empty()
                || !o.excludes.is_empty()
                || o.values.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "--username"
                            | "--session"
                            | "--allow-loopback"
                            | "--library"
                            | "--directory"
                            | "--folder-structure"
                            | "--auto-delete"
                            | "--prune-orphans"
                            | "--prune-orphans-adopt-existing"
                            | "--log-level"
                            | "--no-progress-bar"
                            | "--timeout-ms"
                    )
                })
            {
                return Err(());
            }
        }
        if o.has("--delete-after-download")
            && (!o.has("--allow-loopback")
                || !o.has("--directory")
                || o.get("--folder-structure") != Some("none")
                || !o.sizes.is_empty()
                || !o.albums.is_empty()
                || !o.excludes.is_empty()
                || o.values.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "--username"
                            | "--directory"
                            | "--session"
                            | "--allow-loopback"
                            | "--delete-after-download"
                            | "--folder-structure"
                            | "--log-level"
                            | "--no-progress-bar"
                            | "--timeout-ms"
                    )
                }))
        {
            return Err(());
        }
        let modes = [
            "--directory",
            "--list-libraries",
            "--list-albums",
            "--auth-only",
            "--logout",
        ];
        if modes.iter().filter(|k| o.has(k)).count() != 1
            || (o.has("--session") != o.has("--allow-loopback"))
            || !o.has("--username")
            || o.albums.len() > 100
        {
            return Err(());
        }
        if !o.has("--directory")
            && (!o.albums.is_empty()
                || !o.sizes.is_empty()
                || o.values.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "--session"
                            | "--username"
                            | "--allow-loopback"
                            | "--watch-with-interval"
                            | "--log-level"
                            | "--timeout-ms"
                            | "--library"
                            | "--list-albums"
                            | "--list-libraries"
                            | "--auth-only"
                            | "--logout"
                            | "--no-progress-bar"
                    )
                }))
        {
            return Err(());
        }
        o.interval = o
            .get("--watch-with-interval")
            .unwrap_or("0")
            .parse()
            .map_err(|_| ())?;
        if o.interval > 0 && (!o.has("--directory") || o.has("--only-print-filenames")) {
            return Err(());
        }
        if o.has("--logout") && o.has("--watch-with-interval") {
            return Err(());
        }
        o.recent = o
            .get("--recent")
            .map(str::parse)
            .transpose()
            .map_err(|_| ())?;
        o.until = o
            .get("--until-found")
            .map(str::parse)
            .transpose()
            .map_err(|_| ())?;
        o.timeout = o
            .get("--timeout-ms")
            .unwrap_or("5000")
            .parse()
            .map_err(|_| ())?;
        if !(50..=30000).contains(&o.timeout) {
            return Err(());
        }
        if let Some(n) = o.get("--threads-num") {
            n.parse::<i32>().map_err(|_| ())?;
        }
        if o.sizes.is_empty() {
            o.sizes.push("original".into())
        }
        Ok(())
    }
}

// A visible gateway snapshot cannot authorize removing an absent asset.
// Only handle the provably empty cleanup set. Unknown media, sidecars,
// folders and missing/incomplete originals require a Direct review.
fn covered(
    catalog: &Catalog,
    dir: &Directory,
    lock: &File,
    prune: bool,
    complete: bool,
) -> Result<BTreeMap<String, (String, usize, String)>, Error> {
    let entries = dir.gallery_entries(prune, lock)?;
    let mut names = HashSet::new();
    let mut rows = BTreeMap::new();
    if catalog.token().is_none_or(str::is_empty) {
        return Err(Error::Denied);
    }
    for id in catalog.ids() {
        let name = catalog.original_basename(id)?.ok_or(Error::Denied)?;
        let ext = name
            .rsplit_once('.')
            .ok_or(Error::Denied)?
            .1
            .to_ascii_lowercase();
        if !safe(name)
            || !names.insert(name.to_ascii_lowercase())
            || !matches!(
                (catalog.kind(id), ext.as_str()),
                (Some("image"), "jpg" | "jpeg" | "png" | "heic") | (Some("video"), "mp4" | "mov")
            )
            || !matches!(catalog.resource(id, "live-original"), Err(Error::Missing))
        {
            return Err(Error::Denied);
        }
        let r = catalog.resource(id, "original")?;
        if r.size == 0 || !existing(dir, name, &r)? && complete {
            return Err(Error::Conflict);
        }
        rows.insert(name.to_owned(), (id.to_owned(), r.size, r.sha256));
    }
    if rows.is_empty() {
        return Err(Error::Denied);
    }
    for name in entries {
        if name.contains('.') && !rows.contains_key(&name) {
            return Err(Error::Denied);
        }
    }
    Ok(rows)
}

fn existing(dir: &Directory, name: &str, expected: &Resource) -> Result<bool, Error> {
    match dir.read(name, expected.size)? {
        None => Ok(false),
        Some(data)
            if data.len() == expected.size
                && ferrylight_icloud::hex(&Sha256::digest(&data)) == expected.sha256 =>
        {
            Ok(true)
        }
        _ => Err(Error::Conflict),
    }
}

// Only insert a fresh APP1 before the first image scan. Never edit a verified original.
fn dated_jpeg(bytes: &[u8], exif: &[u8], inline: bool) -> Result<Vec<u8>, Error> {
    let bad = Error::Invalid;
    if !bytes.starts_with(&[255, 216]) || !bytes.ends_with(&[255, 217]) {
        return Err(bad);
    }
    let mut i = 2;
    let mut insert = 2;
    let mut frame = false;
    loop {
        let header = bytes.get(i..i + 4).ok_or(Error::Invalid)?;
        if header[0] != 255 || matches!(header[1], 0 | 0xd0..=0xd9 | 0xff) {
            return Err(bad);
        }
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        if len < 2 {
            return Err(bad);
        }
        let end = i + 2 + len;
        let payload = bytes.get(i + 4..end).ok_or(Error::Invalid)?;
        match header[1] {
            0xe0 if i == 2 => insert = end,
            0xe1 if payload.starts_with(b"Exif") => return Err(Error::Conflict),
            0xc0..=0xc2 if len >= 11 => frame = true,
            0xda if frame && len >= 8 && end + 2 < bytes.len() => break,
            0xda => return Err(bad),
            _ => (),
        }
        i = end;
    }
    let len = u16::try_from(exif.len() + 2).map_err(|_| Error::Limit)?;
    if bytes.len() + exif.len() + 4 > 16 * 1024 * 1024 {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(bytes.len() + exif.len() + 4);
    // Only discard redundant, reversible JFIF headers without density
    // or thumbnails. Preserve any nonstandard APP0 payload verbatim.
    let replace = inline && (0..=2).any(|minor| bytes[2..insert] == jfif(minor));
    out.extend_from_slice(&bytes[..if replace { 2 } else { insert }]);
    out.extend_from_slice(&[255, 225]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(exif);
    out.extend_from_slice(&bytes[insert..]);
    Ok(out)
}

fn jfif(minor: u8) -> [u8; 18] {
    let mut header = *b"\xff\xe0\x00\x10JFIF\x00\x01\x00\x00\x00\x01\x00\x01\x00\x00";
    header[10] = minor;
    header
}

// Verify a previous export against the original digest. Never trust a date
// alone, edit an existing path, or accept an arbitrary extra JPEG segment.
fn dated_existing(
    dir: &Directory,
    name: &str,
    resource: &Resource,
    exif: &[u8],
) -> Result<bool, Error> {
    let max = resource
        .size
        .saturating_add(exif.len() + 4)
        .min(16 * 1024 * 1024);
    let Some(bytes) = dir.read(name, max)? else {
        return Ok(false);
    };
    let same = |raw: &[u8]| {
        raw.len() == resource.size
            && ferrylight_icloud::hex(&Sha256::digest(raw)) == resource.sha256
    };
    if same(&bytes) {
        return Ok(true);
    }
    let start = if bytes.get(2..4) == Some(&[255, 224]) {
        4 + u16::from_be_bytes(
            bytes
                .get(4..6)
                .ok_or(Error::Conflict)?
                .try_into()
                .map_err(|_| Error::Conflict)?,
        ) as usize
    } else {
        2
    };
    let end = start + 4 + exif.len();
    if bytes.get(start + 4..end) != Some(exif) {
        return Err(Error::Conflict);
    }
    for minor in [None, Some(0), Some(1), Some(2)] {
        let mut original = bytes[..start].to_vec();
        if let Some(m) = minor {
            original.extend_from_slice(&jfif(m));
        }
        original.extend_from_slice(&bytes[end..]);
        if same(&original) && dated_jpeg(&original, exif, true)? == bytes {
            return Ok(true);
        }
    }
    Err(Error::Conflict)
}

fn partial(dir: &Directory, name: &str, size: usize) -> Result<Vec<u8>, Error> {
    let Some(mut raw) = dir.read(name, size + 32)? else {
        return Ok(vec![]);
    };
    if raw.len() <= 32 || raw.len() >= size + 32 || Sha256::digest(&raw[32..])[..] != raw[..32] {
        return Err(Error::Integrity);
    }
    raw.drain(..32);
    Ok(raw)
}

fn save(root: &Directory, name: &str, bytes: &[u8]) -> Result<(), Error> {
    let mut raw = Sha256::digest(bytes).to_vec();
    raw.extend_from_slice(bytes);
    let expected = Resource {
        size: raw.len(),
        sha256: ferrylight_icloud::hex(&Sha256::digest(&raw)),
    };
    root.publish(name, &expected, &raw)
}

static STOP: AtomicBool = AtomicBool::new(false);
static INTERRUPTED_INDEX: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
static INTERRUPT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
#[cfg(target_os = "linux")]
extern "C" fn stop(sig: libc::c_int) {
    INTERRUPT.store(sig, Ordering::Release);
    STOP.store(true, Ordering::Release);
}

fn run(users: &[Options]) -> Result<(), Error> {
    let seconds = users[0].interval;
    let mut probes = Probes::new();
    if users[0].has("--allow-loopback") {
        use std::io::IsTerminal;
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return Err(Error::Denied);
        }
        let mut bytes = Vec::new();
        stdin
            .take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Io)?;
        if bytes.len() > 65536 {
            return Err(Error::Limit);
        }
        let entries: Vec<(String, String, String)> =
            serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if entries.len() > 64 {
            return Err(Error::Limit);
        }
        for (owner, origin, marker) in entries {
            if probes.insert(owner, (origin, marker)).is_some() {
                return Err(Error::Scope);
            }
        }
        if users
            .iter()
            .any(|o| !probes.contains_key(o.get("--username").unwrap_or_default()))
        {
            return Err(Error::Scope);
        }
    }
    install_handlers()?;
    // Keep an independent cursor per configured profile. Only completed
    // passes can become the base of another pass.
    let mut previous: Vec<Option<(Vec<u8>, Catalog)>> = users.iter().map(|_| None).collect();
    let mut cycles = 0;
    loop {
        if STOP.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        let mut failure = None;
        let mut denied = 0;
        for (user, cache) in users.iter().zip(&mut previous) {
            if STOP.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            match pass(user, &probes, cache) {
                Ok(()) => (),
                Err(Error::Cancelled) => return Err(Error::Cancelled),
                Err(Error::Denied) if seconds > 0 && users.len() > 1 && !user.has("--logout") => {
                    // A fresh pass must establish authorization before using any cursor.
                    *cache = None;
                    denied += 1;
                    eprintln!("Denied");
                }
                Err(error) => {
                    // One-shot batches stop at the failed owner. Watch can
                    // finish the current read cycle for independent owners.
                    if seconds == 0 || user.has("--logout") {
                        return Err(error);
                    }
                    failure.get_or_insert(error);
                }
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        if denied == users.len() {
            return Err(Error::Denied);
        }
        if seconds == 0 {
            return Ok(());
        }
        // Periodic full snapshots bound the lifetime of token history.
        cycles += 1;
        if cycles == 64 {
            previous.fill_with(|| None);
            cycles = 0;
        }
        let start = std::time::Instant::now();
        let interval = Duration::from_secs(seconds.into());
        while start.elapsed() < interval {
            if STOP.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            std::thread::sleep(
                interval
                    .saturating_sub(start.elapsed())
                    .min(Duration::from_millis(50)),
            );
        }
    }
}

fn pass(o: &Options, probes: &Probes, cache: &mut Option<(Vec<u8>, Catalog)>) -> Result<(), Error> {
    let owner = o.get("--username").ok_or(Error::Invalid)?;
    let approval = std::sync::Arc::new(std::sync::OnceLock::new());
    let store: Box<dyn Store> = match o.get("--session") {
        Some(path) if o.has("--allow-loopback") => Box::new(FileStore {
            probe: probes.get(owner).ok_or(Error::Scope)?.clone(),
            path: path.into(),
            lease: None,
            approval: approval.clone(),
        }),
        None => Box::new(Vault::gateway()),
        _ => return Err(Error::Denied),
    };
    let mut client = Client::open(
        store,
        owner,
        o.has("--allow-loopback"),
        Duration::from_millis(o.timeout),
        Cancellation::observing(&STOP),
    )?;
    if o.has("--delete-after-download") && approval.get().is_none_or(Vec::is_empty) {
        return Err(Error::Denied);
    }
    if o.has("--logout") {
        return client.logout();
    }
    // Start the authenticated pass only after the host has authorized it.
    // Recheck local expiry and cancellation before accessing destinations;
    // the authenticated library request below also checks server acceptance.
    o.event("DEBUG", "Authenticating...");
    o.event("DEBUG", "Checking session token validity");
    client.check()?;
    for directory in ROOTS.iter().filter_map(|k| o.get(k)) {
        client.check_output(directory)?;
    }
    o.event("DEBUG", "Checking session token validity");
    if o.has("--auth-only") || o.has("--list-libraries") {
        let zones = client.libraries()?;
        o.event("DEBUG", "Session token is still valid");
        if o.has("--auth-only") {
            o.event("INFO", "Authentication completed successfully");
        } else {
            println!("{}", zones.keys().cloned().collect::<Vec<_>>().join("\n"));
        }
        return Ok(());
    }
    let zone = o.get("--library").unwrap_or("PrimarySync");
    let zones = client.index_states()?;
    o.event("DEBUG", "Session token is still valid");
    let mut state = *zones.get(zone).ok_or(Error::Missing)?;
    // Only an unbroken run of explicit RUNNING answers permits an incomplete
    // listing. A later FINISHED is independently authoritative.
    let mut unknown = state.is_none();
    let ignore = o.has("--ignore-indexing-state");
    // Announce the first blocking wait. Explicitly tolerated RUNNING
    // responses instead use the bounded partial-listing notice below.
    match state {
        None => o.event(
            "DEBUG",
            "Library indexing state is None (attempt 1/15), retrying in 4s",
        ),
        Some(false) if !ignore => o.event(
            "DEBUG",
            "Library indexing state is RUNNING (attempt 1/15), retrying in 4s",
        ),
        _ => (),
    }
    for _ in 1..15 {
        if state == Some(true) {
            break;
        }
        let since = std::time::Instant::now();
        let pause = Duration::from_secs(4);
        while since.elapsed() < pause {
            if STOP.load(Ordering::Acquire) {
                INTERRUPTED_INDEX.store(true, Ordering::Release);
                return Err(Error::Cancelled);
            }
            std::thread::sleep(
                pause
                    .saturating_sub(since.elapsed())
                    .min(Duration::from_millis(50)),
            );
        }
        client.check()?;
        state = *client.index_states()?.get(zone).ok_or(Error::Missing)?;
        unknown |= state.is_none();
    }
    let incomplete = state != Some(true);
    if incomplete {
        if unknown {
            // A valid but inconclusive response is not a malformed payload.
            // Keep the native and filename-only error channels unchanged.
            if !o.has("--log-level") || o.has("--only-print-filenames") {
                return Err(Error::Invalid);
            }
            o.event(
                "ERROR",
                "Library indexing state unavailable after 15 checks",
            );
            return Err(Error::Indexing);
        }
        if !ignore {
            if !o.has("--only-print-filenames") {
                println!("Library has not finished indexing yet");
            }
            return Err(Error::Indexing);
        }
        let notice = "Indexing (15 checks). List may be partial.";
        if o.has("--only-print-filenames") {
            eprintln!("{notice}");
        } else {
            println!("{notice}");
        }
    }
    if !o.has("--list-albums") && o.albums.is_empty() {
        o.event("DEBUG", "Looking up all photos and videos...");
    }
    let catalog = match cache.take() {
        Some((scope, mut prior)) => {
            if client.destination_scope(&prior)? != scope {
                return Err(Error::Scope);
            }
            client.refresh(&mut prior)?;
            prior
        }
        None => client.read(zone)?,
    };
    if o.has("--delete-after-download") {
        use ferrylight_icloud::client::backup::Outcome;
        client.backup_local(
            Path::new(o.get("--directory").ok_or(Error::Invalid)?),
            catalog,
            approval.get().ok_or(Error::Denied)?,
            |result| match result {
                Outcome::Downloading => o.event("DEBUG", "Downloading original..."),
                Outcome::Published => o.event("INFO", "Downloaded original"),
                Outcome::Existing => o.event("DEBUG", "Verified original already exists"),
                Outcome::Submitting => o.event("DEBUG", "Requesting soft trash..."),
                Outcome::Deferred => o.event(
                    "ERROR",
                    "Could not delete backed-up photo. Try again later.",
                ),
                Outcome::Unconfirmed => o.event(
                    "WARNING",
                    "Trash unconfirmed. Verify remote state before retrying.",
                ),
                Outcome::Confirmed => o.event("INFO", "Verified backup and soft trash"),
            },
        )?;
        if incomplete {
            o.event("WARNING", "Downloads done. Listing may be incomplete.");
        } else {
            o.event("INFO", "All photos and videos have been downloaded");
        }
        return Ok(());
    }
    if o.has("--list-albums") {
        println!(
            "Albums:\n{}",
            catalog
                .albums()
                .filter(|a| a.members.is_some())
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
        return Ok(());
    }
    let print = o.has("--only-print-filenames");
    let dry = o.has("--dry-run") || print;
    let sidecar_only = o.has("--xmp-sidecar-only");
    let mut outputs = BTreeMap::new();
    let probe = o.has("--probe-media") && !print && !sidecar_only;
    if !dry || print || probe {
        for root in ROOTS.iter().filter_map(|k| o.get(k)) {
            if outputs.contains_key(root) {
                continue;
            }
            let dir = Directory::open(Path::new(root))?;
            dir.bind_scope(&client.destination_scope(&catalog)?, dry || o.gallery())?;
            outputs.insert(root, dir);
        }
    }
    let prune = o.has("--prune-orphans");
    let held = if o.gallery() {
        if incomplete {
            return Err(Error::Denied);
        }
        let dir = outputs
            .get(o.get("--directory").ok_or(Error::Invalid)?)
            .ok_or(Error::Invalid)?;
        let lock = dir.hold_gallery(prune)?;
        let before = covered(&catalog, dir, &lock, prune, false)?;
        dir.bind_scope(&client.destination_scope(&catalog)?, false)?;
        Some((lock, before))
    } else {
        None
    };
    let mut ids = Vec::new();
    if o.albums.is_empty() {
        for id in catalog.ids() {
            let date = catalog.metadata(id)?["utcMillis"].as_i64();
            ids.push((date, id))
        }
        ids.sort_by_key(|(date, _)| std::cmp::Reverse(*date))
    } else {
        let mut seen = HashSet::new();
        for name in &o.albums {
            let mut albums = catalog
                .albums()
                .filter(|a| a.name == *name && a.members.is_some());
            let album = albums.next().ok_or(Error::Missing)?;
            if albums.next().is_some() {
                return Err(Error::Conflict);
            }
            for id in catalog.members(&album.id)? {
                if seen.insert(id) {
                    ids.push((None, id.as_str()))
                }
            }
        }
    }
    use std::io::IsTerminal;
    let progress = std::io::stdout().is_terminal() && !o.has("--no-progress-bar");
    let mut published = 0usize;
    let mut found = 0;
    let mut skipped = false;
    let mut kept_xmp = false;
    let mut targets = HashSet::new();
    let mut recent = 0;
    let bound = |flag| {
        o.get(flag)
            .map(filter::timestamp)
            .transpose()
            .map_err(|_| Error::Conflict)
    };
    let before = bound("--skip-created-before")?;
    let after = bound("--skip-created-after")?;
    let mut budget = 8_000_000;
    'assets: for (_, id) in ids {
        client.check()?;
        if !catalog.in_collection(id, "visible")? {
            continue;
        }
        if o.recent == Some(recent) || o.until.is_some_and(|n| found >= n) {
            break;
        }
        recent += 1;
        if before.is_some() || after.is_some() {
            let time = catalog.metadata(id)?["utcMillis"]
                .as_i64()
                .ok_or(Error::Missing)?;
            if before.is_some_and(|t| time < t) || after.is_some_and(|t| time > t) {
                continue;
            }
        }
        let video = catalog.kind(id) == Some("video");
        if (video && o.has("--skip-videos")) || (!video && o.has("--skip-photos")) {
            continue;
        }
        let screenshot = catalog.is_screenshot(id)?;
        if screenshot && o.has("--skip-screenshots") {
            continue;
        }
        let primary = if screenshot {
            o.get("--screenshot-directory")
        } else {
            None
        }
        .or_else(|| {
            if video {
                o.get("--video-directory")
            } else {
                None
            }
        })
        .or_else(|| o.get("--directory"))
        .ok_or(Error::Invalid)?;
        // Filter a named asset once, before selecting either component.
        // Generated fallback names still have their own exclusion check.
        let keep = o.has("--keep-unicode-in-filenames");
        let provider_name = if let Some(base) = catalog.original_basename(id)? {
            if (!safe(base) && !ferrylight_icloud::transfer::unicode_leaf(base))
                || !matches!(
                    base.rsplit_once('.')
                        .map(|(_, e)| e.to_ascii_lowercase())
                        .as_deref(),
                    Some("jpeg" | "jpg" | "heic" | "png" | "mov" | "mp4" | "dng")
                )
            {
                return Err(Error::UnsafePath);
            }
            let name: String = if keep {
                base.to_owned()
            } else {
                base.chars().filter(char::is_ascii).collect()
            };
            if !(safe(&name) || keep && ferrylight_icloud::transfer::unicode_leaf(&name)) {
                return Err(Error::UnsafePath);
            }
            for pattern in &o.excludes {
                if filter::matches_name(pattern, &name, &mut budget)? {
                    continue 'assets;
                }
            }
            Some(name)
        } else {
            None
        };
        let mut sizes = Vec::new();
        let mut complete = true;
        for size in &o.sizes {
            let size = catalog.aligned(id, size, o.get("--align-raw").unwrap_or("as-is"))?;
            let version = match catalog.resource(id, size) {
                Ok(_) => size,
                Err(Error::Missing) => {
                    if o.has("--force-size")
                        || matches!(catalog.resource(id, "original"), Err(Error::Missing))
                    {
                        complete = false;
                        // A missing requested rendition is a normal exclusion
                        // in filename-only mode when its original exists.
                        if !print
                            || provider_name.is_none()
                            || catalog.resource(id, "original").is_err()
                        {
                            skipped = true;
                            eprintln!("Missing");
                        }
                        continue;
                    }
                    catalog.resource(id, "original")?;
                    "original"
                }
                Err(e) => return Err(e),
            };
            if !sizes.contains(&version) {
                sizes.push(version)
            }
        }
        let live = format!("live-{}", o.get("--live-photo-size").unwrap_or("original"));
        if !video && !sidecar_only && !o.has("--skip-live-photos") {
            match catalog.resource(id, &live) {
                Ok(_) => sizes.push(&live),
                Err(Error::Missing) => (),
                Err(e) => return Err(e),
            }
        }
        'versions: for version in sizes {
            let name = match (
                version.starts_with("live-"),
                o.get("--live-photo-mov-filename-policy"),
            ) {
                (true, Some("original")) => format!("{id}.MOV"),
                (true, Some("suffix")) if catalog.heic(id)? => format!("{id}_HEVC.MOV"),
                (true, Some("suffix")) => format!("{id}.MOV"),
                (false, _)
                    if version == "original"
                        && catalog.original_type(id)? == Some("public.jpeg") =>
                {
                    format!("{id}.JPG")
                }
                _ => format!("{id}.{version}"),
            };
            let name = if let Some(base) = &provider_name {
                let (stem, ext) = base.rsplit_once('.').ok_or(Error::UnsafePath)?;
                match version {
                    "original" => base.clone(),
                    "alternative"
                        if catalog.alternative_type(id)? == Some("com.adobe.raw-image") =>
                    {
                        format!("{stem}.DNG")
                    }
                    live if live.starts_with("live-") => {
                        let suffix = if ext.eq_ignore_ascii_case("heic")
                            && o.get("--live-photo-mov-filename-policy") != Some("original")
                        {
                            "_HEVC"
                        } else {
                            ""
                        };
                        let size = match live {
                            "live-medium" => "-medium",
                            "live-thumb" => "-thumb",
                            _ => "",
                        };
                        format!("{stem}{suffix}{size}.MOV")
                    }
                    _ => name,
                }
            } else {
                name
            };
            for pattern in &o.excludes {
                if filter::matches_name(pattern, &name, &mut budget)? {
                    continue 'versions;
                }
            }
            let name = if o.get("--file-match-policy") == Some("name-id7") {
                let (stem, ext) = name.rsplit_once('.').ok_or(Error::UnsafePath)?;
                let suffix: String = STANDARD.encode(id).chars().take(7).collect();
                format!("{stem}_{suffix}.{ext}")
            } else {
                name
            };
            if !(safe(&name) || keep && ferrylight_icloud::transfer::unicode_leaf(&name)) {
                return Err(Error::UnsafePath);
            }
            let companion = version.starts_with("live-");
            let root = if companion {
                o.get("--live-photo-directory").unwrap_or(primary)
            } else {
                primary
            };
            let Some(mut dir) = outputs.get(root) else {
                continue;
            };
            let mut path = Path::new(root).to_path_buf();
            let child;
            let layout = o
                .get("--folder-structure")
                .or_else(|| provider_name.as_ref().map(|_| "{:%Y/%m/%d}"));
            if let Some(style) = layout.filter(|v| *v != "none") {
                let date = catalog.calendar(id)?.replace('-', "/");
                let localized;
                let prefix = match style {
                    "{:%Y/%B}" => {
                        let months: [String; 12] = serde_json::from_str(
                            &std::env::var("FERRYLIGHT_MONTHS").map_err(|_| Error::UnsafePath)?,
                        )
                        .map_err(|_| Error::UnsafePath)?;
                        let index = date[5..7].parse::<usize>().map_err(|_| Error::UnsafePath)?;
                        let month = months.get(index.wrapping_sub(1)).ok_or(Error::UnsafePath)?;
                        if month.is_empty()
                            || month.len() > 48
                            || !month.chars().all(char::is_alphabetic)
                        {
                            return Err(Error::UnsafePath);
                        }
                        localized = format!("{}/{}", &date[..4], month);
                        &localized[..]
                    }
                    "{:%Y}" => &date[..4],
                    "{:%Y/%m}" => &date[..7],
                    _ => &date,
                };
                path.push(prefix);
                child = dir.dated(prefix, !dry)?;
                let Some(sub) = child.as_ref() else {
                    if probe {
                        client.probe_media(&catalog, id, version)?;
                        if version == "original" {
                            o.event("INFO", "[DRY RUN] Would download original");
                        }
                    }
                    if print {
                        let file = path.join(&name);
                        let display = file.to_str().ok_or(Error::UnsafePath)?;
                        client.check_output(display)?;
                        println!("{display}");
                    }
                    complete = false;
                    continue;
                };
                dir = sub;
            }
            path.push(&name);
            let inline = !video
                && !companion
                && !sidecar_only
                && o.has("--set-exif-datetime")
                && name.rsplit_once('.').is_some_and(|(_, ext)| {
                    ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg")
                });
            let mut companions = |client: &mut Client<Box<dyn Store>>| -> Result<(), Error> {
                if companion || dry {
                    return Ok(());
                }
                if !video && !inline && o.has("--set-exif-datetime") {
                    client.check()?;
                    let expected = catalog.resource(id, version)?;
                    let bytes = dir.read(&name, expected.size)?.ok_or(Error::Missing)?;
                    if bytes.len() != expected.size
                        || ferrylight_icloud::hex(&Sha256::digest(&bytes)) != expected.sha256
                    {
                        return Err(Error::Integrity);
                    }
                    if bytes.starts_with(&[255, 216]) {
                        let data = dated_jpeg(&bytes, &catalog.sidecar(id, "exif")?, false)?;
                        let key = format!("{name}.dated.jpg");
                        let dated = Resource {
                            size: data.len(),
                            sha256: ferrylight_icloud::hex(&Sha256::digest(&data)),
                        };
                        client.check()?;
                        if !existing(dir, &key, &dated)? {
                            dir.publish(&key, &dated, &data)?;
                        }
                    }
                }
                if !(sidecar_only || o.has("--xmp-sidecar")) {
                    return Ok(());
                }
                if STOP.load(Ordering::Acquire) {
                    return Err(Error::Cancelled);
                }
                let data = catalog.sidecar(id, "xmp-download")?;
                let key = format!("{name}.xmp");
                let expected = Resource {
                    size: data.len(),
                    sha256: ferrylight_icloud::hex(&Sha256::digest(&data)),
                };
                if !targets.insert(path.clone()) {
                    return Err(Error::Conflict);
                }
                client.check()?;
                match dir.sidecar_matches(&key, &data)? {
                    Some(true) => (),
                    Some(false) if o.has("--keep-existing-xmp") => {
                        kept_xmp = true;
                        o.event("WARNING", "Not overwriting XMP file");
                    }
                    Some(false) => return Err(Error::Conflict),
                    None => {
                        client.check()?;
                        dir.publish_sidecar(&key, &expected, &data)?;
                    }
                }
                Ok(())
            };
            let stamp = inline
                .then(|| catalog.sidecar(id, "jpeg-time"))
                .transpose()?;
            if sidecar_only
                || match &stamp {
                    Some(exif) => {
                        dated_existing(dir, &name, &catalog.resource(id, version)?, exif)?
                    }
                    None => existing(dir, &name, &catalog.resource(id, version)?)?,
                }
            {
                if !sidecar_only && !dry && version == "original" {
                    o.event("DEBUG", "Verified original already exists");
                }
                companions(&mut client)?;
                continue;
            }
            complete = false;
            if print {
                let display = path.to_str().ok_or(Error::UnsafePath)?;
                client.check_output(display)?;
                println!("{display}");
            }
            if dry {
                if probe {
                    client.probe_media(&catalog, id, version)?;
                    if version == "original" {
                        o.event("INFO", "[DRY RUN] Would download original");
                    }
                }
                continue;
            }
            let checkpoint = format!(
                "ferrylight-{}{}",
                client.partial_key(&catalog, id, version)?,
                o.get("--temp-suffix").unwrap_or(".part")
            );
            let mut bytes = if o.has("--resume") || o.has("--temp-suffix") {
                partial(dir, &checkpoint, catalog.resource(id, version)?.size)?
            } else {
                vec![]
            };
            let loaded = !bytes.is_empty();
            if version == "original" {
                o.event("DEBUG", "Downloading original...");
            }
            let resource = match client.resume(&catalog, id, version, &mut bytes) {
                Err(Error::Retry)
                    if !bytes.is_empty()
                        && !loaded
                        && (o.has("--resume") || o.has("--temp-suffix")) =>
                {
                    client.check()?;
                    save(dir, &checkpoint, &bytes)?;
                    return Err(Error::Retry);
                }
                r => r?,
            };
            client.check()?;
            if let Some(exif) = stamp {
                if bytes.len() != resource.size
                    || ferrylight_icloud::hex(&Sha256::digest(&bytes)) != resource.sha256
                {
                    return Err(Error::Integrity);
                }
                o.event("DEBUG", "Setting EXIF timestamp");
                let data = dated_jpeg(&bytes, &exif, true)?;
                let target = Resource {
                    size: data.len(),
                    sha256: ferrylight_icloud::hex(&Sha256::digest(&data)),
                };
                client.check()?;
                dir.publish(&name, &target, &data)?;
            } else {
                dir.publish(&name, &resource, &bytes)?;
            }
            if version == "original" {
                o.event("INFO", "Downloaded original");
            }
            if loaded {
                dir.remove_checkpoint(&checkpoint)?
            }
            drop(bytes);
            companions(&mut client)?;
            if progress {
                published += 1;
                eprintln!("{published} resources published");
            }
        }
        found = if complete && (!dry || print || probe) {
            found + 1
        } else {
            0
        };
    }
    if let Some((lock, before)) = held {
        let dir = outputs
            .get(o.get("--directory").ok_or(Error::Invalid)?)
            .ok_or(Error::Invalid)?;
        let fresh = client.read(zone)?;
        if skipped
            || fresh.token() != catalog.token()
            || covered(&fresh, dir, &lock, prune, true)? != before
        {
            return Err(Error::Conflict);
        }
    }
    if !skipped && !kept_xmp && o.albums.is_empty() {
        if incomplete && !dry && !sidecar_only {
            o.event("WARNING", "Downloads done. Listing may be incomplete.");
        } else if dry {
            o.event("INFO", "Dry run completed");
        } else if sidecar_only {
            o.event("INFO", "Sidecar download completed");
        } else if o.recent.is_none()
            && o.until.is_none()
            && o.excludes.is_empty()
            && before.is_none()
            && after.is_none()
            && !o.has("--skip-photos")
            && !o.has("--skip-videos")
            && !o.has("--skip-screenshots")
            && !o.has("--skip-live-photos")
            && !o.has("--force-size")
        {
            o.event("INFO", "All photos and videos have been downloaded");
        } else {
            o.event("INFO", "Selected downloads completed");
        }
    }
    if o.interval != 0 {
        *cache = Some((client.destination_scope(&catalog)?, catalog));
    }
    Ok(())
}

fn install_handlers() -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: this standalone CLI owns the process. The handler only sets a static atomic.
        if unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            return Err(Error::Io);
        }
    }
    Ok(())
}
fn main() -> ExitCode {
    if std::env::args_os().skip(1).eq(["--package-id"]) {
        println!(
            "{} {}",
            concat!("fl-role-v1-", env!("CARGO_BIN_NAME")),
            option_env!("FL_PACKAGE_ID").unwrap_or("unbound")
        );
        return ExitCode::SUCCESS;
    }
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        return ExitCode::from(2);
    };
    if args.len() == 1 {
        match args[0].as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("ferrylight-fetch {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => (),
        }
    }
    if args.first().is_some_and(|s| s == "account") {
        if args.len() == 2 && args[1] == "--help" {
            println!("account PROFILE [--local-ca FILE] login HTTPS_ORIGIN IPV4 | status | renew | quota | people ZONE | logout | albums ZONE | snapshot ZONE | upload ZONE DIR FILE [COMPANION] | create ZONE BASE TITLE | add ZONE BASE ALBUM ASSET | favorite ZONE BASE ASSET true|false");
            return ExitCode::SUCCESS;
        }
        return match install_handlers().and_then(|_| account::account(&args[1..])) {
            Ok(()) => ExitCode::SUCCESS,
            Err(Error::Cancelled) => ExitCode::from(130),
            Err(e) => {
                eprintln!("{e:?}");
                ExitCode::FAILURE
            }
        };
    }
    match Options::parse(args) {
        Err(message) => {
            if let Some(reason) = message {
                println!("{reason}");
            } else {
                eprintln!("Invalid arguments");
            }
            ExitCode::from(2)
        }
        Ok(options) => {
            let watch = options[0].interval != 0;
            let filenames = options.iter().any(|o| o.has("--only-print-filenames"));
            match run(&options) {
                Ok(()) => ExitCode::SUCCESS,
                Err(Error::Cancelled) => {
                    // Release transfer and directory guards before restoring the
                    // default disposition, so waitpid sees the original signal.
                    #[cfg(target_os = "linux")]
                    if watch || INTERRUPTED_INDEX.load(Ordering::Acquire) {
                        let sig = INTERRUPT.load(Ordering::Acquire);
                        if matches!(sig, libc::SIGINT | libc::SIGTERM) {
                            // SAFETY: this standalone process owns both handlers.
                            unsafe {
                                if libc::signal(sig, libc::SIG_DFL) != libc::SIG_ERR {
                                    libc::raise(sig);
                                }
                            }
                        }
                    }
                    ExitCode::from(130)
                }
                Err(Error::Indexing) if !filenames => ExitCode::FAILURE,
                Err(Error::Conflict)
                    if options.len() == 1
                        && options[0].has("--delete-after-download")
                        && options[0].has("--log-level") =>
                {
                    // Route public conflicts to the CLI log. Never echo a remote
                    // error body or imply that the requested change succeeded.
                    options[0].event("ERROR", "Conflict");
                    ExitCode::FAILURE
                }
                Err(error) => {
                    eprintln!("{error:?}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

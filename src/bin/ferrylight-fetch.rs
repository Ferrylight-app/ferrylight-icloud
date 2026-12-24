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
}

type Probes = BTreeMap<String, (String, String)>;

struct FileStore {
    probe: (String, String),
    path: PathBuf,
    lease: Option<File>,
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
[--set-exif-datetime] [--skip-screenshots] [--xmp-sidecar] [--xmp-sidecar-only] [--temp-suffix .part]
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
                | "--auth-only"
                | "--allow-loopback"
                | "--list-libraries"
                | "--list-albums"
                | "--keep-unicode-in-filenames"
                | "--skip-photos"
                | "--skip-screenshots"
                | "--set-exif-datetime"
                | "--xmp-sidecar"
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
            if matches!(
                key,
                "--allow-loopback"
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
fn dated_jpeg(bytes: &[u8], exif: &[u8]) -> Result<Vec<u8>, Error> {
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
    out.extend_from_slice(&bytes[..insert]);
    out.extend_from_slice(&[255, 225]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(exif);
    out.extend_from_slice(&bytes[insert..]);
    Ok(out)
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

#[cfg(target_os = "linux")]
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}

fn run(users: Vec<Options>) -> Result<(), Error> {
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
    let store: Box<dyn Store> = match o.get("--session") {
        Some(path) if o.has("--allow-loopback") => Box::new(FileStore {
            probe: probes.get(owner).ok_or(Error::Scope)?.clone(),
            path: path.into(),
            lease: None,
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
    if o.has("--logout") {
        return client.logout();
    }
    for directory in ROOTS.iter().filter_map(|k| o.get(k)) {
        client.check_output(directory)?;
    }
    let zones = client.libraries()?;
    if o.has("--auth-only") {
        return Ok(());
    }
    if o.has("--list-libraries") {
        println!("{}", zones.keys().cloned().collect::<Vec<_>>().join("\n"));
        return Ok(());
    }
    let zone = o.get("--library").unwrap_or("PrimarySync");
    if !*zones.get(zone).ok_or(Error::Missing)? && !o.has("--ignore-indexing-state") {
        return Err(Error::Indexing);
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
            dir.bind_scope(&client.destination_scope(&catalog)?, dry)?;
            outputs.insert(root, dir);
        }
    }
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
    for (_, id) in ids {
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
                        eprintln!("Missing");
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
            let keep = o.has("--keep-unicode-in-filenames");
            let name = if let ("original", Some(base)) = (version, catalog.original_basename(id)?) {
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
                if keep {
                    base.to_owned()
                } else {
                    base.chars().filter(char::is_ascii).collect()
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
            if let Some(style) = o.get("--folder-structure").filter(|v| *v != "none") {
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
            let companions = |client: &mut Client<Box<dyn Store>>| -> Result<(), Error> {
                if companion || dry {
                    return Ok(());
                }
                if !video && o.has("--set-exif-datetime") {
                    client.check()?;
                    let expected = catalog.resource(id, version)?;
                    let bytes = dir.read(&name, expected.size)?.ok_or(Error::Missing)?;
                    if bytes.len() != expected.size
                        || ferrylight_icloud::hex(&Sha256::digest(&bytes)) != expected.sha256
                    {
                        return Err(Error::Integrity);
                    }
                    if bytes.starts_with(&[255, 216]) {
                        let data = dated_jpeg(&bytes, &catalog.sidecar(id, "exif")?)?;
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
                let data = catalog.sidecar(id, "xmp")?;
                let key = format!("{name}.xmp");
                let expected = Resource {
                    size: data.len(),
                    sha256: ferrylight_icloud::hex(&Sha256::digest(&data)),
                };
                if !existing(dir, &key, &expected)? {
                    dir.publish(&key, &expected, &data)?;
                }
                Ok(())
            };
            if sidecar_only || existing(dir, &name, &catalog.resource(id, version)?)? {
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
            dir.publish(&name, &resource, &bytes)?;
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
        Ok(options) => match run(options) {
            Ok(()) => ExitCode::SUCCESS,
            Err(Error::Cancelled) => ExitCode::from(130),
            Err(error) => {
                eprintln!("{error:?}");
                ExitCode::FAILURE
            }
        },
    }
}

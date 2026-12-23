//! Unix client for a host-provisioned gateway. See docs/network.md.
use ferrylight_icloud::{
    client::{Cancellation, Client, Session, Store, Vault},
    library::{Error, Resource},
    transfer::{publish, safe},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

struct FileStore {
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
        let s: Session = serde_json::from_reader((&f).take(4097)).map_err(|_| Error::Invalid)?;
        if owner != s.owner {
            return Err(Error::Scope);
        }
        self.lease = Some(f);
        Ok(s)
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

const HELP: &str =
    "ferrylight-fetch -u OWNER [--allow-loopback --session TEST_FILE] [--timeout-ms 5000]
Choose --auth-only, --logout, --list-libraries, -l/--list-albums or -d/--directory DIR
[--library ZONE] [-a/--album NAME]... [--size VERSION]... [--recent N] [--until-found N]
[--skip-videos] [--skip-photos] [--skip-live-photos] [--live-photo-size VERSION]
[--ignore-indexing-state] [--threads-num 1] [--resume] [--force-size] [--dry-run] [--only-print-filenames] [--no-progress-bar]
Requires a provisioned gateway session. Never supply passwords or Apple cookies.";
#[derive(Default)]
struct Options {
    values: BTreeMap<String, String>,
    sizes: Vec<String>,
    albums: Vec<String>,
    recent: Option<usize>,
    until: Option<usize>,
    timeout: u64,
}
impl Options {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn parse(args: Vec<String>) -> Result<Self, ()> {
        let mut args = args.into_iter();
        let mut o = Self::default();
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
                "--username" | "--directory" | "--session" | "--library" | "--album" | "--size"
                | "--live-photo-size" | "--recent" | "--until-found" | "--threads-num"
                | "--timeout-ms" => inline
                    .or_else(|| args.next())
                    .filter(|v| {
                        !v.is_empty()
                            && !v.starts_with('-')
                            && v.len() <= 4096
                            && !v.chars().any(char::is_control)
                    })
                    .ok_or(())?,
                "--logout"
                | "--auth-only"
                | "--allow-loopback"
                | "--list-libraries"
                | "--list-albums"
                | "--skip-photos"
                | "--skip-videos"
                | "--skip-live-photos"
                | "--ignore-indexing-state"
                | "--resume"
                | "--force-size"
                | "--only-print-filenames"
                | "--dry-run"
                | "--no-progress-bar"
                    if inline.is_none() =>
                {
                    String::new()
                }
                _ => return Err(()),
            };
            if matches!(key, "--size" | "--live-photo-size" | "--username") {
                value.make_ascii_lowercase()
            }
            if matches!(key, "--size" | "--live-photo-size")
                && !matches!(value.as_str(), "original" | "medium" | "thumb" | "adjusted")
                && !(key == "--size" && value == "alternative")
            {
                return Err(());
            }
            match key {
                "--album" => o.albums.push(value),
                "--size" => {
                    if !o.sizes.contains(&value) {
                        o.sizes.push(value)
                    }
                }
                _ => {
                    if o.values.insert(key.to_owned(), value).is_some() {
                        return Err(());
                    }
                }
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
            || (o.has("--skip-photos") && o.has("--skip-videos"))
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
        Ok(o)
    }
}

fn existing(path: &Path, expected: &Resource) -> Result<bool, Error> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(m) if m.is_file() && m.len() == expected.size as u64 => {
            let mut data = Vec::new();
            File::open(path)
                .and_then(|f| f.take(expected.size as u64 + 1).read_to_end(&mut data))
                .map_err(|_| Error::Io)?;
            if data.len() == expected.size
                && format!("{:x}", Sha256::digest(data)) == expected.sha256
            {
                Ok(true)
            } else {
                Err(Error::Conflict)
            }
        }
        _ => Err(Error::Conflict),
    }
}

// A checkpoint is private, untrusted input. Never treat its checksum as proof of the final content.
fn partial(path: &Path, size: usize) -> Result<Vec<u8>, Error> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Ok(meta) if meta.is_file() && meta.len() > 32 && meta.len() < size as u64 + 32 => {
            let mut raw = Vec::new();
            File::open(path)
                .and_then(|f| f.take(size as u64 + 32).read_to_end(&mut raw))
                .map_err(|_| Error::Io)?;
            if raw.len() as u64 != meta.len() || Sha256::digest(&raw[32..])[..] != raw[..32] {
                return Err(Error::Integrity);
            }
            raw.drain(..32);
            Ok(raw)
        }
        _ => Err(Error::UnsafePath),
    }
}

fn save(root: &Path, name: &str, bytes: &[u8]) -> Result<(), Error> {
    let mut raw = Sha256::digest(bytes).to_vec();
    raw.extend_from_slice(bytes);
    let expected = Resource {
        size: raw.len(),
        sha256: format!("{:x}", Sha256::digest(&raw)),
    };
    publish(root, name, &expected, &raw)
}

fn run(o: Options) -> Result<(), Error> {
    let store: Box<dyn Store> = match o.get("--session") {
        Some(path) if o.has("--allow-loopback") => Box::new(FileStore {
            path: path.into(),
            lease: None,
        }),
        None => Box::new(Vault::gateway()),
        _ => return Err(Error::Denied),
    };
    let owner = o.get("--username").ok_or(Error::Invalid)?;
    let mut client = Client::open(
        store,
        owner,
        o.has("--allow-loopback"),
        Duration::from_millis(o.timeout),
        Cancellation::default(),
    )?;
    if o.has("--logout") {
        return client.logout();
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
    let catalog = client.read(zone)?;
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
    let root = Path::new(o.get("--directory").ok_or(Error::Invalid)?);
    let print = o.has("--only-print-filenames");
    let dry = o.has("--dry-run") || print;
    if (!dry || print) && !root.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(Error::UnsafePath);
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
    let mut found = 0;
    let mut recent = 0;
    for (_, id) in ids {
        client.check()?;
        if !catalog.in_collection(id, "visible")? {
            continue;
        }
        if o.recent == Some(recent) || o.until.is_some_and(|n| n > 0 && found >= n) {
            break;
        }
        recent += 1;
        let video = catalog.kind(id) == Some("video");
        if (video && o.has("--skip-videos")) || (!video && o.has("--skip-photos")) {
            continue;
        }
        let mut sizes = Vec::new();
        let mut complete = true;
        for size in &o.sizes {
            let version = match catalog.resource(id, size) {
                Ok(_) => size.as_str(),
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
        if !video && !o.has("--skip-live-photos") {
            match catalog.resource(id, &live) {
                Ok(_) => sizes.push(&live),
                Err(Error::Missing) => (),
                Err(e) => return Err(e),
            }
        }
        for version in sizes {
            let name = format!("{id}.{version}");
            if !safe(&name) {
                return Err(Error::UnsafePath);
            }
            let path = root.join(&name);
            if (!dry || print) && existing(&path, &catalog.resource(id, version)?)? {
                continue;
            }
            complete = false;
            if print {
                println!("{}", path.display());
            }
            if dry {
                continue;
            }
            let checkpoint = format!(
                "ferrylight-{}.part",
                client.partial_key(&catalog, id, version)?
            );
            let mut bytes = if o.has("--resume") {
                partial(&root.join(&checkpoint), catalog.resource(id, version)?.size)?
            } else {
                vec![]
            };
            let loaded = !bytes.is_empty();
            let resource = match client.resume(&catalog, id, version, &mut bytes) {
                Err(Error::Retry) if !bytes.is_empty() && !loaded && o.has("--resume") => {
                    client.check()?;
                    save(root, &checkpoint, &bytes)?;
                    return Err(Error::Retry);
                }
                r => r?,
            };
            client.check()?;
            publish(root, &name, &resource, &bytes)?;
            if loaded {
                fs::remove_file(root.join(checkpoint)).map_err(|_| Error::Io)?
            }
        }
        found = if complete && (!dry || print) {
            found + 1
        } else {
            0
        };
    }
    Ok(())
}

fn main() -> ExitCode {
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
    match Options::parse(args) {
        Err(()) => {
            eprintln!("Invalid arguments");
            ExitCode::from(2)
        }
        Ok(options) => match run(options) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error:?}");
                ExitCode::FAILURE
            }
        },
    }
}

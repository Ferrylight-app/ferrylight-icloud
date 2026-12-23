//! Direct read-only CloudKit listing via an existing Secret Service profile.
use ferrylight_icloud::{
    client::{
        cloud::{CacheMode, Cloud},
        Cancellation,
    },
    library::Error,
};
use std::{collections::BTreeMap, process::ExitCode};

const HELP: &str =
    "ferrylight-cloud -u PROFILE [--test-ca PATH] [--list-libraries | --auth-only | --logout]
[--inspect-libraries | --crawl | --list-albums | --album PATH ...]
[--media-origin HTTPS_ORIGIN --media-ip IPV4]
[--download ID ... --directory DIR [--size VERSION] [--file-match-policy POLICY]]
[--cache DIR [--offline | --queue-refresh | --refresh]]
[--test-sign-in | --test-refresh for fixture-login and --test-ca only]
[--test-favorite ID | --test-operation [--directory DIR] with --test-ca only]
[--library NAME] [--refresh] [--ignore-indexing-state] [--recent N]
[--exclude-filename PATTERN]... [--skip-screenshots] [--skip-photos | --skip-videos] [--skip-live-photos]
[--skip-created-before ISO_DATE_OR_TIMESTAMP] [--skip-created-after ISO_DATE_OR_TIMESTAMP]
Use --mobile for legacy diagnostics or disposable HTTPS fixtures.
Fixture alias: session login|status|refresh|logout -u fixture-login --test-ca PATH
Fixture read aliases: live-check --albums|--storage|--people -u PROFILE --test-ca PATH
Fixture aliases: storage | people | upload --confirm-write | edit --confirm-write (require --test-ca)
Reads a preprovisioned Secret Service profile. Only synthetic sign-in. Test CA mode accepts localhost only.";

#[path = "shared/filter.rs"]
mod filter;
use filter::{matches_name, timestamp};

struct Options {
    contract: bool,
    verify_write: bool,
    inventory: bool,
    reauthenticate: bool,
    request: Option<Vec<u8>>,
    fixture: Option<&'static str>,
    values: BTreeMap<String, String>,
    recent: usize,
    excludes: Vec<String>,
    albums: Vec<String>,
    downloads: Vec<String>,
    after: i64,
    before: i64,
}

fn parse(args: Vec<String>) -> Result<Options, ()> {
    let mut args = args.into_iter();
    let mut values = BTreeMap::new();
    let mut excludes = Vec::new();
    let mut albums = Vec::new();
    let mut downloads = Vec::new();
    while let Some(k) = args.next() {
        let key = match k.as_str() {
            "-u" => "--username",
            "-d" => "--directory",
            _ => &k,
        };
        let val = match key {
            "--test-ca"
            | "--media-origin"
            | "--media-ip"
            | "--download"
            | "--size"
            | "--directory"
            | "--file-match-policy"
            | "--cache"
            | "--album"
            | "--test-favorite"
            | "--username"
            | "--library"
            | "--recent"
            | "--exclude-filename"
            | "--skip-created-before"
            | "--skip-created-after" => args
                .next()
                .filter(|v| {
                    !v.is_empty()
                        && !v.starts_with('-')
                        && v.len() <= 4096
                        && !v.chars().any(char::is_control)
                })
                .ok_or(())?,
            "--download-visible"
            | "--dry-run"
            | "--test-sign-in"
            | "--test-refresh"
            | "--test-operation"
            | "--skip-photos"
            | "--skip-videos"
            | "--skip-screenshots"
            | "--skip-live-photos"
            | "--refresh"
            | "--offline"
            | "--queue-refresh"
            | "--list-albums"
            | "--crawl"
            | "--inspect-libraries"
            | "--list-libraries"
            | "--auth-only"
            | "--logout"
            | "--ignore-indexing-state" => String::new(),
            _ => return Err(()),
        };
        if key == "--download" {
            if downloads.len() >= 100 {
                return Err(());
            }
            downloads.push(val);
            continue;
        }
        if key == "--album" {
            if albums.len() >= 32 {
                return Err(());
            }
            albums.push(val);
            continue;
        }
        if key == "--exclude-filename" {
            if excludes.len() >= 32
                || val.len() > 128
                || !val.is_ascii()
                || val.contains(['[', ']'])
            {
                return Err(());
            }
            excludes.push(val);
            continue;
        }
        if values.insert(key.to_string(), val).is_some() {
            return Err(());
        }
    }
    let selected = values.contains_key("--download-visible");
    if (selected && !downloads.is_empty()) || (!selected && values.contains_key("--dry-run")) {
        return Err(());
    }
    if values.contains_key("--media-origin") != values.contains_key("--media-ip")
        || (downloads.is_empty() && !selected && values.contains_key("--media-ip"))
    {
        return Err(());
    }
    if (values.contains_key("--test-sign-in") || values.contains_key("--test-refresh"))
        && (values.len() != 3
            || !values.contains_key("--test-ca")
            || values.get("--username").map(String::as_str) != Some("fixture-login")
            || !albums.is_empty()
            || !downloads.is_empty()
            || !excludes.is_empty())
    {
        return Err(());
    }
    if values.contains_key("--test-operation") {
        if !values.contains_key("--test-ca")
            || !albums.is_empty()
            || !downloads.is_empty()
            || !excludes.is_empty()
            || values.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "--username" | "--test-ca" | "--test-operation" | "--directory"
                )
            })
        {
            return Err(());
        }
    } else if selected || !downloads.is_empty() {
        if !albums.is_empty()
            || (!selected && !excludes.is_empty())
            || !values.contains_key("--directory")
            || !matches!(
                values.get("--size").map(String::as_str),
                None | Some(
                    "original"
                        | "alternative"
                        | "medium"
                        | "thumb"
                        | "adjusted"
                        | "live-original"
                        | "live-adjusted"
                        | "live-medium"
                        | "live-thumb"
                )
            )
            || values.keys().any(|k| {
                if selected
                    && matches!(
                        k.as_str(),
                        "--download-visible"
                            | "--dry-run"
                            | "--recent"
                            | "--skip-created-before"
                            | "--skip-created-after"
                            | "--skip-screenshots"
                            | "--skip-photos"
                            | "--skip-videos"
                            | "--refresh"
                    )
                {
                    return false;
                }
                !matches!(
                    k.as_str(),
                    "--username"
                        | "--test-ca"
                        | "--library"
                        | "--size"
                        | "--media-origin"
                        | "--media-ip"
                        | "--directory"
                        | "--file-match-policy"
                )
            })
            || !matches!(
                values.get("--file-match-policy").map(String::as_str),
                None | Some("name-id7" | "name-size-dedup-with-suffix")
            )
        {
            return Err(());
        }
    } else if ["--directory", "--size", "--file-match-policy"]
        .iter()
        .any(|k| values.contains_key(*k))
    {
        return Err(());
    }
    if values.contains_key("--cache") {
        if !albums.is_empty()
            || !excludes.is_empty()
            || values.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "--username"
                        | "--test-ca"
                        | "--library"
                        | "--cache"
                        | "--refresh"
                        | "--offline"
                        | "--queue-refresh"
                )
            })
            || ["--refresh", "--offline", "--queue-refresh"]
                .iter()
                .filter(|k| values.contains_key(**k))
                .count()
                > 1
        {
            return Err(());
        }
    } else if values.contains_key("--offline") || values.contains_key("--queue-refresh") {
        return Err(());
    }
    let modes = [
        "--auth-only",
        "--logout",
        "--list-libraries",
        "--inspect-libraries",
    ];
    let collection = usize::from(!albums.is_empty())
        + usize::from(values.contains_key("--list-albums"))
        + usize::from(values.contains_key("--crawl"));
    if collection > 1
        || (collection == 1
            && (!excludes.is_empty()
                || values.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "--username" | "--test-ca" | "--library" | "--crawl" | "--list-albums"
                    )
                })))
    {
        return Err(());
    }
    if values.contains_key("--test-favorite")
        && (!values.contains_key("--test-ca") || values.len() != 3 || !excludes.is_empty())
    {
        return Err(());
    }
    if !values.contains_key("--username")
        || (values.contains_key("--skip-photos") && values.contains_key("--skip-videos"))
        || (modes.iter().any(|k| values.contains_key(*k))
            && (!excludes.is_empty()
                || values.len() != 2 + usize::from(values.contains_key("--test-ca"))))
    {
        return Err(());
    }
    let before = values
        .get("--skip-created-before")
        .map(|v| timestamp(v))
        .transpose()?
        .unwrap_or(i64::MIN);
    let after = values
        .get("--skip-created-after")
        .map(|v| timestamp(v))
        .transpose()?
        .unwrap_or(i64::MAX);
    if before > after {
        return Err(());
    }
    let recent = values
        .get("--recent")
        .map(|v| v.parse())
        .transpose()
        .map_err(|_| ())?
        .unwrap_or(usize::MAX);
    Ok(Options {
        fixture: None,
        request: None,
        contract: false,
        verify_write: false,
        inventory: false,
        reauthenticate: false,
        excludes,
        albums,
        downloads,
        values,
        recent,
        before,
        after,
    })
}

fn export(
    cloud: &mut Cloud<ferrylight_icloud::client::Vault>,
    zone: &ferrylight_icloud::client::cloud::Zone,
    o: &Options,
    ids: &[String],
) -> Result<(), Error> {
    let names = cloud.download(
        zone,
        ids,
        o.values
            .get("--size")
            .map(String::as_str)
            .unwrap_or("original"),
        std::path::Path::new(&o.values["--directory"]),
        o.values
            .get("--file-match-policy")
            .map(String::as_str)
            .unwrap_or("name-size-dedup-with-suffix"),
    )?;
    println!("{}", serde_json::json!(names));
    Ok(())
}

fn run(o: Options) -> Result<(), Error> {
    let has = |k: &str| o.values.contains_key(k);
    let owner = o.values["--username"].to_ascii_lowercase();
    if has("--test-sign-in") {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Io)?;
        return Cloud::test_sign_in(o.values["--test-ca"].clone().into(), &bytes);
    }
    let mut cloud = Cloud::from_vault(
        &owner,
        o.values.get("--test-ca").map(Into::into),
        Cancellation::default(),
    )?;
    let contract = if o.contract {
        let report = cloud.test_contract_report()?;
        if !has("--test-operation") {
            println!("{report}");
            return Ok(());
        }
        Some(report)
    } else {
        None
    };
    if o.reauthenticate {
        use std::io::Read;
        let mut proof = Vec::new();
        std::io::stdin()
            .take(41)
            .read_to_end(&mut proof)
            .map_err(|_| Error::Io)?;
        return cloud.test_relogin(&proof);
    }
    if has("--test-refresh") {
        return cloud.test_refresh();
    }
    if has("--test-operation") {
        use std::io::Read;
        let mut bytes = Vec::new();
        if let Some(request) = o.request {
            bytes = request;
        } else if let Some(op @ ("account" | "people")) = o.fixture {
            bytes =
                serde_json::to_vec(&serde_json::json!({"op":op})).map_err(|_| Error::Invalid)?;
        } else {
            std::io::stdin()
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::Io)?;
            if let Some(op) = o.fixture {
                if bytes.len() > 65536 {
                    return Err(Error::Invalid);
                }
                // Preserve duplicate fields so the strict Request decoder rejects them.
                let Some((b'{', fields)) = bytes.trim_ascii_start().split_first() else {
                    return Err(Error::Invalid);
                };
                let mut request = format!(r#"{{"op":"{op}","#).into_bytes();
                request.extend_from_slice(fields);
                bytes = request;
            }
        }
        let root = o.values.get("--directory").map(std::path::Path::new);
        let answer = if o.verify_write {
            cloud.test_write_probe(&bytes, root.ok_or(Error::Invalid)?)?
        } else {
            cloud.test_operation(&bytes, root)?
        };
        if o.inventory {
            let stats = cloud.test_operation(br#"{"op":"inventory"}"#, None)?;
            println!("{}", serde_json::json!({"groups":answer,"inventory":stats}));
        } else if let Some(report) = contract {
            println!("{report}")
        } else {
            println!("{answer}")
        }
        return Ok(());
    }
    if let Some(origin) = o.values.get("--media-origin") {
        cloud.pin_media_host(
            origin,
            o.values["--media-ip"].parse().map_err(|_| Error::Invalid)?,
        )?;
    }
    if has("--logout") {
        return cloud.logout();
    }
    if let Some(root) = o.values.get("--cache") {
        let mode = if has("--offline") {
            CacheMode::Offline
        } else if has("--queue-refresh") {
            CacheMode::QueueRefresh
        } else if has("--refresh") {
            CacheMode::Refresh
        } else {
            CacheMode::Read
        };
        let snapshot = cloud.cached(
            std::path::Path::new(root),
            o.values
                .get("--library")
                .map(String::as_str)
                .unwrap_or("PrimarySync"),
            mode,
        )?;
        let mut rows: Vec<_> = snapshot
            .items()
            .filter(|a| !a.hidden && !a.deleted)
            .collect();
        rows.sort_by_key(|a| std::cmp::Reverse(a.date));
        if has("--refresh") && std::env::var("FL_CATALOG_PROGRESS").as_deref() == Ok("1") {
            eprintln!("catalog {}", rows.len());
        }
        println!("{}", serde_json::json!(rows));
        return Ok(());
    }
    let zones = cloud.libraries()?;
    if has("--inspect-libraries") {
        println!("{}", serde_json::json!(cloud.inspect(&zones)?));
        return Ok(());
    }
    if has("--auth-only") {
        return Ok(());
    }
    if has("--list-libraries") {
        println!(
            "{}",
            zones
                .iter()
                .map(|z| z.name())
                .collect::<Vec<_>>()
                .join("\n")
        );
        return Ok(());
    }
    let selected = o
        .values
        .get("--library")
        .map(String::as_str)
        .unwrap_or("PrimarySync");
    let mut matches = zones.iter().filter(|z| z.name() == selected);
    let zone = matches.next().ok_or(Error::Missing)?;
    if matches.next().is_some() {
        return Err(Error::Conflict);
    }
    if !o.downloads.is_empty() {
        return export(&mut cloud, zone, &o, &o.downloads);
    }
    if has("--list-albums") {
        let names = cloud.album_names(zone)?;
        if o.inventory {
            let stats = cloud.test_operation(br#"{"op":"inventory"}"#, None)?;
            println!("{}", serde_json::json!({"names":names,"inventory":stats}));
        } else {
            println!("{names}");
        }
        return Ok(());
    }
    if has("--crawl") {
        println!("{}", cloud.crawl(zone)?);
        return Ok(());
    }
    if !o.albums.is_empty() {
        println!(
            "{}",
            serde_json::json!(cloud.album_members(zone, &o.albums)?)
        );
        return Ok(());
    }
    let mut snapshot = cloud.snapshot(zone, has("--ignore-indexing-state"))?;
    if let Some(id) = o.values.get("--test-favorite") {
        cloud.test_favorite(&mut snapshot, id)?;
    }
    if has("--refresh") {
        cloud.refresh(&mut snapshot)?;
    }
    let mut items: Vec<_> = snapshot
        .items()
        .filter(|a| !a.deleted && !a.hidden)
        .cloned()
        .collect();
    items.sort_by_key(|a| std::cmp::Reverse(a.date));
    items.truncate(o.recent);
    items.retain(|a| {
        let date = a
            .date
            .map_or(o.before == i64::MIN && o.after == i64::MAX, |d| {
                d >= o.before && d <= o.after
            });
        date && !(a.screenshot && has("--skip-screenshots"))
            && !has(if a.video {
                "--skip-videos"
            } else {
                "--skip-photos"
            })
    });
    if !o.excludes.is_empty() {
        let mut budget = 8_000_000;
        let mut selected = Vec::new();
        'assets: for a in items {
            let name = a
                .filename
                .as_deref()
                .filter(|s| s.is_ascii())
                .ok_or(Error::Missing)?;
            for pattern in &o.excludes {
                if matches_name(pattern, name, &mut budget)? {
                    continue 'assets;
                }
            }
            selected.push(a);
        }
        items = selected;
    }
    if has("--download-visible") {
        if items.len() > 100 {
            return Err(Error::Limit);
        }
        let ids: Vec<_> = items.into_iter().map(|item| item.id).collect();
        if ids.is_empty() || has("--dry-run") {
            println!("{}", serde_json::json!(ids));
        } else {
            return export(&mut cloud, zone, &o, &ids);
        }
        return Ok(());
    }
    if has("--skip-live-photos") {
        for item in &mut items {
            item.live = false
        }
    }
    println!(
        "{}",
        serde_json::to_string(&items).map_err(|_| Error::Invalid)?
    );
    Ok(())
}
fn command(mut args: Vec<String>) -> Result<Options, ()> {
    if args.first().map(String::as_str) == Some("live-check") {
        if args.len() != 6 || !args.iter().any(|k| k == "--test-ca") {
            return Err(());
        }
        let action = match args.get(1).map(String::as_str) {
            Some("--storage") => "storage",
            Some("--people") => "people",
            Some("--albums") => "--list-albums",
            _ => return Err(()),
        };
        args.splice(..2, [action.to_owned()]);
    }
    let fixture = match args.first().map(String::as_str) {
        Some("storage") => Some("account"),
        Some("people") => Some("people"),
        Some("upload") => Some("upload"),
        Some("edit") => Some("edit"),
        _ => None,
    };
    if let Some(op) = fixture {
        let write = matches!(op, "upload" | "edit");
        if write && args.get(1).map(String::as_str) != Some("--confirm-write") {
            return Err(());
        }
        args.splice(..1 + usize::from(write), ["--test-operation".to_owned()]);
        let mut options = parse(args)?;
        if options.values.contains_key("--directory") != (op == "upload") {
            return Err(());
        }
        options.fixture = Some(op);
        return Ok(options);
    }
    if args.first().map(String::as_str) != Some("session") {
        return parse(args);
    }
    let mode = match args.get(1).map(String::as_str) {
        Some("login") => "--test-sign-in",
        Some("status") => "--auth-only",
        Some("refresh") => "--test-refresh",
        Some("logout") => "--logout",
        _ => return Err(()),
    };
    args.splice(..2, [mode.to_owned()]);
    let options = parse(args)?;
    if options.values.get("--username").map(String::as_str) != Some("fixture-login")
        || !options.values.contains_key("--test-ca")
    {
        return Err(());
    }
    Ok(options)
}

// The explicit suffix selects a disposable loopback profile. Never forward a
// mobile snapshot or an arbitrary option vector to the normal client.
fn mobile_fixture(args: &[String]) -> Result<Options, ()> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let [prefix @ .., "-u" | "--username", user, "--test-ca", ca] = words.as_slice() else {
        return Err(());
    };
    if !matches!(*user, "alice" | "bob" | "fixture-login")
        || ca.is_empty()
        || std::env::var("FERRYLIGHT_TEST_VAULT").as_deref() != Ok("disposable")
    {
        return Err(());
    }
    let mut suffix = args[args.len() - 4..].to_vec();
    let payload = match prefix {
        ["session", "login" | "status" | "refresh" | "logout"] => return command(args.to_vec()),
        ["live-check", "--storage"] => serde_json::json!({"op":"quota"}),
        ["live-check", "--albums" | "--people"] => {
            let mut opts = command(args.to_vec())?;
            opts.inventory = true;
            return Ok(opts);
        }
        ["login", profile] if profile == user => {
            return command(
                ["session".into(), "login".into()]
                    .into_iter()
                    .chain(suffix)
                    .collect(),
            )
        }
        ["live-check", "--relogin"] => {
            let mut opts = command(
                ["session".into(), "refresh".into()]
                    .into_iter()
                    .chain(suffix)
                    .collect(),
            )?;
            opts.reauthenticate = true;
            return Ok(opts);
        }
        ["live-check"] => {
            suffix.push("--list-libraries".into());
            return parse(suffix);
        }
        ["contract-check", "--session", profile] if profile == user => {
            suffix.push("--auth-only".into());
            let mut options = parse(suffix)?;
            options.contract = true;
            return Ok(options);
        }
        ["live-check", "--album-create", folder, title, since, "--confirm-write"] => {
            serde_json::json!({"op":"album_create","folder":folder,"title":title,"since":since})
        }
        ["live-check", "--album-create", folder, title, "--confirm-write"] => {
            serde_json::json!({"op":"album_create","folder":folder,"title":title})
        }
        ["live-check", "--album-add", album, members @ .., "--confirm-write"]
            if !members.is_empty() && members.len() <= 64 =>
        {
            serde_json::json!({"op":"album_add","album":album,"members":members})
        }
        ["live-check", "--write", dir, "--confirm-write"]
        | ["contract-check", "--session", _, "--upload", dir, "--confirm-write"]
            if prefix[0] == "live-check" || prefix[2] == *user =>
        {
            let mut cmd = vec![
                "upload".to_string(),
                "--confirm-write".into(),
                "--directory".into(),
                dir.to_string(),
            ];
            cmd.extend(suffix);
            let mut options = command(cmd)?;
            options.contract = prefix[0] == "contract-check";
            options.verify_write = prefix[0] == "live-check";
            return Ok(options);
        }
        _ => return Err(()),
    };
    if prefix
        .iter()
        .skip(2)
        .take(prefix.len().saturating_sub(3))
        .any(|s| {
            s.starts_with('-') || s.is_empty() || s.len() > 255 || s.chars().any(char::is_control)
        })
    {
        return Err(());
    }
    suffix.push("--test-operation".into());
    let mut options = parse(suffix)?;
    options.request = Some(serde_json::to_vec(&payload).map_err(|_| ())?);
    Ok(options)
}

/// Noninteractive compatibility boundary. Never ask for secrets or import a mobile keychain.
fn mobile(args: &[String]) -> ExitCode {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let failure = |status: u8, message: &str| {
        eprintln!("{message}");
        ExitCode::from(status)
    };
    let usage = concat!(
        "Usage: icloud-cli live-check [--write <fixtures-dir> | --relogin | --albums | --people | --storage |\n",
        "  --album-create <folderId> <name> [<since>] | --album-add <albumId> <assetId>...] | fixtures <dir>\n",
        "       icloud-cli login <session-file> | contract-check --session <session-file> [--upload <dir>]\n",
        "       icloud-cli session login"
    );
    let operand =
        |v: &str| !v.is_empty() && !v.starts_with('-') && !v.chars().any(char::is_control);
    let interactive = || {
        failure(
            2,
            "An interactive terminal is required for hidden password and 2FA input.",
        )
    };
    match words.as_slice() {
        ["--help"] => {
            println!("{usage}\n--write-big-video is a separate generator script option. Use contract-check --session PROFILE --upload DIR for synthetic MP4 files.\nFor local HTTPS append -u PROFILE --test-ca PATH. Use a disposable vault.\nSession actions: login, status, refresh, logout. contract-check reads a snapshot and verifies a thumbnail before optional upload.\nAppend --confirm-write before the profile for album creation, album membership or uploads.\nTrusted fixture relogin expects a fresh synthetic proof on stdin.\nUpload names are supplied as a JSON names array on stdin.\nNoninteractive compatibility mode. Interactive login and changes to live libraries are unavailable.\n{HELP}");
            ExitCode::SUCCESS
        }
        ["session","login"] => failure(1,"Session login failed; previous stored snapshot retained. Stop sources before recovery."),
        ["session",..] => failure(2,"Usage: icloud-cli session login (interactive macOS terminal; no credential arguments)"),
        ["contract-check","--session",path,rest @ ..] if operand(path) && (rest.is_empty() ||
            matches!(rest, ["--upload",dir] if operand(dir) && ferrylight_icloud::transfer::Directory::open(dir.as_ref())
                .and_then(|d| d.has_upload_media())==Ok(true))) => {
            // A plaintext mobile snapshot cannot establish a trusted Secret Service profile.
            println!(r#"{{"status":"reauth_required","exitCode":4,"step":"session","reason":"no usable saved session; run icloud-cli login","shape":[]}}"#);
            ExitCode::from(4)
        }
        ["contract-check",..] => failure(2,"Usage: icloud-cli contract-check --session <file> [--upload <dir with .jpg/.mp4>]"),
        ["login", path] if operand(path) => interactive(),
        ["live-check"] | ["live-check","--albums"|"--people"|"--storage"|"--relogin"] => interactive(),
        ["live-check","--album-add"|"--album-create",_,..] => interactive(),
        ["live-check","--write",dir] if operand(dir) && ferrylight_icloud::transfer::Directory::open(dir.as_ref()).is_ok() => interactive(),
        ["fixtures",dir] if operand(dir) => {
            match ferrylight_icloud::transfer::write_fixture(dir.as_ref()){
                Ok(name)=>{println!("{name}");ExitCode::SUCCESS}
                Err(Error::Conflict)=>failure(1,"Fixture already exists"),
                Err(Error::UnsafePath|Error::Denied)=>failure(1,"Fixture destination must be a private directory"),
                Err(_)=>failure(1,"Fixture publication failed"),
            }
        }
        _ => failure(2,&format!("{usage} (no credential arguments)"))
    }
}

#[cfg(target_os = "linux")]
fn signin_socket() -> Option<()> {
    use ferrylight_icloud::client::signin::SignIn;
    use std::{
        io::{Read, Write},
        os::{fd::AsFd, unix::net::UnixStream},
    };
    use zeroize::Zeroizing;
    let mut pipe = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().ok()?);
    pipe.peer_addr().ok()?;
    pipe.set_read_timeout(Some(std::time::Duration::from_secs(120)))
        .ok()?;
    fn frame(pipe: &mut UnixStream, max: usize) -> Option<Zeroizing<Vec<u8>>> {
        let mut size = [0; 4];
        pipe.read_exact(&mut size).ok()?;
        let n = u32::from_be_bytes(size) as usize;
        if n > max {
            return None;
        }
        let mut data = Zeroizing::new(vec![0; n]);
        pipe.read_exact(&mut data).ok()?;
        Some(data)
    }
    let identity = frame(&mut pipe, 4096)?;
    let start = SignIn::begin(std::str::from_utf8(&identity).ok()?).ok()?;
    pipe.write_all(&(start.public_value().len() as u32).to_be_bytes())
        .ok()?;
    pipe.write_all(start.public_value()).ok()?;
    let scheme = frame(&mut pipe, 6)?;
    let salt = frame(&mut pipe, 128)?;
    let server = frame(&mut pipe, 256)?;
    let mut rounds = [0; 4];
    pipe.read_exact(&mut rounds).ok()?;
    let password = frame(&mut pipe, 16384)?;
    let proof = start
        .complete(
            std::str::from_utf8(&scheme).ok()?,
            &salt,
            u32::from_be_bytes(rounds),
            &server,
            &password,
        )
        .ok()?;
    pipe.write_all(&proof.m1[..]).ok()?;
    pipe.write_all(&proof.m2[..]).ok()
}

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        return ExitCode::from(2);
    };
    #[cfg(target_os = "linux")]
    if args == ["--signin-socket"] {
        return if signin_socket().is_some() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|s| s == "direct") {
        use std::os::unix::process::CommandExt;
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new("/usr/bin/python3")
                .args([
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    include_str!("../../clients/direct.py"),
                ])
                .arg(exe)
                .args(&args[1..])
                .exec();
        }
        return ExitCode::FAILURE;
    }
    let legacy = args.first().is_some_and(|s| s == "--mobile");
    if legacy && !args.iter().any(|a| a == "--test-ca") {
        return mobile(&args[1..]);
    }
    if args.len() == 1 {
        match args[0].as_str() {
            "-h" | "--help" => {
                println!("{HELP}\nFiltered export: --download-visible -d DIR [--dry-run] [--recent N] [--size VERSION] (up to 100 filtered assets)");
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("ferrylight-cloud {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => (),
        }
    }
    if args == ["session", "login"] {
        eprintln!("Interactive sign-in unavailable");
        return ExitCode::FAILURE;
    }
    let session_notice = if legacy {
        match args.get(1).map(String::as_str) {
            Some("session") if args.get(2).is_some_and(|s| s == "login") => Some("session"),
            Some("login") => Some("login"),
            Some("live-check") if args.get(2).is_some_and(|s| s == "--relogin") => Some("refresh"),
            _ => None,
        }
    } else {
        None
    };
    match if legacy {
        mobile_fixture(&args[1..])
    } else {
        command(args)
    } {
        Err(()) => {
            eprintln!("Invalid arguments");
            ExitCode::from(2)
        }
        Ok(o) => match run(o) {
            Ok(()) => {
                if let Some(action) = session_notice {
                    if action == "refresh" {
                        println!("Trusted fixture sign-in complete. New session saved in Secret Service.");
                    } else {
                        println!("Fixture sign-in complete. Session saved in Secret Service.");
                        if action == "session" {
                            eprintln!("Stop active sources before switching sessions.");
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e:?}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offset_boundaries() {
        assert_eq!(timestamp("1970-01-01T01:00:00+01:00"), Ok(0));
        assert_eq!(timestamp("1969-12-31T23:59:59.999Z"), Ok(-1));
        assert_eq!(timestamp("1970-01-01T00:00:00.1-00:01"), Ok(60100));
        for part in [
            "",
            "12:00:00",
            "12:00:00+24:00",
            "12:00:00+01:60",
            "00:00:60Z",
            "00:00:00.0001Z",
            "Ω",
        ] {
            assert!(timestamp(&format!("1970-01-01T{part}")).is_err());
        }
    }

    #[test]
    fn utc_boundaries() {
        assert_eq!(filter::midnight("1970-01-01"), Ok(0));
        assert_eq!(filter::midnight("1969-12-31"), Ok(-86400000));
        assert_eq!(filter::midnight("2000-02-29"), Ok(951782400000));
        for v in [
            "2001-02-29",
            "1900-02-29",
            "2027-13-31",
            "2024-04-31",
            "2024-00-01",
            "0000-01-01",
            "2024-01-00",
        ] {
            assert!(filter::midnight(v).is_err())
        }
    }
}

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

fn midnight(s: &str) -> Result<i64, ()> {
    if s.len() != 10
        || !s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return Err(());
    }
    let year = s[..4].parse::<i64>().map_err(|_| ())?;
    let month = s[5..7].parse::<usize>().map_err(|_| ())?;
    let day = s[8..].parse::<i64>().map_err(|_| ())?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1 || !(1..=12).contains(&month) || !(1..=lengths[month - 1]).contains(&day) {
        return Err(());
    }
    let past = year - 1;
    let days = past * 365 + past / 4 - past / 100
        + past / 400
        + lengths[..month - 1].iter().sum::<i64>()
        + day
        - 1;
    Ok((days - 719162) * 86400000)
}

/// ISO dates use UTC midnight. Timestamps require an explicit zone to avoid host-local ambiguity.
fn timestamp(value: &str) -> Result<i64, ()> {
    if !value.is_ascii() || value.len() < 10 {
        return Err(());
    }
    let base = midnight(&value[..10])?;
    if value.len() == 10 {
        return Ok(base);
    }
    let digits = |s: &str, max: i64| {
        if s.len() != 2 || !s.bytes().all(|v| v.is_ascii_digit()) {
            return Err(());
        }
        let number = s.parse::<i64>().map_err(|_| ())?;
        (number <= max).then_some(number).ok_or(())
    };
    let time = value[10..].strip_prefix('T').ok_or(())?;
    let (clock, offset) = if let Some(clock) = time.strip_suffix('Z') {
        (clock, 0)
    } else {
        let (clock, zone) = time.split_at(time.len().checked_sub(6).ok_or(())?);
        let sign = match zone.as_bytes()[0] {
            b'+' => 1,
            b'-' => -1,
            _ => return Err(()),
        };
        if &zone[3..4] != ":" {
            return Err(());
        }
        (
            clock,
            sign * (digits(&zone[1..3], 23)? * 60 + digits(&zone[4..], 59)?),
        )
    };
    let (h, rest) = clock.split_once(':').ok_or(())?;
    let (m, sec) = rest.split_once(':').ok_or(())?;
    let (s, millis) = if let Some((s, fraction)) = sec.split_once('.') {
        if fraction.is_empty()
            || fraction.len() > 3
            || !fraction.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(());
        }
        (
            s,
            fraction.parse::<i64>().map_err(|_| ())? * 10_i64.pow(3 - fraction.len() as u32),
        )
    } else {
        (sec, 0)
    };
    let minutes = digits(h, 23)? * 60 + digits(m, 59)? - offset;
    Ok(base + (minutes * 60 + digits(s, 59)?) * 1000 + millis)
}

struct Options {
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
        let key = if k == "-u" { "--username" } else { &k };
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
            "--test-sign-in"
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
    if values.contains_key("--media-origin") != values.contains_key("--media-ip")
        || (downloads.is_empty() && values.contains_key("--media-ip"))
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
    } else if !downloads.is_empty() {
        if !albums.is_empty()
            || !excludes.is_empty()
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
        excludes,
        albums,
        downloads,
        values,
        recent,
        before,
        after,
    })
}

// Bound both pattern count and the total amount of wildcard matching work.
fn matches_name(pattern: &str, name: &str, budget: &mut usize) -> Result<bool, Error> {
    let p = pattern.as_bytes();
    let n = name.as_bytes();
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < n.len() {
        *budget = budget.checked_sub(1).ok_or(Error::Limit)?;
        if p.get(i) == Some(&b'*') {
            star = Some((i, j));
            i += 1;
        } else if p
            .get(i)
            .is_some_and(|c| *c == b'?' || c.eq_ignore_ascii_case(&n[j]))
        {
            i += 1;
            j += 1;
        } else if let Some((at, pos)) = star {
            i = at + 1;
            j = pos + 1;
            star = Some((at, j));
        } else {
            return Ok(false);
        }
    }
    Ok(p[i..].iter().all(|c| *c == b'*'))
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
        let answer = cloud.test_operation(
            &bytes,
            o.values.get("--directory").map(std::path::Path::new),
        )?;
        println!("{answer}");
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
        if has("--refresh")
            && has("--test-ca")
            && std::env::var("FL_CATALOG_PROGRESS").as_deref() == Ok("1")
        {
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
        let names = cloud.download(
            zone,
            &o.downloads,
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
        return Ok(());
    }
    if has("--list-albums") {
        println!("{}", cloud.album_names(zone)?);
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
        ["session", "login" | "status" | "refresh" | "logout"]
        | ["live-check", "--storage" | "--albums" | "--people"] => return command(args.to_vec()),
        ["login", profile] if profile == user => {
            return command(
                ["session".into(), "login".into()]
                    .into_iter()
                    .chain(suffix)
                    .collect(),
            )
        }
        ["live-check", "--relogin"] => {
            return command(
                ["session".into(), "refresh".into()]
                    .into_iter()
                    .chain(suffix)
                    .collect(),
            )
        }
        ["live-check"] => {
            suffix.push("--list-libraries".into());
            return parse(suffix);
        }
        ["contract-check", "--session", profile] if profile == user => {
            suffix.push("--auth-only".into());
            return parse(suffix);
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
            return command(cmd);
        }
        _ => return Err(()),
    };
    if prefix.iter().skip(2).take(prefix.len() - 3).any(|s| {
        s.starts_with('-') || s.is_empty() || s.len() > 255 || s.chars().any(char::is_control)
    }) {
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
            println!("{usage}\nLegacy --write-big-video requires a live terminal and is unavailable.\nFor local HTTPS append -u PROFILE --test-ca PATH. Use a disposable vault.\nSession actions: login, status, refresh, logout. contract-check uses the profile name.\nAppend --confirm-write before the profile for album creation, album membership or uploads.\nUpload names are supplied as a JSON names array on stdin.\nNoninteractive compatibility mode. Interactive login and changes to live libraries are unavailable.\n{HELP}");
            ExitCode::SUCCESS
        }
        ["session","login"] => failure(1,"Session login failed; previous stored snapshot retained. Stop sources before recovery."),
        ["session",..] => failure(2,"Usage: icloud-cli session login (interactive macOS terminal; no credential arguments)"),
        ["contract-check","--session",path] if operand(path) => {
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
                Err(_)=>failure(1,"Fixture publication failed"),
            }
        }
        _ => failure(2,&format!("{usage} (no credential arguments)"))
    }
}

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        return ExitCode::from(2);
    };
    let legacy = args.first().is_some_and(|s| s == "--mobile");
    if legacy && !args.iter().any(|a| a == "--test-ca") {
        return mobile(&args[1..]);
    }
    if args.len() == 1 {
        match args[0].as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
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
            Ok(()) => ExitCode::SUCCESS,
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
        assert_eq!(midnight("1970-01-01"), Ok(0));
        assert_eq!(midnight("1969-12-31"), Ok(-86400000));
        assert_eq!(midnight("2000-02-29"), Ok(951782400000));
        for v in [
            "2001-02-29",
            "1900-02-29",
            "2027-13-31",
            "2024-04-31",
            "2024-00-01",
            "0000-01-01",
            "2024-01-00",
        ] {
            assert!(midnight(v).is_err())
        }
    }
}

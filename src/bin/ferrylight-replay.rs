//! Offline test transport over one bounded stdin document. Never opens URLs.
use ferrylight_icloud::{
    library::{libraries, Account, Catalog, Error},
    transfer::{download, publish, Reply},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

fn number(v: &Value) -> Result<usize, Error> {
    v.as_u64()
        .and_then(|v| v.try_into().ok())
        .ok_or(Error::Invalid)
}

fn payload(v: &Value) -> Result<Vec<u8>, Error> {
    match v {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        Value::Array(values) => values
            .iter()
            .map(|n| u8::try_from(number(n)?).map_err(|_| Error::Invalid))
            .collect(),
        _ => Err(Error::Invalid),
    }
}

fn run() -> Result<Value, Error> {
    let mut flags = BTreeMap::new();
    let mut args = std::env::args_os().skip(1);
    while let Some(key) = args.next() {
        let key = key.into_string().map_err(|_| Error::Invalid)?;
        let key = match key.as_str() {
            "-l" => "--list-albums".into(),
            "-a" => "--album".into(),
            "-d" => "--directory".into(),
            _ => key,
        };
        let value = match key.as_str() {
            "--list-groups" | "--metadata" | "--list-albums" | "--skip-photos"
            | "--skip-videos" | "--list-libraries" | "--dry-run" => String::new(),
            "--sidecar" | "--storage" | "--collection" | "--album" | "--library" | "--size"
            | "--id" | "--directory" | "--name" => args
                .next()
                .and_then(|s| s.into_string().ok())
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or(Error::Invalid)?,
            _ => return Err(Error::Invalid),
        };
        if flags.insert(key, value).is_some() {
            return Err(Error::Invalid);
        }
    }
    let get = |key: &str| flags.get(key).map(String::as_str);
    if (get("--sidecar").is_some()
        && (get("--directory").is_none()
            || get("--id").is_none()
            || ["--dry-run", "--size", "--metadata"]
                .iter()
                .any(|k| get(k).is_some())))
        || (get("--storage").is_some() && flags.len() != 1)
        || (get("--list-groups").is_some()
            && flags
                .keys()
                .any(|k| !matches!(k.as_str(), "--list-groups" | "--library")))
        || (get("--list-libraries").is_some() && flags.len() != 1)
        || (get("--list-albums").is_some()
            && flags
                .keys()
                .any(|k| !matches!(k.as_str(), "--list-albums" | "--library")))
        || (get("--metadata").is_some()
            && (get("--id").is_none()
                || ["--size", "--directory", "--dry-run"]
                    .iter()
                    .any(|k| get(k).is_some())))
        || !matches!(
            get("--collection"),
            None | Some("visible" | "favorites" | "hidden" | "recently-deleted")
        )
        || (get("--skip-photos").is_some() && get("--skip-videos").is_some())
        || (get("--directory").is_some() != get("--name").is_some())
        || (get("--id").is_none()
            && ["--directory", "--dry-run", "--size"]
                .iter()
                .any(|k| get(k).is_some()))
    {
        return Err(Error::Invalid);
    }
    const LIMIT: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    if io::stdin()
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)? as u64
        > LIMIT
    {
        return Err(Error::Limit);
    }
    let input: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
    if let Some(owner) = get("--storage") {
        let account = Account::read(owner, &input["account"])?;
        return Ok(
            json!({"used":account.used(),"capacity":account.capacity(),"available":account.available()}),
        );
    }
    let zones = libraries(&input)?;
    if get("--list-libraries").is_some() {
        return Ok(json!(zones.keys().collect::<Vec<_>>()));
    }
    let zone = get("--library").unwrap_or("PrimarySync");
    let lib = zones.get(zone).ok_or(Error::Missing)?;
    if !lib["indexed"].as_bool().ok_or(Error::Invalid)? {
        return Err(Error::Indexing);
    }
    let mut catalog = Catalog::new("local", zone)?;
    catalog.refresh(
        "local",
        lib["pages"].as_array().ok_or(Error::Invalid)?,
        || false,
    )?;
    if get("--list-groups").is_some() {
        return Ok(json!(catalog.groups()?));
    }
    if get("--list-albums").is_some() {
        return Ok(json!(catalog
            .albums()
            .map(
                |a| json!({"id":a.id,"name":a.name,"parent":a.parent,"folder":a.members.is_none()})
            )
            .collect::<Vec<_>>()));
    }
    let mut ids: Vec<&str> = match get("--album") {
        Some(album) => catalog.members(album)?.iter().map(String::as_str).collect(),
        None => catalog.ids().collect(),
    };
    let collection = get("--collection").unwrap_or("visible");
    ids.retain(|id| catalog.in_collection(id, collection) == Ok(true));
    ids.retain(|id| match catalog.kind(id) {
        Some("image") => get("--skip-photos").is_none(),
        Some("video") => get("--skip-videos").is_none(),
        _ => false,
    });
    let Some(id) = get("--id") else {
        return Ok(json!(ids));
    };
    if !ids.contains(&id) {
        return Err(Error::Missing);
    }
    if let Some(format) = get("--sidecar") {
        use sha2::{Digest, Sha256};
        let data = catalog.sidecar(id, format)?;
        let name = format!("{}.{format}", get("--name").ok_or(Error::Invalid)?);
        let spec = ferrylight_icloud::library::Resource {
            size: data.len(),
            sha256: ferrylight_icloud::hex(&Sha256::digest(&data)),
        };
        publish(
            Path::new(get("--directory").ok_or(Error::Invalid)?),
            &name,
            &spec,
            &data,
        )?;
        return Ok(json!({"sidecar":format,"bytes":data.len()}));
    }
    if get("--metadata").is_some() {
        return catalog.metadata(id);
    }
    let resource = catalog.resource(id, get("--size").unwrap_or("original"))?;
    if get("--dry-run").is_some() {
        return Ok(json!({"planned":resource.size}));
    }
    let mut replies = input["responses"].as_array().ok_or(Error::Invalid)?.iter();
    let data = download(
        &resource,
        input
            .get("partial")
            .map(payload)
            .transpose()?
            .unwrap_or_default(),
        |_| {
            let r = replies.next().ok_or(Error::Retry)?;
            Ok(Reply {
                status: r["status"].as_u64().ok_or(Error::Invalid)?,
                offset: number(&r["offset"])?,
                total: number(&r["total"])?,
                bytes: payload(&r["body"])?,
            })
        },
        || false,
    )?;
    if let (Some(root), Some(name)) = (get("--directory"), get("--name")) {
        publish(Path::new(root), name, &resource, &data)?;
    }
    Ok(json!({"verified":data.len()}))
}

const HELP: &str = r#"ferrylight-replay reads one normalized library document from stdin (4 MiB maximum).
No login or network access. The only write requires both --directory and --name.

  --storage SCOPE                 Usage in bytes for an opaque local scope
  --list-libraries
  --library ZONE                  Default PrimarySync
  --list-groups                   Visible person, pet and memory groups
  --list-albums, -l
  --album ID, -a ID               Select an ordered album by ID
  --collection NAME               visible, favorites, hidden, recently-deleted
  --skip-videos | --skip-photos
  --id ID                         Select one item for verification
  --sidecar xmp|exif              Publish one companion with --directory, --name and --id
  --metadata                      Return metadata including GPS, without byte transfer
  --size VERSION                  original, alternative, adjusted, medium, thumb,
                                  live-original, live-adjusted, live-medium, live-thumb
  --dry-run                       Show planned byte count
  --directory DIR, -d DIR         Private existing output directory
  --name NAME                     Simple filename, no overwrite
  --help, -h | --version

See docs/replay.md and fixtures/library.json for the offline input format."#;

fn main() -> ExitCode {
    if std::env::args_os().len() == 2 {
        match std::env::args_os()
            .nth(1)
            .as_deref()
            .and_then(std::ffi::OsStr::to_str)
        {
            Some("--help" | "-h") => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            Some("--version") => {
                println!("ferrylight-replay {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => (),
        }
    }
    match run() {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error:?}");
            ExitCode::FAILURE
        }
    }
}

//! Offline replay of normalized library listings and token-bound change pages.
mod account;
pub use account::Account;
pub mod groups;
pub mod mutation;
use crate::{
    albums::{self, Album, Albums},
    label,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

/// Fixed diagnostics. Never include a response, identifier or session token.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Scope,
    Cursor,
    Stale,
    Expired,
    Retry,
    Denied,
    Cancelled,
    Limit,
    Missing,
    Indexing,
    Integrity,
    Range,
    Conflict,
    UnsafePath,
    Io,
}

pub(crate) fn status(code: u64) -> Result<(), Error> {
    match code {
        200 => Ok(()),
        401 | 421 => Err(Error::Expired),
        410 => Err(Error::Stale),
        429 | 500..=599 => Err(Error::Retry),
        100..=599 => Err(Error::Denied),
        _ => Err(Error::Invalid),
    }
}

/// Account-scoped snapshot of one zone. Do not retain it after logout.
pub struct Catalog {
    pub(crate) account: String,
    pub(crate) zone: String,
    token: Option<String>,
    items: BTreeMap<String, Value>,
    albums: Albums,
    tokens: HashSet<String>,
    bytes: usize,
}

/// Expected length and SHA-256 from the trusted manifest.
pub struct Resource {
    pub size: usize,
    pub sha256: String,
}

fn optional(v: &Value) -> Result<Option<&str>, Error> {
    if v.is_null() {
        Ok(None)
    } else {
        label(v).map(Some).ok_or(Error::Invalid)
    }
}

impl Catalog {
    pub fn new(account: &str, zone: &str) -> Result<Self, Error> {
        for id in [account, zone] {
            if id.len() > 256 || label(&Value::from(id)).is_none() {
                return Err(Error::Scope);
            }
        }
        Ok(Self {
            account: account.into(),
            zone: zone.into(),
            token: None,
            items: BTreeMap::new(),
            albums: Albums::new(),
            tokens: HashSet::new(),
            bytes: 0,
        })
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.items.keys().map(String::as_str)
    }

    pub fn albums(&self) -> impl Iterator<Item = &Album> {
        self.albums.values()
    }
    pub fn members(&self, id: &str) -> Result<&[String], Error> {
        self.albums
            .get(id)
            .and_then(|a| a.members.as_deref())
            .ok_or(Error::Missing)
    }
    pub(crate) fn favorite_flag(&self, id: &str) -> Option<bool> {
        self.items.get(id)?["asset"]["isFavorite"]["value"]
            .as_u64()
            .map(|n| n == 1)
    }
    pub fn kind(&self, id: &str) -> Option<&str> {
        self.items.get(id)?["kind"].as_str()
    }

    /// Optional provider basename. The destination must validate it as a leaf.
    pub fn original_basename(&self, id: &str) -> Result<Option<&str>, Error> {
        let row = self.items.get(id).ok_or(Error::Missing)?;
        let field = &row["master"]["filenameEnc"];
        if field.is_null() {
            return Ok(None);
        }
        if field["type"] != "STRING" {
            return Err(Error::Invalid);
        }
        field["value"].as_str().map(Some).ok_or(Error::Invalid)
    }

    /// Type of the selected original. Never interpret a server-provided filename as a path.
    pub fn original_type(&self, id: &str) -> Result<Option<&str>, Error> {
        let row = self.items.get(id).ok_or(Error::Missing)?;
        let ty = row["asset"]
            .get("resOriginalFileType")
            .unwrap_or(&row["master"]["resOriginalFileType"]);
        Ok(ty["value"].as_str())
    }

    /// Provider type of the optional alternate master, if declared.
    pub fn alternative_type(&self, id: &str) -> Result<Option<&str>, Error> {
        let row = self.items.get(id).ok_or(Error::Missing)?;
        let ty = row["asset"]
            .get("resOriginalAltFileType")
            .unwrap_or(&row["master"]["resOriginalAltFileType"]);
        Ok(ty["value"].as_str())
    }

    /// Only HEIC or HEIF originals receive the optional HEVC movie suffix.
    pub fn heic(&self, id: &str) -> Result<bool, Error> {
        Ok(matches!(
            self.original_type(id)?,
            Some("public.heic" | "public.heif")
        ))
    }

    /// Local capture date without interpreting any host path.
    pub fn calendar(&self, id: &str) -> Result<String, Error> {
        crate::metadata::calendar(&self.items.get(id).ok_or(Error::Missing)?["asset"])
    }

    /// Return the physical version selected by a RAW placement policy.
    pub fn aligned<'a>(
        &self,
        id: &str,
        requested: &'a str,
        policy: &str,
    ) -> Result<&'a str, Error> {
        if !matches!(policy, "as-is" | "alternative" | "original") {
            return Err(Error::Invalid);
        }
        if policy == "as-is" || !matches!(requested, "original" | "alternative") {
            return Ok(requested);
        }
        let row = self.items.get(id).ok_or(Error::Missing)?;
        for version in ["original", "alternative"] {
            match self.resource(id, version) {
                Err(Error::Missing) => return Ok(requested),
                Err(e) => return Err(e),
                Ok(_) => (),
            }
        }
        let source = if policy == "original" {
            "resOriginalAltFileType"
        } else {
            "resOriginalFileType"
        };
        let ty = row["asset"].get(source).unwrap_or(&row["master"][source]);
        if ty["value"].as_str().is_some_and(|v| v.contains("raw")) {
            return Ok(if requested == "original" {
                "alternative"
            } else {
                "original"
            });
        }
        Ok(requested)
    }

    /// The provider encodes the screenshot subtype as either an integer or a decimal string.
    pub fn is_screenshot(&self, id: &str) -> Result<bool, Error> {
        let subtype =
            &self.items.get(id).ok_or(Error::Missing)?["asset"]["assetSubtypeV2"]["value"];
        Ok(subtype == 3 || subtype == "3")
    }

    pub fn in_collection(&self, id: &str, collection: &str) -> Result<bool, Error> {
        crate::metadata::matches(
            &self.items.get(id).ok_or(Error::Missing)?["asset"],
            collection,
        )
    }

    /// Serialize a single optional companion without changing the original media.
    pub fn sidecar(&self, id: &str, format: &str) -> Result<Vec<u8>, Error> {
        crate::metadata::sidecar(&self.items.get(id).ok_or(Error::Missing)?["asset"], format)
    }

    pub fn metadata(&self, id: &str) -> Result<Value, Error> {
        crate::metadata::extract(&self.items.get(id).ok_or(Error::Missing)?["asset"])
    }

    /// Replay one or more complete transactions. A failure rolls back the whole call.
    pub fn refresh(
        &mut self,
        account: &str,
        pages: &[Value],
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<(), Error> {
        if self.account != account {
            return Err(Error::Scope);
        }
        if pages.is_empty() {
            return Err(Error::Cursor);
        }
        if pages.len() > 4096 {
            return Err(Error::Limit);
        }
        let mut albums = self.albums.clone();
        let mut bytes = self.bytes;
        let mut cursor = None;
        let mut base = self.token.as_deref();
        let mut seen = HashSet::new();
        let mut tokens = HashSet::new();
        let mut staged = BTreeMap::new();
        let mut validate_albums = false;
        let mut visits = 1_000_000usize;
        for p in pages {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            bytes = bytes.saturating_add(p.to_string().len());
            if bytes > 64 * 1024 * 1024 {
                return Err(Error::Limit);
            }
            status(p["status"].as_u64().ok_or(Error::Invalid)?)?;
            if p["zone"] != self.zone {
                return Err(Error::Scope);
            }
            if optional(&p["base"])? != base {
                return Err(Error::Stale);
            }
            if optional(&p["cursor"])? != cursor {
                return Err(Error::Cursor);
            }
            for row in p["changes"].as_array().ok_or(Error::Invalid)? {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                let id = label(&row["id"]).ok_or(Error::Invalid)?;
                let deleted = match row.get("deleted") {
                    None => false,
                    Some(flag) => flag.as_bool().ok_or(Error::Invalid)?,
                };
                if !deleted
                    && (!matches!(row["kind"].as_str(), Some("image" | "video"))
                        || !row["master"].is_object()
                        || !row["asset"].is_object())
                {
                    return Err(Error::Invalid);
                }
                if !deleted {
                    crate::metadata::matches(&row["asset"], "visible")?;
                    groups::memberships(row)?;
                }
                validate_albums |= deleted;
                staged.insert(id, (!deleted).then_some(row));
            }
            if let Some(rows) = p.get("albums") {
                albums::apply(&mut albums, rows)?;
                validate_albums = true;
            }
            cursor = optional(&p["next"])?;
            match (cursor, optional(&p["token"])?) {
                (Some(next), None) if seen.insert(next) => (),
                (None, Some(token)) => {
                    if self.tokens.contains(token) || !tokens.insert(token) {
                        return Err(Error::Stale);
                    }
                    // Preserve tombstone effects even if a later transaction reuses the same ID.
                    if validate_albums {
                        albums::validate(&mut albums, &self.items, &staged, &mut visits)?;
                        validate_albums = false;
                    }
                    base = Some(token);
                    seen.clear();
                }
                _ => return Err(Error::Cursor),
            }
        }
        if cursor.is_some() {
            return Err(Error::Cursor);
        }
        if cancelled() {
            return Err(Error::Cancelled);
        }
        self.albums = albums;
        self.token = base.map(str::to_owned);
        self.tokens.extend(tokens.into_iter().map(str::to_owned));
        self.bytes = bytes;
        for (id, row) in staged {
            if let Some(value) = row {
                self.items.insert(id.into(), value.clone());
            } else {
                self.items.remove(id);
            }
        }
        Ok(())
    }

    /// Resolve one requested rendition. Asset fields override master fields.
    pub fn resource(&self, id: &str, version: &str) -> Result<Resource, Error> {
        let row = self.items.get(id).ok_or(Error::Missing)?;
        let res = rendition(&row["asset"], &row["master"], row["kind"].as_str(), version)?;
        resource(res, 16 * 1024 * 1024)
    }
}

pub(crate) fn rendition<'a>(
    asset: &'a Value,
    master: &'a Value,
    kind: Option<&str>,
    version: &str,
) -> Result<&'a Value, Error> {
    let field = match (kind, version) {
        (_, "original") => "resOriginalRes",
        (Some("image"), "alternative") => "resOriginalAltRes",
        (Some("image"), "adjusted") => "resJPEGFullRes",
        (Some("image"), "medium") => "resJPEGMedRes",
        (Some("image"), "thumb") => "resJPEGThumbRes",
        (Some("video"), "medium") | (Some("image"), "live-medium") => "resVidMedRes",
        (Some("video"), "thumb") | (Some("image"), "live-thumb") => "resVidSmallRes",
        (Some("image"), "live-adjusted") if asset.get("resVidMedRes").is_some() => "resVidMedRes",
        (Some("image"), "live-original" | "live-adjusted") => "resOriginalVidComplRes",
        _ => return Err(Error::Missing),
    };
    let res = &asset
        .get(field)
        .or_else(|| master.get(field))
        .ok_or(Error::Missing)?["value"];
    Ok(res)
}

pub(crate) fn resource(res: &Value, limit: u64) -> Result<Resource, Error> {
    let size = res["size"].as_u64().ok_or(Error::Invalid)?;
    if size > limit {
        return Err(Error::Limit);
    }
    let hex = res["sha256"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(Error::Invalid)?;
    Ok(Resource {
        size: size as usize,
        sha256: hex.to_ascii_lowercase(),
    })
}

/// Resolve libraries independently of their indexing state. Duplicate names are ambiguous.
pub fn libraries(input: &Value) -> Result<BTreeMap<&str, &Value>, Error> {
    let mut zones = BTreeMap::new();
    for lib in input["libraries"].as_array().ok_or(Error::Invalid)? {
        let zone = label(&lib["zone"]).ok_or(Error::Invalid)?;
        if zones.insert(zone, lib).is_some() {
            return Err(Error::Conflict);
        }
    }
    Ok(zones)
}

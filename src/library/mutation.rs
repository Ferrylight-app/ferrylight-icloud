//! Explicit in-memory changes for offline consumers. There are no remote mutations.
use crate::library::{Catalog, Error};
use serde_json::json;
use std::collections::HashSet;

#[derive(Clone, Copy)]
pub enum Action {
    Hide,
    Unhide,
    Trash,
    Restore,
    Expunge,
}

/// A deliberate, scoped operation on an exact set of IDs and a known snapshot.
/// Use separate local tokens. Never substitute these for remote change tokens.
pub struct Change<'a> {
    pub account: &'a str,
    pub zone: &'a str,
    pub base: &'a str,
    pub token: &'a str,
    pub action: Action,
    pub ids: &'a [&'a str],
}

impl Catalog {
    /// Apply to a detached offline catalog only. No file or remote record is touched.
    pub fn apply_local(&mut self, change: Change<'_>) -> Result<(), Error> {
        if self.account != change.account || self.zone != change.zone {
            return Err(Error::Scope);
        }
        if self.token() != Some(change.base) {
            return Err(Error::Stale);
        }
        if change.ids.is_empty() || change.ids.len() > 100 {
            return Err(Error::Limit);
        }
        let mut seen = HashSet::new();
        let mut rows = Vec::new();
        for &id in change.ids {
            if !seen.insert(id) {
                return Err(Error::Conflict);
            }
            let mut row = self.items.get(id).ok_or(Error::Missing)?.clone();
            let trashed = self.in_collection(id, "recently-deleted")?;
            let hidden = self.in_collection(id, "hidden")?;
            let (field, value) = match change.action {
                Action::Trash if !trashed => ("isDeleted", 1),
                Action::Restore if trashed => ("isDeleted", 0),
                Action::Hide if !trashed && !hidden => ("isHidden", 1),
                Action::Unhide if hidden => ("isHidden", 0),
                Action::Expunge if trashed => {
                    rows.push(json!({"id":id,"deleted":true}));
                    continue;
                }
                _ => return Err(Error::Conflict),
            };
            row["asset"][field] = json!({"value":value});
            rows.push(row);
        }
        let page = json!({"status":200,"zone":change.zone,"base":change.base,"token":change.token,"changes":rows});
        self.refresh(change.account, &[page], || false)
    }
}

/// Bytes supplied by a trusted local backup reader. Include every additional requested variant.
pub struct Backup<'a> {
    pub original: &'a [u8],
    pub companion: Option<&'a [u8]>,
    pub additional: &'a [(&'a str, &'a [u8])],
}

impl Catalog {
    /// Dry-run filter only. Does not authorize deletion or establish local file ownership.
    pub fn retention_candidate(
        &self,
        account: &str,
        base: &str,
        id: &str,
        before_utc_ms: i64,
        backup: &Backup<'_>,
    ) -> Result<bool, Error> {
        use crate::transfer::verify;
        if self.account != account {
            return Err(Error::Scope);
        }
        if self.token() != Some(base) {
            return Err(Error::Stale);
        }
        if !self.in_collection(id, "visible")? {
            return Ok(false);
        }
        let metadata = self.metadata(id)?;
        let Some(date) = metadata["utcMillis"].as_i64() else {
            return Ok(false);
        };
        if date >= before_utc_ms {
            return Ok(false);
        }
        let row = &self.items[id];
        verify(&self.resource(id, "original")?, backup.original)?;
        let paired = row["kind"] == "image"
            && ["asset", "master"].iter().any(|&fields| {
                [
                    "resOriginalVidComplRes",
                    "resOriginalVidComplFileType",
                    "resVidMedRes",
                    "resVidSmallRes",
                ]
                .iter()
                .any(|&key| row[fields].get(key).is_some())
            });
        if paired {
            let Some(companion) = backup.companion else {
                return Ok(false);
            };
            verify(&self.resource(id, "live-original")?, companion)?;
        }
        if backup.additional.len() > 9 {
            return Err(Error::Limit);
        }
        for &(name, data) in backup.additional {
            verify(&self.resource(id, name)?, data)?;
        }
        Ok(true)
    }
}

/// Changes to one user collection in a detached catalog.
#[derive(Clone, Copy)]
pub enum AlbumEdit<'a> {
    Folder(&'a str),
    Create(&'a str, Option<&'a str>),
    Rename(&'a str),
    Add(&'a [&'a str]),
    Remove(&'a [&'a str]),
    Delete,
}

impl Catalog {
    /// Stage a local album change and validate all references through the normal delta path.
    pub fn edit_album(
        &mut self,
        account: &str,
        base: &str,
        token: &str,
        id: &str,
        edit: AlbumEdit<'_>,
    ) -> Result<(), Error> {
        if self.account != account {
            return Err(Error::Scope);
        }
        if self.token() != Some(base) {
            return Err(Error::Stale);
        }
        let current = self.albums.get(id);
        let row = match edit {
            AlbumEdit::Create(..) | AlbumEdit::Folder(_) if current.is_some() => {
                return Err(Error::Conflict)
            }
            AlbumEdit::Create(name, parent) => {
                json!({"id":id,"kind":"album","name":name,"parent":parent,"members":[]})
            }
            AlbumEdit::Folder(name) => json!({"id":id,"kind":"folder","name":name}),
            _ if current.is_none() => return Err(Error::Missing),
            AlbumEdit::Delete => json!({"id":id,"deleted":true}),
            _ => {
                let mut album = current.ok_or(Error::Missing)?.clone();
                match edit {
                    AlbumEdit::Rename(name) => album.name = name.into(),
                    AlbumEdit::Add(ids) | AlbumEdit::Remove(ids) => {
                        let members = album.members.as_mut().ok_or(Error::Conflict)?;
                        if ids.is_empty() || ids.len() > 100 {
                            return Err(Error::Limit);
                        }
                        if matches!(edit, AlbumEdit::Add(_)) {
                            members.extend(ids.iter().map(|s| s.to_string()));
                        } else {
                            let remove: HashSet<_> = ids.iter().copied().collect();
                            if remove.len() != ids.len() {
                                return Err(Error::Conflict);
                            }
                            let count = members.len();
                            members.retain(|member| !remove.contains(member.as_str()));
                            if count - members.len() != ids.len() {
                                return Err(Error::Missing);
                            }
                        }
                    }
                    _ => return Err(Error::Invalid),
                }
                let kind = if album.members.is_some() {
                    "album"
                } else {
                    "folder"
                };
                let mut value = json!(album);
                value["kind"] = json!(kind);
                value
            }
        };
        let page = json!({"status":200,"zone":self.zone,"base":base,"token":token,"changes":[],"albums":[row]});
        self.refresh(account, &[page], || false)
    }
}

impl Catalog {
    pub(crate) fn backup_record(&self, id: &str) -> Result<&serde_json::Value, Error> {
        let row = self.items.get(id).ok_or(Error::Missing)?;
        if !self.in_collection(id, "visible")?
            || row["kind"] != "image"
            || self.original_type(id)? != Some("public.jpeg")
            || ["master", "asset"].iter().any(|k| {
                row[k].as_object().is_none_or(|fields| {
                    fields.keys().any(|f| {
                        f.starts_with("res")
                            && !matches!(f.as_str(), "resOriginalRes" | "resOriginalFileType")
                    })
                })
            })
            || row["asset"].get("resOriginalRes").is_some()
        {
            return Err(Error::Denied);
        }
        Ok(row)
    }
    pub(crate) fn backup_matches(&self, next: &Self, id: &str, removed: bool) -> bool {
        next.items.len() + usize::from(removed) == self.items.len()
            && self.items.iter().all(|(k, v)| {
                if removed && k == id {
                    !next.items.contains_key(k)
                } else {
                    next.items.get(k) == Some(v)
                }
            })
    }
}

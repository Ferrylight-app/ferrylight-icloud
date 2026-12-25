//! Ordered album membership and folder hierarchy for normalized change pages.
use crate::{label, library::Error};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Serialize)]
pub struct Album {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    /// None denotes a folder. An empty album has Some(empty).
    pub members: Option<Vec<String>>,
}

pub(crate) type Albums = BTreeMap<String, Album>;

pub(crate) fn apply(albums: &mut Albums, rows: &Value) -> Result<(), Error> {
    for row in rows.as_array().ok_or(Error::Invalid)? {
        let id = label(&row["id"]).ok_or(Error::Invalid)?;
        if let Some(flag) = row.get("deleted") {
            if flag.as_bool().ok_or(Error::Invalid)? {
                albums.remove(id);
                continue;
            }
        }
        let name = label(&row["name"]).ok_or(Error::Invalid)?;
        let parent = match &row["parent"] {
            Value::Null => None,
            p => Some(label(p).ok_or(Error::Invalid)?.to_owned()),
        };
        let members = match row["kind"].as_str() {
            Some("folder") if row["members"].is_null() => None,
            Some("album") => {
                let mut unique = HashSet::new();
                let mut ids = Vec::new();
                for item in row["members"].as_array().ok_or(Error::Invalid)? {
                    let member = label(item).ok_or(Error::Invalid)?;
                    if !unique.insert(member) {
                        return Err(Error::Conflict);
                    }
                    ids.push(member.to_owned());
                }
                Some(ids)
            }
            _ => return Err(Error::Invalid),
        };
        albums.insert(
            id.to_owned(),
            Album {
                id: id.into(),
                name: name.into(),
                parent,
                members,
            },
        );
    }
    Ok(())
}

pub(crate) fn validate(
    albums: &mut Albums,
    items: &BTreeMap<String, Value>,
    changes: &BTreeMap<&str, Option<&Value>>,
    visits: &mut usize,
) -> Result<(), Error> {
    for entry in albums.values() {
        let cost = 1 + entry.members.as_ref().map_or(0, Vec::len);
        *visits = visits.checked_sub(cost).ok_or(Error::Limit)?;
        let mut current = entry;
        let mut seen = HashSet::new();
        while let Some(parent) = &current.parent {
            *visits = visits.checked_sub(1).ok_or(Error::Limit)?;
            if !seen.insert(parent) {
                return Err(Error::Conflict);
            }
            if seen.len() > 64 {
                return Err(Error::Limit);
            }
            current = albums
                .get(parent)
                .filter(|a| a.members.is_none())
                .ok_or(Error::Missing)?;
        }
    }
    for entry in albums.values_mut() {
        if let Some(ids) = &mut entry.members {
            ids.retain(|id| !matches!(changes.get(id.as_str()), Some(None)));
            if ids
                .iter()
                .any(|id| !items.contains_key(id) && !changes.contains_key(id.as_str()))
            {
                return Err(Error::Missing);
            }
        }
    }
    Ok(())
}

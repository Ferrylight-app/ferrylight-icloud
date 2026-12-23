//! Group already classified, visible items. No image inference or face processing.
use super::{Catalog, Error};
use crate::label;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize)]
pub struct Group<'a> {
    pub kind: &'a str,
    pub id: &'a str,
    pub cover: &'a str,
    pub members: Vec<&'a str>,
}

pub(super) fn memberships(row: &Value) -> Result<BTreeSet<(&str, &str)>, Error> {
    let mut keys = BTreeSet::new();
    if let Some(groups) = row.get("groups") {
        let groups = groups.as_array().ok_or(Error::Invalid)?;
        if groups.len() > 128 {
            return Err(Error::Limit);
        }
        for group in groups {
            let kind = group["kind"]
                .as_str()
                .filter(|k| matches!(*k, "person" | "pet" | "memory"))
                .ok_or(Error::Invalid)?;
            keys.insert((kind, label(&group["id"]).ok_or(Error::Invalid)?));
        }
    }
    Ok(keys)
}

impl Catalog {
    /// Group IDs are scoped by kind and catalog. The first visible ID is a deterministic cover.
    pub fn groups(&self) -> Result<Vec<Group<'_>>, Error> {
        let mut result = BTreeMap::new();
        for (item, row) in &self.items {
            if !self.in_collection(item, "visible")? {
                continue;
            }
            for (kind, id) in memberships(row)? {
                result
                    .entry((kind, id))
                    .or_insert_with(|| Group {
                        kind,
                        id,
                        cover: item,
                        members: Vec::new(),
                    })
                    .members
                    .push(item);
            }
        }
        Ok(result.into_values().collect())
    }
}

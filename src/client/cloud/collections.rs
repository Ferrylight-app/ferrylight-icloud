//! Zone and collection discovery. Cursors and ranks are local to one query.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::collections::VecDeque;

pub(super) const VISIBLE: &str = "CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted";
const COUNT: &str = "CPLAssetByAssetDateWithoutHiddenOrDeleted";
const SMART: &[(&str, &str)] = &[
    ("Time-lapse", "Timelapse"),
    ("Videos", "Video"),
    ("Slo-mo", "Slomo"),
    ("Favorites", "Favorite"),
    ("Panoramas", "Panorama"),
    ("Screenshots", "Screenshot"),
    ("Live", "Live"),
];

fn filter(key: &str, value: &str) -> Value {
    json!({"fieldName":key,"comparator":"EQUALS","fieldValue":{"type":"STRING","value":value}})
}

impl<S: Store> Cloud<S> {
    fn indexed(&mut self, z: &Zone) -> Result<bool, Error> {
        if !std::sync::Arc::ptr_eq(&z.scope, &self.scope) {
            return Err(Error::Scope);
        }
        let state = self.post(
            z.database,
            "records/query",
            json!({"zoneID":z.id,"query":{"recordType":"CheckIndexingState"}}),
        )?;
        verify_zone(&state, z)?;
        let [row] = records(&state)? else {
            return Err(Error::Invalid);
        };
        verify_zone(row, z)?;
        match text(field(row, "state"))? {
            "FINISHED" => Ok(true),
            "RUNNING" | "FAILED" => Ok(false),
            _ => Err(Error::Invalid),
        }
    }

    fn count(&mut self, z: &Zone, name: &str) -> Result<usize, Error> {
        let query = json!({"batch":[{"zoneID":z.id,"zoneWide":true,"resultsLimit":1,
            "query":{"recordType":"HyperionIndexCountLookup","filterBy":{"fieldName":"indexCountID",
            "fieldValue":{"type":"STRING_LIST","value":[name]},"comparator":"IN"}}}]});
        let reply = self.post(z.database, "internal/records/query/batch", query)?;
        let [batch] = reply["batch"].as_array().ok_or(Error::Invalid)?.as_slice() else {
            return Err(Error::Invalid);
        };
        verify_zone(batch, z)?;
        let [row] = records(batch)? else {
            return Err(Error::Invalid);
        };
        verify_zone(row, z)?;
        let value = field(row, "itemCount");
        let n = value
            .as_u64()
            .or_else(|| value.as_str()?.parse().ok())
            .ok_or(Error::Invalid)?;
        usize::try_from(n).map_err(|_| Error::Limit)
    }

    pub fn inspect(&mut self, zones: &[Zone]) -> Result<Vec<Value>, Error> {
        let mut result = Vec::new();
        for z in zones {
            let indexed = self.indexed(z)?;
            let count = if indexed {
                Some(self.count(z, COUNT)?)
            } else {
                None
            };
            let kind = if z.database == "shared" {
                "invited"
            } else if z.name().starts_with("SharedSync-") {
                "owned"
            } else {
                "personal"
            };
            result.push(json!({"name":z.name(),"kind":kind,"indexed":indexed,"count":count}));
        }
        Ok(result)
    }

    fn folders(&mut self, z: &Zone) -> Result<Vec<(String, String)>, Error> {
        let mut queue = VecDeque::from([(None::<String>, String::new())]);
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        let mut albums = Vec::new();
        if z.database == "shared" {
            return Ok(albums);
        }
        while let Some((parent, prefix)) = queue.pop_front() {
            let mut query = json!({"zoneID":z.id,"query":{"recordType":"CPLAlbumByPositionLive"}});
            if let Some(name) = &parent {
                query["query"]["filterBy"] = json!([filter("parentId", name)])
            }
            let mut markers = HashSet::new();
            loop {
                let page = self.post(z.database, "records/query", query.clone())?;
                verify_zone(&page, z)?;
                for row in records(&page)? {
                    verify_zone(row, z)?;
                    let key = text(&row["recordName"])?;
                    if matches!(key, "----Root-Folder----" | "----Project-Root-Folder----")
                        || flag(field(row, "isDeleted"))?
                    {
                        continue;
                    }
                    if !ids.insert(key.to_owned()) || ids.len() > 4096 {
                        return Err(Error::Conflict);
                    }
                    if let Some(id) = field(row, "parentId").as_str() {
                        if Some(id) != parent.as_deref() {
                            return Err(Error::Scope);
                        }
                    }
                    let name = STANDARD
                        .decode(field(row, "albumNameEnc").as_str().ok_or(Error::Invalid)?)
                        .map_err(|_| Error::Invalid)?;
                    let name = String::from_utf8(name).map_err(|_| Error::Invalid)?;
                    self.client.check_output(&name)?;
                    if name.trim().is_empty()
                        || name.contains('/')
                        || prefix.len() + name.len() > 1024
                    {
                        return Err(Error::Invalid);
                    }
                    let path = format!("{prefix}{name}");
                    if !paths.insert(path.clone()) {
                        return Err(Error::Conflict);
                    }
                    if field(row, "albumType") == 3 {
                        queue.push_back((Some(key.into()), format!("{path}/")))
                    } else {
                        albums.push((path, key.to_owned()))
                    }
                }
                let m = &page["continuationMarker"];
                if m.is_null() || m == "" {
                    break;
                }
                if !markers.insert(text(m)?.to_owned()) {
                    return Err(Error::Cursor);
                }
                query["continuationMarker"] = m.clone();
            }
        }
        Ok(albums)
    }

    pub fn album_names(&mut self, z: &Zone) -> Result<Value, Error> {
        if !self.indexed(z)? {
            return Err(Error::Indexing);
        }
        let mut smart: Vec<_> = SMART.iter().map(|p| p.0).collect();
        smart.extend(["Hidden", "Recently Deleted", "Bursts"]);
        Ok(
            json!({"user":self.folders(z)?.into_iter().map(|p|p.0).collect::<Vec<_>>(),"smart":smart}),
        )
    }

    fn ordered(&mut self, z: &Zone, name: &str, user: Option<&str>) -> Result<Vec<String>, Error> {
        let (kind, count, extra) = match (name, user) {
            (_, Some(key)) => (
                "CPLContainerRelationLiveByAssetDate",
                format!("CPLContainerRelationNotDeletedByAssetDate:{key}"),
                Some(filter("parentId", key)),
            ),
            ("", _) => (VISIBLE, COUNT.to_owned(), None),
            ("Hidden", _) => (
                "CPLAssetAndMasterHiddenByAssetDate",
                "CPLAssetHiddenByAssetDate".into(),
                None,
            ),
            ("Recently Deleted", _) => (
                "CPLAssetAndMasterDeletedByExpungedDate",
                "CPLAssetDeletedByExpungedDate".into(),
                None,
            ),
            ("Bursts", _) => (
                "CPLBurstStackAssetAndMasterByAssetDate",
                "CPLAssetBurstStackAssetByAssetDate".into(),
                None,
            ),
            _ => {
                let (_, id) = SMART.iter().find(|p| p.0 == name).ok_or(Error::Missing)?;
                (
                    "CPLAssetAndMasterInSmartAlbumByAssetDate",
                    format!("CPLAssetInSmartAlbumByAssetDate:{id}"),
                    Some(filter("smartAlbum", &id.to_uppercase())),
                )
            }
        };
        let expected = self.count(z, &count)?;
        let (items, order, _) = self.pages(z, kind, extra)?;
        if order.len() != expected || self.count(z, &count)? != expected {
            return Err(Error::Conflict);
        }
        for asset in items.values() {
            let valid = match name {
                "Hidden" => asset.hidden && !asset.deleted,
                "Recently Deleted" => asset.deleted,
                _ => !asset.hidden && !asset.deleted && (name != "Videos" || asset.video),
            };
            if !valid {
                return Err(Error::Scope);
            }
        }
        Ok(order)
    }

    pub fn album_members(&mut self, z: &Zone, names: &[String]) -> Result<Vec<Vec<String>>, Error> {
        if names.is_empty() || names.len() > 32 {
            return Err(Error::Limit);
        }
        if !self.indexed(z)? {
            return Err(Error::Indexing);
        }
        let folders = self.folders(z)?;
        names
            .iter()
            .map(|name| {
                let id = folders.iter().find(|p| &p.0 == name).map(|p| p.1.as_str());
                if id.is_some()
                    && (matches!(name.as_str(), "Hidden" | "Recently Deleted" | "Bursts")
                        || SMART.iter().any(|p| p.0 == name))
                {
                    return Err(Error::Conflict);
                }
                self.ordered(z, name, id)
            })
            .collect()
    }

    pub fn crawl(&mut self, z: &Zone) -> Result<Value, Error> {
        if !self.indexed(z)? {
            return Err(Error::Indexing);
        }
        let visible = self.ordered(z, "", None)?;
        let hidden = self.ordered(z, "Hidden", None)?;
        let deleted = self.ordered(z, "Recently Deleted", None)?;
        let videos = self.ordered(z, "Videos", None)?;
        let mut seen: HashSet<_> = visible.iter().collect();
        if videos.iter().any(|id| !seen.contains(id))
            || hidden.iter().chain(&deleted).any(|id| !seen.insert(id))
        {
            return Err(Error::Conflict);
        }
        Ok(json!({"visible":visible,"hidden":hidden,"deleted":deleted,"videos":videos}))
    }
}

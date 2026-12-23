//! One validated library and one coalescing read intent in a host-owned private directory.
use super::*;
use crate::transfer::Directory;
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Clone, Copy, PartialEq)]
pub enum CacheMode {
    Read,
    Offline,
    QueueRefresh,
    Refresh,
}

#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    scope: String,
    database: String,
    zone: Value,
    pending: bool,
    cursor: String,
    items: BTreeMap<String, Asset>,
}

impl State {
    fn save(&self, dir: &Directory) -> Result<(), Error> {
        let mut bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        bytes.extend_from_slice(&Sha256::digest(&bytes));
        dir.replace_state(&bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (body, digest) = bytes.split_at(bytes.len().checked_sub(32).ok_or(Error::Integrity)?);
        if Sha256::digest(body)[..] != *digest {
            return Err(Error::Integrity);
        }
        let state: Self = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        if state.version != 1
            || text(&json!(state.cursor)).is_err()
            || state
                .items
                .iter()
                .any(|(id, row)| id != &row.id || text(&json!(id)).is_err())
        {
            return Err(Error::Invalid);
        }
        Ok(state)
    }
}

impl<S: Store> Cloud<S> {
    pub fn cached(&mut self, root: &Path, name: &str, mode: CacheMode) -> Result<Snapshot, Error> {
        self.client.check()?;
        let session = self.client.session.as_ref().ok_or(Error::Expired)?;
        let scope = format!(
            "{:x}",
            Sha256::digest(
                json!([session.origin, session.owner, name, self.ca.is_some()]).to_string()
            )
        );
        let dir = Directory::private(root)?;
        let state = dir.read("ferrylight.state", 16 * 1024 * 1024)?;
        let mut previous = state.as_deref().map(State::decode).transpose()?;
        if let Some(state) = &mut previous {
            if state.scope != scope || state.zone["zoneName"] != name {
                return Err(Error::Scope);
            }
            let db = match state.database.as_str() {
                "private" => "private",
                "shared" => "shared",
                _ => return Err(Error::Invalid),
            };
            let zone = Zone {
                database: db,
                id: state.zone.clone(),
                scope: self.scope.clone(),
            };
            if mode == CacheMode::QueueRefresh && !state.pending {
                state.pending = true;
                state.save(&dir)?;
            }
            if matches!(mode, CacheMode::Offline | CacheMode::QueueRefresh)
                || (mode == CacheMode::Read && !state.pending)
            {
                return Ok(Snapshot {
                    zone,
                    items: std::mem::take(&mut state.items),
                    token: state.cursor.clone(),
                });
            }
        } else if matches!(mode, CacheMode::Offline | CacheMode::QueueRefresh) {
            return Err(Error::Missing);
        }
        let zone = self
            .libraries()?
            .into_iter()
            .find(|z| z.name() == name)
            .ok_or(Error::Missing)?;
        let snapshot = if let Some(state) = previous {
            if state.zone != zone.id || state.database != zone.database {
                return Err(Error::Scope);
            }
            let mut cached = Snapshot {
                zone: zone.clone(),
                items: state.items,
                token: state.cursor,
            };
            self.refresh(&mut cached)?;
            cached
        } else {
            let mut fresh = self.snapshot(&zone, false)?;
            if mode == CacheMode::Refresh {
                self.refresh(&mut fresh)?;
            }
            fresh
        };
        self.client.check()?;
        let next = State {
            version: 1,
            scope,
            database: zone.database.to_owned(),
            zone: zone.id,
            pending: false,
            cursor: snapshot.token.clone(),
            items: snapshot.items.clone(),
        };
        next.save(&dir)?;
        Ok(snapshot)
    }
}

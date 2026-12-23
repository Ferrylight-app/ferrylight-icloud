//! Read-only review of one previously verified, uniquely owned local copy.
//! An affirmative result is a review candidate only. No path, removal or quarantine operations.
use crate::{label, library::Error};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub struct Observation<'a> {
    pub account: &'a str,
    pub zone: &'a str,
    pub id: &'a str,
    /// Strictly increasing scan number within the account and zone.
    pub scan: u64,
    /// Must be false for partial, filtered, changing or unverified listings.
    pub complete: bool,
    pub present: bool,
    pub recently_deleted: bool,
    pub owners: usize,
    pub bytes: &'a [u8],
}

pub struct Tracker {
    scope: [String; 3],
    hash: [u8; 32],
    last: Option<u64>,
    absent: bool,
}

impl Tracker {
    /// Establish a baseline only while the matching remote ID is present.
    pub fn new(account: &str, zone: &str, id: &str, bytes: &[u8]) -> Result<Self, Error> {
        let scope = [account, zone, id];
        if scope
            .iter()
            .any(|key| key.len() > 256 || label(&Value::from(*key)).is_none())
        {
            return Err(Error::Scope);
        }
        if bytes.is_empty() || bytes.len() > 16 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        Ok(Self {
            scope: scope.map(String::from),
            hash: Sha256::digest(bytes).into(),
            last: None,
            absent: false,
        })
    }

    /// Require consecutive complete scans with matching Recently Deleted evidence.
    pub fn observe(&mut self, obs: Observation<'_>) -> Result<bool, Error> {
        if self.scope != [obs.account, obs.zone, obs.id] {
            return Err(Error::Scope);
        }
        if self.last.is_some_and(|prior| prior >= obs.scan) {
            return Err(Error::Stale);
        }
        let eligible = obs.complete
            && !obs.present
            && obs.recently_deleted
            && obs.owners == 1
            && obs.bytes.len() <= 16 * 1024 * 1024
            && <[u8; 32]>::from(Sha256::digest(obs.bytes)) == self.hash;
        let review =
            eligible && self.absent && self.last.and_then(|n| n.checked_add(1)) == Some(obs.scan);
        self.absent = eligible;
        self.last = Some(obs.scan);
        Ok(review)
    }
}

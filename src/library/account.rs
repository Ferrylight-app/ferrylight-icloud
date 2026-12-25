//! Account-scoped usage and participant IDs from a caller-authenticated snapshot.
use super::{label, status, Error};
use serde_json::Value;
use std::collections::BTreeSet;

pub struct Account<'a> {
    owner: &'a str,
    capacity: u64,
    used: u64,
    participants: BTreeSet<&'a str>,
}

impl<'a> Account<'a> {
    pub fn read(owner: &str, input: &'a Value) -> Result<Self, Error> {
        status(input["status"].as_u64().ok_or(Error::Invalid)?)?;
        let key = label(&input["owner"]).ok_or(Error::Invalid)?;
        if key != owner {
            return Err(Error::Scope);
        }
        let capacity = input["capacity"].as_u64().ok_or(Error::Invalid)?;
        let used = input["used"].as_u64().ok_or(Error::Invalid)?;
        let mut participants = BTreeSet::new();
        let ids = input["participants"].as_array().ok_or(Error::Invalid)?;
        if ids.len() > 4096 {
            return Err(Error::Limit);
        }
        for id in ids {
            if !participants.insert(label(id).ok_or(Error::Invalid)?) {
                return Err(Error::Conflict);
            }
        }
        Ok(Self {
            owner: key,
            capacity,
            used,
            participants,
        })
    }
    pub fn participants(&self) -> impl Iterator<Item = &str> {
        self.participants.iter().copied()
    }
    pub fn available(&self) -> u64 {
        self.capacity.saturating_sub(self.used)
    }
    pub fn used(&self) -> u64 {
        self.used
    }
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Preflight only. The transport must still enforce authoritative quota at reservation.
    pub fn check_upload(&self, owner: &str, sizes: &[u64]) -> Result<(), Error> {
        if self.owner != owner {
            return Err(Error::Scope);
        }
        if !(1..=2).contains(&sizes.len()) || sizes.contains(&0) {
            return Err(Error::Invalid);
        }
        let required = sizes
            .iter()
            .try_fold(0u64, |sum, &n| sum.checked_add(n))
            .ok_or(Error::Limit)?;
        if required > self.available() {
            return Err(Error::Limit);
        }
        Ok(())
    }
}

//! Bounded, account-scoped in-memory projection of one initial visible-photo scan.
//! Account keys come from the trusted caller, never from a page.
use crate::{label, project, MAX_PAGE};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

/// Fixed diagnostics safe to log without copying input or account identifiers.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Expired,
    Retry,
    Denied,
    Scope,
    Cursor,
    Cancelled,
    Finished,
    Limit,
}

/// One initial scan. Drop on logout. The caller authenticates and scopes the transport.
pub struct Scan {
    account: String,
    zone: String,
    items: BTreeMap<String, bool>,
    seen: HashSet<String>,
    next: Option<String>,
    finished: bool,
    bytes: usize,
}

impl Scan {
    /// Start with the null cursor and an empty collection.
    pub fn new(account: &str, zone: &str) -> Result<Self, Failure> {
        for key in [account, zone] {
            if key.len() > 256 || label(&Value::from(key)).is_none() {
                return Err(Failure::Scope);
            }
        }
        Ok(Self {
            account: account.into(),
            zone: zone.into(),
            items: BTreeMap::new(),
            seen: HashSet::new(),
            next: None,
            finished: false,
            bytes: 0,
        })
    }

    /// Return asset IDs and Live flags in ID order, including committed partial results.
    pub fn snapshot(&self, account: &str) -> Result<&BTreeMap<String, bool>, Failure> {
        if self.account != account {
            return Err(Failure::Scope);
        }
        Ok(&self.items)
    }

    /// Validate and stage one page. Any error leaves the previous checkpoint intact.
    /// On success return the next cursor or None at the end of the scan.
    pub fn apply(
        &mut self,
        account: &str,
        input: &str,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<Option<&str>, Failure> {
        self.snapshot(account)?;
        if self.finished {
            return Err(Failure::Finished);
        }
        if input.len() > MAX_PAGE
            || self.bytes + input.len() > 64 * 1024 * 1024
            || self.seen.len() >= 10000
        {
            return Err(Failure::Limit);
        }
        if cancelled() {
            return Err(Failure::Cancelled);
        }
        let page: Value = serde_json::from_str(input).map_err(|_| Failure::Invalid)?;
        let result = project(&page).ok_or(Failure::Invalid)?;
        match result["error"].as_str() {
            Some("expired") => return Err(Failure::Expired),
            Some("retry") => return Err(Failure::Retry),
            Some(_) => return Err(Failure::Denied),
            None => (),
        }
        if page["zone"] != self.zone {
            return Err(Failure::Scope);
        }
        if page["cursor"].as_str() != self.next.as_deref() {
            return Err(Failure::Cursor);
        }
        let next = result["next"].as_str();
        if next.is_some_and(|s| self.seen.contains(s)) {
            return Err(Failure::Cursor);
        }
        let mut staged = BTreeMap::new();
        for row in result["items"].as_array().ok_or(Failure::Invalid)? {
            if cancelled() {
                return Err(Failure::Cancelled);
            }
            let id = row["id"].as_str().ok_or(Failure::Invalid)?;
            let live = row["live"].as_bool().ok_or(Failure::Invalid)?;
            if self
                .items
                .get(id)
                .or_else(|| staged.get(id))
                .is_some_and(|old| *old != live)
            {
                return Err(Failure::Invalid);
            }
            staged.insert(id.to_owned(), live);
        }
        if cancelled() {
            return Err(Failure::Cancelled);
        }
        self.items.extend(staged);
        self.bytes += input.len();
        self.next = next.map(String::from);
        if let Some(cursor) = &self.next {
            self.seen.insert(cursor.clone());
        } else {
            self.finished = true;
        }
        Ok(self.next.as_deref())
    }
}

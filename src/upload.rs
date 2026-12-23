//! Transport-independent upload transaction for an original and optional companion.
//! Client::upload supplies a normalized HTTPS gateway transport.
use crate::{label, library::Error};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Ordered content evidence. The first entry always identifies the original.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub account: String,
    pub zone: String,
    pub parts: Vec<(usize, [u8; 32])>,
}

/// A slot is scoped by the entire manifest. Pending offsets are per part.
pub enum Slot {
    Complete(Manifest),
    Pending(Vec<usize>),
}

/// Bind one instance to one reservation at a time. Check scope, offsets and digests server-side.
/// Commit and lookup must return independently verified remote evidence.
pub trait Transport {
    fn reserve(&mut self, manifest: &Manifest) -> Result<Slot, Error>;
    fn append(&mut self, index: usize, offset: usize, bytes: &[u8]) -> Result<(), Error>;
    fn commit(&mut self, manifest: &Manifest) -> Result<Manifest, Error>;
    fn lookup(&mut self, manifest: &Manifest) -> Result<Option<Manifest>, Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Receipt {
    Uploaded,
    Duplicate,
    Reconciled,
}

/// Upload at most 16 MiB per part in 64 KiB chunks. A lost commit reply triggers one lookup.
/// A caller can retry with the same manifest after reconnecting.
pub fn send(
    transport: &mut impl Transport,
    account: &str,
    zone: &str,
    parts: &[&[u8]],
    mut cancelled: impl FnMut() -> bool,
) -> Result<Receipt, Error> {
    for key in [account, zone] {
        if key.len() > 256 || label(&Value::from(key)).is_none() {
            return Err(Error::Scope);
        }
    }
    if !(1..=2).contains(&parts.len()) || parts.iter().any(|b| b.is_empty()) {
        return Err(Error::Invalid);
    }
    if parts.iter().any(|b| b.len() > 16 * 1024 * 1024) {
        return Err(Error::Limit);
    }
    if cancelled() {
        return Err(Error::Cancelled);
    }
    let manifest = Manifest {
        account: account.into(),
        zone: zone.into(),
        parts: parts
            .iter()
            .map(|b| (b.len(), Sha256::digest(b).into()))
            .collect(),
    };
    let confirmed = |actual: Manifest, receipt| {
        if actual == manifest {
            Ok(receipt)
        } else {
            Err(Error::Integrity)
        }
    };
    let offsets = match transport.reserve(&manifest)? {
        Slot::Complete(actual) => return confirmed(actual, Receipt::Duplicate),
        Slot::Pending(offsets) => offsets,
    };
    if offsets.len() != parts.len()
        || offsets
            .iter()
            .zip(parts)
            .any(|(start, data)| *start > data.len())
    {
        return Err(Error::Range);
    }
    for (index, (mut start, data)) in offsets.into_iter().zip(parts).enumerate() {
        for chunk in data[start..].chunks(65536) {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            transport.append(index, start, chunk)?;
            start += chunk.len();
        }
    }
    if cancelled() {
        return Err(Error::Cancelled);
    }
    match transport.commit(&manifest) {
        Ok(actual) => confirmed(actual, Receipt::Uploaded),
        Err(Error::Retry | Error::Io) => confirmed(
            transport.lookup(&manifest)?.ok_or(Error::Retry)?,
            Receipt::Reconciled,
        ),
        Err(other) => Err(other),
    }
}

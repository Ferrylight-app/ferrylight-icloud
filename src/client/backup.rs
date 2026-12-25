//! Optional, pre-authorized soft trash on a host-provisioned loopback gateway.
use super::*;
use crate::{
    label,
    library::mutation::Backup,
    transfer::{safe, Directory},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Downloading,
    Published,
    Existing,
    Submitting,
    Confirmed,
    Deferred,
    Unconfirmed,
}

impl<S: Store> Client<S> {
    /// Only a new, durable original can consume its host approval. A pre-existing
    /// copy is never authority for a write, including after a lost response.
    pub fn backup_local(
        &mut self,
        root: &Path,
        mut snapshot: Catalog,
        grants: &[String],
        mut notice: impl FnMut(Outcome),
    ) -> Result<(), Error> {
        let session = self.session.as_ref().ok_or(Error::Expired)?;
        endpoint(session, true)?;
        if snapshot.zone != "PrimarySync"
            || snapshot.account != self.owner
            || grants.is_empty()
            || grants.len() > 100
        {
            return Err(Error::Scope);
        }
        let dir = Directory::private(root)?;
        let identity = dir.backup_identity()?;
        let scope = self.destination_scope(&snapshot)?;
        dir.bind_scope(&scope, false)?;
        let mut names = HashSet::new();
        let mut tasks = Vec::new();
        let mut allowed: HashSet<_> = grants.iter().cloned().collect();
        if allowed.len() != grants.len() {
            return Err(Error::Conflict);
        }
        for id in snapshot.ids() {
            let item = snapshot.backup_record(id)?;
            let name = snapshot.original_basename(id)?.ok_or(Error::Invalid)?;
            self.check_output(name)?;
            let version = label(&item["backupVersion"]).ok_or(Error::Invalid)?;
            let expected = snapshot.resource(id, "original")?;
            let proof = json!([
                "trash-v1",
                session.origin,
                self.owner,
                snapshot.zone,
                identity,
                id,
                version,
                name,
                expected.size,
                expected.sha256
            ]);
            let grant = crate::hex(&Sha256::digest(proof.to_string()));
            if !allowed.remove(&grant) || !safe(name) || !names.insert(name.to_ascii_lowercase()) {
                return Err(Error::Scope);
            }
            let date = snapshot.metadata(id)?["utcMillis"]
                .as_i64()
                .ok_or(Error::Invalid)?;
            if let Some(data) = dir.read(name, expected.size)? {
                crate::transfer::verify(&expected, &data)?;
                notice(Outcome::Existing);
                continue;
            }
            tasks.push((
                std::cmp::Reverse(date),
                id.to_owned(),
                name.to_owned(),
                version.to_owned(),
                grant,
            ));
        }
        tasks.sort();
        for (_, id, name, version, grant) in tasks {
            self.check()?;
            notice(Outcome::Downloading);
            let (resource, bytes) = self.fetch(&snapshot, &id, "original")?;
            self.check()?;
            dir.publish(&name, &resource, &bytes)?;
            drop(bytes);
            notice(Outcome::Published);
            let base = snapshot.token().ok_or(Error::Stale)?;
            let body = json!({"owner":self.owner,"zone":snapshot.zone,"base":base,"asset":id,
                "version":version,"approval":grant,"trash":true})
            .to_string();
            let copy = dir.backup_copy(root, &name, &resource)?;
            if !snapshot.retention_candidate(
                &self.owner,
                base,
                &id,
                i64::MAX,
                &Backup {
                    original: &copy,
                    companion: None,
                    additional: &[],
                },
            )? {
                return Err(Error::Denied);
            }
            self.check()?;
            self.requests += 1;
            if self.requests > 4096 {
                return Err(Error::Limit);
            }
            notice(Outcome::Submitting);
            let reply = self.exchange("/assets/trash", None, 65536, true, Some((&body, None)));
            let (outcome, token) = match reply {
                Ok(r) if r.code == 409 => {
                    let value = if r.body.is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?
                    };
                    let outcome = if value["serverErrorCode"] == "TRY_AGAIN_LATER" {
                        Outcome::Deferred
                    } else if value.is_null() || value == json!({}) {
                        Outcome::Unconfirmed
                    } else {
                        return Err(Error::Conflict);
                    };
                    (outcome, base.to_owned())
                }
                // A proven 409 with a truncated body is never a success.
                Err(Error::Conflict) => (Outcome::Unconfirmed, base.to_owned()),
                Ok(r) => {
                    if crate::session::revoked(r.code) {
                        self.logout()?;
                        return Err(Error::Expired);
                    }
                    library::status(r.code)?;
                    let v: Value = serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?;
                    let token = label(&v["token"]).ok_or(Error::Invalid)?;
                    if v["owner"] != self.owner
                        || v["zone"] != snapshot.zone
                        || v["asset"] != id
                        || v["version"] != version
                        || v["trashed"] != true
                        || token == base
                    {
                        return Err(Error::Integrity);
                    }
                    (Outcome::Confirmed, token.to_owned())
                }
                Err(e) => return Err(e),
            };
            let current = self.read(&snapshot.zone)?;
            if current.token() != Some(&token)
                || !snapshot.backup_matches(&current, &id, outcome == Outcome::Confirmed)
            {
                return Err(Error::Stale);
            }
            dir.backup_copy(root, &name, &resource)?;
            snapshot = current;
            notice(outcome);
        }
        Ok(())
    }
}

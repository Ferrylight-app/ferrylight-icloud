//! Bound signed reads to the authenticated origin, with a separate credential-free GET.
use super::*;
use crate::{
    library::Resource,
    transfer::{safe, Directory},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::path::Path;

struct Plan {
    path: String,
    name: String,
    resource: Resource,
}

fn suffix(name: &str, extra: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, extension)) => format!("{stem}{extra}.{extension}"),
        None => format!("{name}{extra}"),
    }
}

impl<S: Store> Cloud<S> {
    /// Exercise a pinned synthetic account and verify a credential-free
    /// thumbnail transfer in memory before permitting a contract upload.
    pub fn test_contract(&mut self) -> Result<Value, Error> {
        if self.ca.is_none() {
            return Err(Error::Denied);
        }
        let zones = self.libraries()?;
        let mut primary = zones
            .iter()
            .filter(|z| z.database() == "private" && z.name() == "PrimarySync");
        let z = primary.next().ok_or(Error::Missing)?;
        if primary.next().is_some() {
            return Err(Error::Conflict);
        }
        self.post("private", "validate", json!({}))?;
        let snapshot = self.snapshot(z, false)?;
        let mut visible = snapshot.items().filter(|a| !a.hidden && !a.deleted);
        let id = &visible.next().ok_or(Error::Missing)?.id;
        let plan = self
            .plans(z, std::slice::from_ref(id), "thumb")?
            .pop()
            .ok_or(Error::Missing)?;
        let size = plan.resource.size;
        if size > 1024 * 1024 || self.client.requests >= 1024 {
            return Err(Error::Limit);
        }
        self.client.requests += 1;
        let response = self.client.range_request(
            &plan.path,
            0,
            size,
            self.ca.as_deref(),
            self.media.as_ref(),
        )?;
        if response.code != 206
            || response.range.as_deref() != Some(&format!("bytes 0-{}/{size}", size - 1))
        {
            return Err(Error::Range);
        }
        self.client.check()?;
        if response.body.len() != size
            || format!("{:x}", Sha256::digest(&response.body)) != plan.resource.sha256
        {
            return Err(Error::Conflict);
        }
        Ok(
            json!({"status":"ok","libraries":zones.len(),"visible":visible.count()+1,"thumbnailBytes":size}),
        )
    }

    /// Optional host policy. Never derive this authority from a server response.
    pub fn pin_media_host(
        &mut self,
        origin: &str,
        address: std::net::Ipv4Addr,
    ) -> Result<(), Error> {
        let pin = if self.ca.is_some() {
            let port = origin
                .strip_prefix("https://localhost:")
                .and_then(|v| v.parse::<u16>().ok())
                .ok_or(Error::Denied)?;
            if port < 1024
                || origin != format!("https://localhost:{port}")
                || address != std::net::Ipv4Addr::LOCALHOST
            {
                return Err(Error::Denied);
            }
            format!("localhost:{port}:127.0.0.1")
        } else {
            super::super::https_pin(origin, address)?
        };
        self.media = Some(super::super::http::MediaHost {
            origin: origin.into(),
            pin,
        });
        Ok(())
    }

    fn plans(&mut self, z: &Zone, ids: &[String], version: &str) -> Result<Vec<Plan>, Error> {
        let keys: BTreeSet<_> = ids.iter().cloned().collect();
        if ids.is_empty() || ids.len() > 100 || keys.len() != ids.len() {
            return Err(Error::Invalid);
        }
        for key in ids {
            text(&json!(key))?;
            self.client.check_output(key)?;
        }
        let assets = self.lookup(z, &keys, "CPLAsset")?;
        let mut masters = BTreeSet::new();
        for row in assets.values() {
            masters.insert(master_id(row)?.to_owned());
        }
        let records = self.lookup(z, &masters, "CPLMaster")?;
        let origin = self
            .media
            .as_ref()
            .map(|m| &m.origin)
            .unwrap_or(&self.client.session.as_ref().ok_or(Error::Expired)?.origin);
        let mut result = Vec::new();
        let mut total = 0usize;
        for key in ids {
            let row = &assets[key];
            let master = &records[master_id(row)?];
            let item = pair(row, master)?;
            if item.hidden
                || item.deleted
                || flag(&row["deleted"])?
                || flag(field(row, "isExpunged"))?
            {
                return Err(Error::Denied);
            }
            let value = library::rendition(
                &row["fields"],
                &master["fields"],
                Some(if item.video { "video" } else { "image" }),
                version,
            )?;
            let resource = library::resource(value, 512 * 1024 * 1024)?;
            total = total.checked_add(resource.size).ok_or(Error::Limit)?;
            if total > 512 * 1024 * 1024 || resource.size == 0 {
                return Err(Error::Limit);
            }
            let path = value["downloadURL"]
                .as_str()
                .and_then(|u| u.strip_prefix(origin))
                .ok_or(Error::Denied)?;
            if !path.starts_with("/media/")
                || path.len() > 4096
                || path.contains("..")
                || !path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.~?+=&".contains(&b))
            {
                return Err(Error::Denied);
            }
            let mut name = if let Some(name) = item.filename {
                name
            } else {
                let b = STANDARD
                    .decode(
                        field(master, "filenameEnc")
                            .as_str()
                            .ok_or(Error::Missing)?,
                    )
                    .map_err(|_| Error::Invalid)?;
                String::from_utf8(b).map_err(|_| Error::Invalid)?
            };
            if !safe(&name) {
                return Err(Error::UnsafePath);
            }
            if version.starts_with("live-") {
                if let Some((stem, _)) = name.rsplit_once('.') {
                    name = format!("{stem}.MOV")
                }
            }
            if !matches!(version, "original" | "live-original") {
                name = suffix(&name, &format!("-{version}"))
            }
            self.client.check_output(&name)?;
            result.push(Plan {
                path: path.to_owned(),
                name,
                resource,
            });
        }
        Ok(result)
    }

    pub fn download(
        &mut self,
        z: &Zone,
        ids: &[String],
        version: &str,
        root: &Path,
        policy: &str,
    ) -> Result<Vec<String>, Error> {
        if !std::sync::Arc::ptr_eq(&z.scope, &self.scope) {
            return Err(Error::Scope);
        }
        if !matches!(policy, "name-id7" | "name-size-dedup-with-suffix") {
            return Err(Error::Invalid);
        }
        let dir = Directory::private(root)?;
        let session = self.client.session.as_ref().ok_or(Error::Expired)?;
        let scope = Sha256::digest(
            json!([
                session.origin,
                session.owner,
                z.database,
                z.id,
                self.ca.is_some()
            ])
            .to_string(),
        );
        let plans = self.plans(z, ids, version)?;
        dir.bind_scope(&scope, false)?;
        match dir.read("ferrylight.scope", 32)? {
            None => dir.publish(
                "ferrylight.scope",
                &Resource {
                    size: 32,
                    sha256: format!("{:x}", Sha256::digest(scope)),
                },
                &scope,
            )?,
            Some(data) if data[..] == scope[..] => (),
            _ => return Err(Error::Scope),
        }
        let mut written = Vec::new();
        for (id, plan) in ids.iter().zip(plans) {
            self.client.check()?;
            let resource = plan.resource;
            let key = format!(
                "{:x}",
                Sha256::digest(
                    json!([
                        format!("{scope:x}"),
                        id,
                        version,
                        resource.sha256,
                        resource.size
                    ])
                    .to_string()
                )
            );
            let names = if policy == "name-id7" {
                let encoded = STANDARD.encode(id);
                vec![suffix(
                    &plan.name,
                    &format!("_{}", &encoded[..encoded.len().min(7)]),
                )]
            } else {
                vec![
                    plan.name.clone(),
                    suffix(&plan.name, &format!("-{}", resource.size)),
                ]
            };
            for name in &names {
                self.client.check_output(name)?;
            }
            let mut path = plan.path;
            let mut refreshed = false;
            let mut tries = 0;
            let result = dir.stream(&names, &key, &resource, |start, end| loop {
                self.client.requests += 1;
                if self.client.requests > 1024 {
                    return Err(Error::Limit);
                }
                let response = self.client.range_request(
                    &path,
                    start,
                    end,
                    self.ca.as_deref(),
                    self.media.as_ref(),
                );
                if (matches!(&response, Err(Error::Retry))
                    || matches!(&response,Ok(r) if matches!(r.code,429|500|502|503|504)))
                    && tries < 2
                {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(25 * tries));
                    continue;
                }
                let r = response?;
                if matches!(r.code, 401 | 403) && !refreshed {
                    refreshed = true;
                    let update = self
                        .plans(z, std::slice::from_ref(id), version)?
                        .pop()
                        .ok_or(Error::Missing)?;
                    if update.resource.size != resource.size
                        || update.resource.sha256 != resource.sha256
                        || update.name != plan.name
                    {
                        return Err(Error::Conflict);
                    }
                    path = update.path;
                    continue;
                }
                if r.code == 416 {
                    return Err(Error::Range);
                }
                if r.code != 206
                    || r.range.as_deref()
                        != Some(&format!("bytes {start}-{}/{}", end - 1, resource.size))
                {
                    return Err(Error::Range);
                }
                self.client.check()?;
                return Ok(r.body);
            })?;
            written.push(result);
        }
        Ok(written)
    }
}

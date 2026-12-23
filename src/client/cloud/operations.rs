//! Loopback-only integration adapter. No production write endpoints.
use super::*;
mod mobile;
use crate::{
    transfer::Directory,
    upload::{self, Manifest, Slot, Transport},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    size: u64,
    millis: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    AlbumAdd {
        album: String,
        members: Vec<String>,
    },
    AlbumCreate {
        folder: String,
        title: String,
        since: Option<String>,
    },
    Account,
    Inventory,
    Quota,
    Retention {
        before: i64,
        names: Vec<String>,
        targets: Option<BTreeMap<String, Target>>,
        limit: usize,
        confirm: Option<String>,
    },
    Cleanup {
        key: String,
        name: String,
        confirm: Option<String>,
        #[serde(default)]
        preview: bool,
        restore: bool,
    },
    People,
    Edit {
        key: String,
        action: String,
        tag: String,
        confirm: String,
        name: Option<String>,
        parent: Option<String>,
        member: Option<String>,
    },
    Upload {
        names: Vec<String>,
    },
}

struct Probe<'a, S> {
    cloud: &'a mut Cloud<S>,
    zone: Zone,
    owner: String,
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

impl<S: Store> Cloud<S> {
    /// Only explicitly pinned localhost test profiles can use this protocol.
    pub fn test_operation(&mut self, input: &[u8], root: Option<&Path>) -> Result<Value, Error> {
        self.operation(input, root, false)
    }

    /// Probe a confirmed fixture upload and check duplicate handling on
    /// the identical in-memory manifest. Do not retry a write on ambiguity.
    pub fn test_write_probe(&mut self, input: &[u8], root: &Path) -> Result<Value, Error> {
        self.operation(input, Some(root), true)
    }

    fn operation(
        &mut self,
        input: &[u8],
        root: Option<&Path>,
        verify_write: bool,
    ) -> Result<Value, Error> {
        if self.ca.is_none() {
            return Err(Error::Denied);
        }
        if input.len() > 65536 {
            return Err(Error::Limit);
        }
        let req: Request = serde_json::from_slice(input).map_err(|_| Error::Invalid)?;
        if verify_write {
            if !matches!(req, Request::Upload { .. }) {
                return Err(Error::Invalid);
            }
            self.test_contract()?;
        }
        let owner = self
            .client
            .session
            .as_ref()
            .ok_or(Error::Expired)?
            .owner
            .clone();
        let zone = self
            .libraries()?
            .into_iter()
            .find(|z| z.database == "private" && z.name() == "PrimarySync")
            .ok_or(Error::Scope)?;
        let mut api = Probe {
            cloud: self,
            zone,
            owner,
        };
        match (req, root) {
            (Request::AlbumAdd { album, members }, None) => {
                if !(1..=64).contains(&members.len()) {
                    return Err(Error::Limit);
                }
                let (prior, cursor) = api.lookup(&album)?;
                let mut target = prior.clone();
                let mut seen = HashSet::new();
                for id in members {
                    if !seen.insert(id.clone()) {
                        continue;
                    }
                    if !visible(&api.lookup(&id)?.0) {
                        return Err(Error::Missing);
                    }
                    target = edit(&target, "add", None, None, Some(id))?;
                }
                let size = |record: &Value| {
                    record["fields"]["members"]
                        .as_array()
                        .map(Vec::len)
                        .ok_or(Error::Invalid)
                };
                let added = size(&target)? - size(&prior)?;
                if target != prior {
                    api.apply(target, &cursor)?;
                }
                Ok(
                    json!({"added":added,"requested":seen.len(),"state":if added>0 {"confirmed"} else {"unchanged"}}),
                )
            }
            (
                Request::AlbumCreate {
                    folder,
                    title,
                    since,
                },
                None,
            ) => {
                if api.lookup(&folder)?.0["recordType"] != "CPLFolder" {
                    return Err(Error::Missing);
                }
                // Stable identity lets a caller retry a lost response without creating a second album.
                let key = hash(json!([api.owner, folder, title]).to_string().as_bytes());
                let (prior, cursor) = api.lookup(&key)?;
                if let Some(token) = since {
                    text(&json!(token))?;
                    let page = api.call("changes/zone", json!({"syncToken":token}))?;
                    if page["moreComing"] != false || text(&page["syncToken"])? != cursor {
                        return Err(Error::Stale);
                    }
                    let mut found = None;
                    for row in records(&page)? {
                        verify_zone(row, &api.zone)?;
                        if row["recordType"] == "CPLAlbum"
                            && row["fields"]["name"] == title
                            && row["fields"]["parent"] == folder
                        {
                            let id = text(&row["recordName"])?;
                            if found.is_some_and(|other| other != id) {
                                return Err(Error::Conflict);
                            }
                            found = Some(id);
                        }
                    }
                    if let Some(id) = found {
                        let (album, now) = api.lookup(id)?;
                        if now != cursor
                            || album["recordType"] != "CPLAlbum"
                            || album["fields"]["name"] != title
                            || album["fields"]["parent"] != folder
                        {
                            return Err(Error::Stale);
                        }
                        return Ok(json!({"album":id,"changed":false}));
                    }
                }
                let target = edit(&prior, "create", Some(title), Some(folder), None)?;
                let changed = prior != target;
                if changed {
                    api.apply(target, &cursor)?;
                }
                Ok(json!({"album":key,"changed":changed}))
            }
            (
                Request::Retention {
                    before,
                    names,
                    targets,
                    limit,
                    confirm,
                },
                Some(path),
            ) => api.retention(path, before, &names, limit, confirm, targets),
            (
                Request::Cleanup {
                    key,
                    name,
                    confirm,
                    preview,
                    restore,
                },
                Some(path),
            ) if (preview && confirm.is_none())
                || (!preview && confirm.as_deref() == Some(key.as_str())) =>
            {
                api.cleanup(path, &key, &name, restore, preview)
            }
            (Request::Inventory, None) => api.inventory(false),
            (Request::Quota, None) => {
                let mut a = api.account()?;
                let mut b = api.call("account/status", json!({"scope":"regional"}))?;
                b["status"] = json!(200);
                let other = library::Account::read(&api.owner, &b)?;
                if a["used"] != other.used()
                    || a["capacity"] != other.capacity()
                    || a["participants"] != json!(other.participants().collect::<Vec<_>>())
                {
                    return Err(Error::Conflict);
                }
                let family = a["participants"].as_array().ok_or(Error::Invalid)?.len();
                a.as_object_mut()
                    .ok_or(Error::Invalid)?
                    .remove("participants");
                a["members"] = json!(family);
                a["overQuota"] = json!(other.used() > other.capacity());
                a["regionsChecked"] = json!(2);
                Ok(a)
            }
            (Request::Account, None) => api.account(),
            (Request::People, None) => api.people(),
            (
                Request::Edit {
                    key,
                    action,
                    tag,
                    confirm,
                    name,
                    parent,
                    member,
                },
                None,
            ) if key == confirm => {
                let (prior, cursor) = api.lookup(&key)?;
                if matches!(action.as_str(), "create" | "rename" | "folder") != name.is_some()
                    || matches!(action.as_str(), "add" | "remove") != member.is_some()
                    || (action != "create" && parent.is_some())
                {
                    return Err(Error::Invalid);
                }
                if let Some(ref folder) = parent {
                    if api.lookup(folder)?.0["recordType"] != "CPLFolder" {
                        return Err(Error::Missing);
                    }
                }
                if action == "add"
                    && !visible(&api.lookup(member.as_deref().ok_or(Error::Invalid)?)?.0)
                {
                    return Err(Error::Missing);
                }
                if action == "drop"
                    && prior["recordType"] == "CPLFolder"
                    && api.scan()?.values().any(|r| r["fields"]["parent"] == key)
                {
                    return Err(Error::Conflict);
                }
                let target = edit(&prior, &action, name, parent, member)?;
                if prior == target {
                    return Ok(json!("unchanged"));
                }
                if prior["recordChangeTag"] != tag {
                    return Err(Error::Stale);
                }
                api.apply(target, &cursor)?;
                Ok(json!("confirmed"))
            }
            (Request::Upload { names }, Some(path)) => {
                if !(1..=2).contains(&names.len()) || names.first() == names.get(1) {
                    return Err(Error::Invalid);
                }
                let dir = Directory::private(path)?;
                let parts = names
                    .iter()
                    .map(|n| dir.read(n, 16 * 1024 * 1024)?.ok_or(Error::Missing))
                    .collect::<Result<Vec<_>, _>>()?;
                let data = parts.iter().map(Vec::as_slice).collect::<Vec<_>>();
                let audit = if verify_write {
                    match dir.read("capture-epoch", 32)? {
                        Some(epoch) => {
                            if data.len() != 1 {
                                return Err(Error::Invalid);
                            }
                            let capture = std::str::from_utf8(&epoch)
                                .map_err(|_| Error::Invalid)?
                                .trim_end()
                                .parse::<i64>()
                                .map_err(|_| Error::Invalid)?;
                            if capture <= 0 {
                                return Err(Error::Invalid);
                            }
                            Some((api.inventory(true)?, capture))
                        }
                        None => None,
                    }
                } else {
                    None
                };
                let account = api.owner.clone();
                let mut adapter = Reservation {
                    api,
                    manifest: None,
                };
                let receipt = upload::send(&mut adapter, &account, "PrimarySync", &data, || false)?;
                if verify_write {
                    let manifest = adapter.manifest.clone().ok_or(Error::Integrity)?;
                    adapter.verify_duplicate(&manifest, &data)?;
                    adapter.api.cloud.test_contract()?;
                    if let Some((inventory, capture)) = audit {
                        let event = adapter.api.upload_events(data[0], capture)?;
                        return Ok(
                            json!({"receipt":format!("{receipt:?}"),"inventory":inventory,"event":event,"duplicate":true}),
                        );
                    }
                }
                Ok(json!(format!("{receipt:?}")))
            }
            _ => Err(Error::Invalid),
        }
    }
}

fn edit(
    prior: &Value,
    action: &str,
    name: Option<String>,
    parent: Option<String>,
    member: Option<String>,
) -> Result<Value, Error> {
    let mut next = prior.clone();
    let kind = text(&prior["recordType"])?;
    let fields = &mut next["fields"];
    match (kind, action) {
        ("CPLFolder", "folder") | ("CPLAlbum", "create")
            if fields["name"] == json!(name) && fields["parent"] == json!(parent) => {}
        ("Absent", "create" | "folder") => {
            let title = name.ok_or(Error::Invalid)?;
            text(&json!(title))?;
            if action == "folder" && parent.is_some() {
                return Err(Error::Invalid);
            }
            *fields = json!({"name":title,"parent":parent,"members":[]});
            next["recordType"] = json!(if action == "folder" {
                "CPLFolder"
            } else {
                "CPLAlbum"
            });
        }
        ("CPLFolder" | "CPLAlbum", "rename") => {
            let title = name.ok_or(Error::Invalid)?;
            text(&json!(title))?;
            fields["name"] = json!(title)
        }
        ("CPLFolder" | "CPLAlbum", "drop") => {
            next["recordType"] = json!("Tombstone");
            next["fields"] = json!({});
        }
        ("Tombstone", "drop") => (),
        ("CPLAlbum", "add" | "remove") => {
            let id = member.ok_or(Error::Invalid)?;
            text(&json!(id))?;
            let ids = fields["members"].as_array_mut().ok_or(Error::Invalid)?;
            let mut seen = HashSet::new();
            for v in ids.iter() {
                if !seen.insert(text(v)?) {
                    return Err(Error::Conflict);
                }
            }
            if action == "add" && !seen.contains(id.as_str()) {
                ids.push(json!(id))
            } else if action == "remove" {
                ids.retain(|v| v != &id)
            }
            if ids.len() > 100 {
                return Err(Error::Limit);
            }
        }
        ("CPLAsset", op) => {
            let deleted = fields["deleted"].as_bool().ok_or(Error::Invalid)?;
            fields["hidden"].as_bool().ok_or(Error::Invalid)?;
            if fields.get("expunged").is_some() && op != "expunge" {
                return Err(Error::Denied);
            }
            match op {
                "hide" | "unhide" if !deleted => fields["hidden"] = json!(op == "hide"),
                "trash" | "restore" => fields["deleted"] = json!(op == "trash"),
                "expunge" if deleted => fields["expunged"] = json!(true),
                _ => return Err(Error::Conflict),
            }
        }
        _ => return Err(Error::Conflict),
    }
    Ok(next)
}

impl<S: Store> Probe<'_, S> {
    fn call(&mut self, path: &str, mut body: Value) -> Result<Value, Error> {
        body["zoneID"] = self.zone.id.clone();
        let out = self.cloud.post("private", path, body)?;
        if out["zoneID"] != self.zone.id || out["owner"] != self.owner {
            return Err(Error::Scope);
        }
        Ok(out)
    }
    fn lookup(&mut self, key: &str) -> Result<(Value, String), Error> {
        text(&json!(key))?;
        let out = self.call("records/lookup", json!({"keys":[key]}))?;
        let [row] = records(&out)? else {
            return Err(Error::Missing);
        };
        verify_zone(row, &self.zone)?;
        if row["recordName"] != key
            || !row["fields"].is_object()
            || (row["recordType"] == "Absent") != (row["recordChangeTag"] == "absent")
        {
            return Err(Error::Conflict);
        }
        text(&row["recordChangeTag"])?;
        Ok((row.clone(), text(&out["syncToken"])?.into()))
    }
    fn apply(&mut self, mut target: Value, cursor: &str) -> Result<(), Error> {
        let kind = if target["recordChangeTag"] == "absent" {
            "create"
        } else {
            "update"
        };
        let ack = self.call(
            "records/modify",
            json!({"atomic":true,"operations":[{"operationType":kind,"record":target}]}),
        );
        let receipt = match ack {
            Ok(out) => {
                let [r] = records(&out)? else {
                    return Err(Error::Conflict);
                };
                Some(r.clone())
            }
            Err(Error::Io | Error::Retry) => None,
            Err(e) => return Err(e),
        };
        let feed = self.call("changes/zone", json!({"syncToken":cursor}))?;
        if feed["moreComing"] != false || text(&feed["syncToken"])? == cursor {
            return Err(Error::Stale);
        }
        let mut changes = records(&feed)?
            .iter()
            .filter(|r| r["recordName"] == target["recordName"]);
        let row = changes.next().ok_or(Error::Conflict)?;
        if changes.next().is_some()
            || receipt.is_some_and(|a| a != *row)
            || row["recordChangeTag"] == target["recordChangeTag"]
        {
            return Err(Error::Conflict);
        }
        target["recordChangeTag"] = json!(text(&row["recordChangeTag"])?);
        if *row != target || self.lookup(text(&target["recordName"])?)?.0 != target {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn account(&mut self) -> Result<Value, Error> {
        let mut data = self.call("account/status", json!({}))?;
        data["status"] = json!(200);
        let account = library::Account::read(&self.owner, &data)?;
        Ok(
            json!({"participants":account.participants().collect::<Vec<_>>(),"capacity":account.capacity(),"used":account.used(),"available":account.available()}),
        )
    }
    fn scan(&mut self) -> Result<BTreeMap<String, Value>, Error> {
        self.scan_phase("list")
    }
    fn scan_phase(&mut self, phase: &str) -> Result<BTreeMap<String, Value>, Error> {
        let out = self.call("records/query", json!({"resultsLimit":200,"phase":phase}))?;
        text(&out["syncToken"])?;
        let rows = records(&out)?;
        if out["complete"] != true
            || out["count"] != rows.len()
            || out.get("continuationMarker").is_some()
        {
            return Err(Error::Stale);
        }
        let mut result = BTreeMap::new();
        for row in rows {
            verify_zone(row, &self.zone)?;
            if result
                .insert(text(&row["recordName"])?.to_owned(), row.clone())
                .is_some()
            {
                return Err(Error::Conflict);
            }
        }
        Ok(result)
    }
    fn people(&mut self) -> Result<Value, Error> {
        let all = self.scan()?;
        let mut groups = Vec::new();
        let mut budget = 1024 * 1024usize;
        for (key, row) in &all {
            if row["recordType"] != "CPLGroup" {
                continue;
            }
            let f = &row["fields"];
            if !matches!(text(&f["kind"])?, "person" | "pet" | "memory") {
                return Err(Error::Invalid);
            }
            let mut members = BTreeSet::new();
            for id in f["members"].as_array().ok_or(Error::Invalid)? {
                let id = text(id)?;
                if all.get(id).is_some_and(visible) {
                    members.insert(id);
                }
            }
            if members.is_empty() {
                continue;
            }
            let mut art = Value::Null;
            if f["cover"].as_str().is_some_and(|v| members.contains(v)) && !f["crop"].is_null() {
                let crop = text(&f["crop"])?;
                let out = self.call("artwork/read", json!({"key":crop}))?;
                let body = out["body"].as_str().ok_or(Error::Invalid)?;
                if body.len() > 65536
                    || out["key"] != crop
                    || f["sha256"] != hash(&STANDARD.decode(body).map_err(|_| Error::Invalid)?)
                {
                    return Err(Error::Integrity);
                }
                budget = budget.checked_sub(body.len()).ok_or(Error::Limit)?;
                art = json!(body)
            }
            groups.push(json!({"id":key,"members":members,"art":art,"kind":f["kind"],"title":text(&f["title"])?}));
        }
        Ok(json!(groups))
    }
}
fn visible(row: &Value) -> bool {
    row["recordType"] == "CPLAsset"
        && row["fields"]["hidden"] == false
        && row["fields"]["deleted"] == false
        && row["fields"].get("expunged").is_none()
}

struct Reservation<'a, S> {
    api: Probe<'a, S>,
    manifest: Option<Manifest>,
}
impl<S: Store> Reservation<'_, S> {
    // A second media submission is confined to the loopback probe. A
    // missing prior asset must never turn this into a new publication.
    fn verify_duplicate(&mut self, manifest: &Manifest, parts: &[&[u8]]) -> Result<(), Error> {
        let reservation = self.request(
            "assets/reserve",
            json!({"manifest":manifest,"duplicateOnly":true}),
        )?;
        if reservation["complete"] != true {
            return Err(Error::Integrity);
        }
        for (index, part) in parts.iter().enumerate() {
            let mut offset = 0;
            for chunk in part.chunks(65536) {
                let result=self.request("assets/append",json!({
                    "index":index,"offset":offset,"bytes":STANDARD.encode(chunk),"duplicateOnly":true
                }))?;
                offset += chunk.len();
                if result["index"] != index
                    || result["offset"] != offset
                    || result["duplicateOnly"] != true
                    || result["complete"] != true
                {
                    return Err(Error::Range);
                }
            }
        }
        let receipt = self.request("assets/commit", json!({"duplicateOnly":true}))?;
        if receipt["complete"] != true || receipt["duplicate"] != true {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn request(&mut self, path: &str, mut body: Value) -> Result<Value, Error> {
        let manifest = self.manifest.as_ref().ok_or(Error::Invalid)?;
        let key = hash(json!(manifest).to_string().as_bytes());
        body["key"] = json!(key);
        let data = self.api.call(path, body)?;
        if data["key"] != key || data["manifest"] != json!(manifest) {
            return Err(Error::Integrity);
        }
        Ok(data)
    }
}
impl<S: Store> Transport for Reservation<'_, S> {
    fn reserve(&mut self, m: &Manifest) -> Result<Slot, Error> {
        self.manifest = Some(m.clone());
        let reply = self.request("assets/reserve", json!({"manifest":m}))?;
        if reply["complete"].as_bool().ok_or(Error::Invalid)? {
            return Ok(Slot::Complete(m.clone()));
        }
        Ok(Slot::Pending(
            serde_json::from_value(reply["offsets"].clone()).map_err(|_| Error::Invalid)?,
        ))
    }
    fn append(&mut self, index: usize, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        let reply = self.request(
            "assets/append",
            json!({"index":index,"offset":offset,"bytes":STANDARD.encode(bytes)}),
        )?;
        if reply["index"] != index
            || reply["offset"] != offset + bytes.len()
            || reply["complete"] != false
        {
            return Err(Error::Range);
        }
        Ok(())
    }
    fn commit(&mut self, m: &Manifest) -> Result<Manifest, Error> {
        if self.request("assets/commit", json!({}))?["complete"] != true {
            return Err(Error::Conflict);
        }
        Ok(m.clone())
    }
    fn lookup(&mut self, m: &Manifest) -> Result<Option<Manifest>, Error> {
        Ok((self.request("assets/lookup", json!({}))?["complete"] == true).then(|| m.clone()))
    }
}

struct Backup {
    dir: Directory,
    scope: String,
}

impl Backup {
    fn claim(
        &self,
        key: &str,
        version: &str,
        file: &Value,
    ) -> Result<(String, library::Resource), Error> {
        let name = text(&file["name"])?;
        if !crate::transfer::safe(name)
            || name.starts_with("ferrylight-")
            || name.starts_with("ferrylight.")
        {
            return Err(Error::UnsafePath);
        }
        let digest = text(&file["digest"])?;
        let size = file["size"]
            .as_u64()
            .filter(|n| (1..=16 * 1024 * 1024).contains(n))
            .ok_or(Error::Limit)? as usize;
        let expected = hash(
            json!([self.scope, key, version, digest, size])
                .to_string()
                .as_bytes(),
        );
        let receipt = format!("ferrylight-{}.claim", hash(name.as_bytes()));
        let claim = self.dir.read(&receipt, 64)?.ok_or(Error::Missing)?;
        if claim != expected.as_bytes() {
            return Err(Error::Scope);
        }
        Ok((
            name.into(),
            library::Resource {
                size,
                sha256: digest.into(),
            },
        ))
    }

    fn complete(&self, key: &str, fields: &Value) -> Result<bool, Error> {
        let files = fields["files"].as_object().ok_or(Error::Missing)?;
        if files.len() > 9
            || !files.contains_key("original")
            || fields["name"] != fields["files"]["original"]["name"]
            || (fields["live"].as_bool().ok_or(Error::Invalid)?
                && !files.contains_key("live-original"))
        {
            return Ok(false);
        }
        for (version, file) in files {
            let (name, spec) = match self.claim(key, version, file) {
                Ok(result) => result,
                Err(Error::Missing) => return Ok(false),
                Err(e) => return Err(e),
            };
            let Some(data) = self.dir.read(&name, spec.size)? else {
                return Ok(false);
            };
            crate::transfer::verify(&spec, &data)?;
        }
        Ok(true)
    }
}

impl<S: Store> Probe<'_, S> {
    fn backup(&self, root: &Path) -> Result<Backup, Error> {
        let dir = Directory::private(root)?;
        let session = self.cloud.client.session.as_ref().ok_or(Error::Expired)?;
        let scope = Sha256::digest(
            json!([
                session.origin,
                self.owner,
                self.zone.database,
                self.zone.id,
                true
            ])
            .to_string(),
        );
        if dir.read("ferrylight.scope", 32)?.as_deref() != Some(&scope[..]) {
            return Err(Error::Scope);
        }
        Ok(Backup {
            dir,
            scope: format!("{scope:x}"),
        })
    }
    fn retention(
        &mut self,
        root: &Path,
        before: i64,
        names: &[String],
        limit: usize,
        confirm: Option<String>,
        targets: Option<BTreeMap<String, Target>>,
    ) -> Result<Value, Error> {
        if let Some(list) = &targets {
            if list.len() != names.len()
                || list.len() > limit
                || names.iter().any(|name| !list.contains_key(name))
            {
                return Err(Error::Invalid);
            }
        }
        if !(1..=100).contains(&limit)
            || names.is_empty()
            || names.len() > 100
            || names.iter().any(|n| !crate::transfer::safe(n))
            || names.iter().collect::<HashSet<_>>().len() != names.len()
        {
            return Err(Error::Limit);
        }
        let backup = self.backup(root)?;
        let all = self.scan()?;
        let mut batch = BTreeMap::new();
        for name in names {
            let mut rows = all
                .iter()
                .filter(|(_, r)| r["fields"]["name"] == *name && r["recordType"] == "CPLAsset");
            let Some((id, row)) = rows.next() else {
                continue;
            };
            if rows.next().is_some() {
                return Err(Error::Conflict);
            }
            let f = &row["fields"];
            if let Some(list) = &targets {
                let target = &list[name];
                if f["files"]["original"]["size"].as_u64() != Some(target.size)
                    || target.millis.is_some_and(|ts| {
                        f["date"]
                            .as_i64()
                            .is_none_or(|date| date.abs_diff(ts) > 120_000)
                    })
                {
                    continue;
                }
            }
            if visible(row)
                && f["owners"] == 1
                && f["date"].as_i64().is_some_and(|date| date < before)
                && backup.complete(id, f)?
            {
                batch.insert(id, row);
            }
        }
        if batch.len() > limit {
            return Err(Error::Limit);
        }
        let proof = hash(
            json!([backup.scope, before, names, limit, targets, batch])
                .to_string()
                .as_bytes(),
        );
        let reply = json!({"ids":batch.keys().collect::<Vec<_>>(),"confirm":proof});
        if let Some(value) = confirm {
            if value != proof || batch.is_empty() {
                return Err(Error::Stale);
            }
            for (key, row) in batch {
                let (prior, cursor) = self.lookup(key)?;
                if prior != *row || !backup.complete(key, &prior["fields"])? {
                    return Err(Error::Conflict);
                }
                self.apply(edit(row, "trash", None, None, None)?, &cursor)?;
            }
        }
        Ok(reply)
    }

    fn cleanup(
        &mut self,
        root: &Path,
        key: &str,
        name: &str,
        restore: bool,
        preview: bool,
    ) -> Result<Value, Error> {
        let backup = self.backup(root)?;
        let first = self.scan_phase("baseline")?;
        let row = first.get(key).ok_or(Error::Missing)?;
        let f = &row["fields"];
        if row["recordType"] != "CPLAsset"
            || f["owners"] != 1
            || f["name"] != name
            || (!restore && (f["deleted"] != true || f.get("expunged").is_some()))
            || first
                .values()
                .filter(|r| r["fields"]["name"] == name)
                .count()
                != 1
        {
            return Err(Error::Conflict);
        }
        let (original, spec) = backup.claim(key, "original", &f["files"]["original"])?;
        if original != name {
            return Err(Error::Conflict);
        }
        let hold = format!("ferrylight-{}.hold", hash(name.as_bytes()));
        let (src, dst) = if restore {
            (hold.as_str(), name)
        } else {
            (name, hold.as_str())
        };
        if self.scan_phase("confirm")? != first {
            return Err(Error::Stale);
        }
        if preview {
            let bytes = backup.dir.read(src, spec.size)?.ok_or(Error::Missing)?;
            crate::transfer::verify(&spec, &bytes)?;
            if backup.dir.read(dst, spec.size)?.is_some() {
                return Err(Error::Conflict);
            }
            return Ok(json!(if restore {
                "would restore"
            } else {
                "would quarantine"
            }));
        }
        if backup.dir.read(src, spec.size)?.is_some() {
            backup.dir.relocate(src, dst, &spec)?;
        } else {
            let bytes = backup.dir.read(dst, spec.size)?.ok_or(Error::Missing)?;
            crate::transfer::verify(&spec, &bytes)?;
        }
        if self.scan_phase("committed")? != first {
            return Err(Error::Stale);
        }
        Ok(json!(if restore { "restored" } else { "quarantined" }))
    }
}

//! Direct CloudKit Photos read subset. The host supplies an existing, scoped session.
use super::{endpoint, Cancellation, Client, Store, Vault};
use crate::{
    label,
    library::{self, Error},
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    path::PathBuf,
    time::Duration,
};

mod auth;
mod cache;
pub use cache::CacheMode;
mod collections;
mod contract;
mod media;
mod operations;
type PageSet = (BTreeMap<String, Asset>, Vec<String>, Option<String>);

#[derive(Clone)]
pub struct Zone {
    scope: std::sync::Arc<()>,
    database: &'static str,
    id: Value,
}
impl Zone {
    pub fn name(&self) -> &str {
        self.id["zoneName"].as_str().unwrap_or_default()
    }
    pub fn database(&self) -> &str {
        self.database
    }
}

#[derive(Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct Asset {
    pub id: String,
    #[serde(skip)]
    pub filename: Option<String>,
    pub video: bool,
    pub live: bool,
    pub favorite: bool,
    pub hidden: bool,
    pub deleted: bool,
    pub screenshot: bool,
    pub date: Option<i64>,
}

pub struct Snapshot {
    zone: Zone,
    token: String,
    items: BTreeMap<String, Asset>,
}
impl Snapshot {
    pub fn items(&self) -> impl Iterator<Item = &Asset> {
        self.items.values()
    }
}

pub struct Cloud<S> {
    client: Client<S>,
    scope: std::sync::Arc<()>,
    ca: Option<PathBuf>,
    bytes: usize,
    media: Option<super::http::MediaHost>,
    shape: Option<contract::Shape>,
}

fn field<'a>(v: &'a Value, k: &str) -> &'a Value {
    &v["fields"][k]["value"]
}
fn text(v: &Value) -> Result<&str, Error> {
    label(v).ok_or(Error::Invalid)
}
fn flag(v: &Value) -> Result<bool, Error> {
    match v {
        Value::Bool(b) => Ok(*b),
        Value::Null => Ok(false),
        _ => match v.as_u64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(Error::Invalid),
        },
    }
}
fn check(v: &Value) -> Result<(), Error> {
    match v.get("serverErrorCode") {
        None => Ok(()),
        Some(code) => Err(match code.as_str() {
            Some("CHANGE_TOKEN_EXPIRED" | "SYNC_TOKEN_EXPIRED") => Error::Stale,
            Some("ZONE_BUSY" | "TRY_AGAIN_LATER" | "THROTTLED") => Error::Retry,
            Some("NOT_FOUND") => Error::Missing,
            _ => Error::Denied,
        }),
    }
}
fn verify_zone(v: &Value, zone: &Zone) -> Result<(), Error> {
    check(v)?;
    if v.get("zoneID").is_some_and(|id| id != &zone.id) {
        return Err(Error::Scope);
    }
    Ok(())
}
fn records(v: &Value) -> Result<&[Value], Error> {
    let rows = v["records"].as_array().ok_or(Error::Invalid)?;
    if rows.len() > 200 {
        return Err(Error::Limit);
    }
    Ok(rows)
}
fn master_id(v: &Value) -> Result<&str, Error> {
    text(&field(v, "masterRef")["recordName"])
}

fn pair(asset: &Value, master: &Value) -> Result<Asset, Error> {
    if asset["recordType"] != "CPLAsset"
        || master["recordType"] != "CPLMaster"
        || master_id(asset)? != text(&master["recordName"])?
    {
        return Err(Error::Invalid);
    }
    let kind = field(master, "itemType").as_str().ok_or(Error::Invalid)?;
    let date = field(asset, "assetDate");
    Ok(Asset {
        id: text(&asset["recordName"])?.into(),
        filename: if master["fields"]["filenameEnc"]["type"] == "STRING" {
            label(field(master, "filenameEnc")).map(str::to_owned)
        } else {
            None
        },
        video: matches!(
            kind,
            "public.mpeg-4"
                | "com.apple.quicktime-movie"
                | "public.movie"
                | "public.video"
                | "public.m4v-video"
        ),
        live: [asset, master].iter().any(|r| {
            !field(r, "resOriginalVidComplRes").is_null()
                || !field(r, "resOriginalVidComplFileType").is_null()
        }),
        favorite: flag(field(asset, "isFavorite"))?,
        hidden: flag(field(asset, "isHidden"))?,
        deleted: flag(field(asset, "isDeleted"))?,
        screenshot: matches!(field(asset,"assetSubtypeV2"),v if v == 3 || v=="3"),
        date: if date.is_null() {
            None
        } else {
            Some(date.as_i64().ok_or(Error::Invalid)?)
        },
    })
}

impl Cloud<Vault> {
    /// Test and production credentials live under separate Secret Service attributes.
    pub fn from_vault(
        owner: &str,
        ca: Option<PathBuf>,
        cancel: Cancellation,
    ) -> Result<Self, Error> {
        Self::open(Vault::cloud(ca.is_some()), owner, ca, cancel)
    }
}
impl<S: Store> Cloud<S> {
    pub fn open(
        store: S,
        owner: &str,
        ca: Option<PathBuf>,
        cancel: Cancellation,
    ) -> Result<Self, Error> {
        let client = Client::open_with(store, owner, Duration::from_secs(8), cancel, |s| {
            if ca.is_some() {
                let port = s
                    .origin
                    .strip_prefix("https://localhost:")
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or(Error::Denied)?;
                if port < 1024
                    || s.origin != format!("https://localhost:{port}")
                    || s.address.is_some()
                {
                    return Err(Error::Denied);
                }
                return Ok(Some(format!("localhost:{port}:127.0.0.1")));
            }
            let host = s
                .origin
                .strip_prefix("https://")
                .and_then(|h| h.strip_suffix(".icloud.com"))
                .ok_or(Error::Denied)?;
            if host != "ckdatabasews"
                && !host
                    .strip_prefix('p')
                    .and_then(|h| h.strip_suffix("-ckdatabasews"))
                    .is_some_and(|n| {
                        (2..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())
                    })
            {
                return Err(Error::Denied);
            }
            endpoint(s, false)
        })?;
        Ok(Self {
            client,
            scope: std::sync::Arc::new(()),
            ca,
            bytes: 0,
            media: None,
            shape: None,
        })
    }

    pub fn logout(&mut self) -> Result<(), Error> {
        self.client.logout()
    }

    fn post(&mut self, db: &str, op: &str, data: Value) -> Result<Value, Error> {
        let path = if op == "validate" && self.ca.is_some() {
            "/validate".to_owned()
        } else {
            format!("/database/1/com.apple.photos.cloud/production/{db}/{op}")
        };
        let body = data.to_string();
        let limit = if self.ca.is_some() && op == "assets/append" {
            98304
        } else {
            65536
        };
        if body.len() > limit {
            return Err(Error::Limit);
        }
        self.client.requests += 1;
        if self.client.requests > 1024 {
            return Err(Error::Limit);
        }
        let r = self.client.exchange(
            &path,
            None,
            1024 * 1024,
            false,
            Some((&body, self.ca.as_deref())),
        )?;
        if crate::session::revoked(r.code) {
            self.logout()?;
            return Err(Error::Expired);
        }
        library::status(r.code)?;
        self.bytes += r.body.len();
        if self.bytes > 32 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        let v: Value = serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?;
        if v.to_string()
            .contains(&self.client.session.as_ref().ok_or(Error::Expired)?.token)
        {
            return Err(Error::Denied);
        }
        if v["serverErrorCode"] == "AUTHENTICATION_REQUIRED" {
            self.logout()?;
            return Err(Error::Expired);
        }
        check(&v)?;
        if let Some(shape) = self.shape.as_mut() {
            shape.observe(op, r.code, &v)?;
        }
        self.client.check()?;
        Ok(v)
    }

    pub fn libraries(&mut self) -> Result<Vec<Zone>, Error> {
        let mut zones = Vec::new();
        let mut names = HashSet::new();
        for database in ["private", "shared"] {
            let reply = self.post(database, "zones/list", json!({}))?;
            for z in reply["zones"].as_array().ok_or(Error::Invalid)? {
                if flag(&z["deleted"])? || z.get("serverErrorCode").is_some() {
                    continue;
                }
                let raw = &z["zoneID"];
                let mut id =
                    json!({"zoneName":text(&raw["zoneName"])?,"zoneType":"REGULAR_CUSTOM_ZONE"});
                if let Some(owner) = raw.get("ownerRecordName") {
                    id["ownerRecordName"] = json!(text(owner)?);
                } else if database == "shared" {
                    return Err(Error::Scope);
                }
                if !names.insert(text(&raw["zoneName"])?.to_owned()) {
                    return Err(Error::Conflict);
                }
                zones.push(Zone {
                    scope: self.scope.clone(),
                    database,
                    id,
                });
                if zones.len() > 256 {
                    return Err(Error::Limit);
                }
            }
        }
        Ok(zones)
    }

    fn lookup(
        &mut self,
        z: &Zone,
        names: &BTreeSet<String>,
        kind: &str,
    ) -> Result<BTreeMap<String, Value>, Error> {
        let mut result = BTreeMap::new();
        for chunk in names.iter().collect::<Vec<_>>().chunks(50) {
            let rows: Vec<_> = chunk
                .iter()
                .map(|name| json!({"recordName":name}))
                .collect();
            let reply = self.post(
                z.database,
                "records/lookup",
                json!({"zoneID":z.id,"records":rows}),
            )?;
            verify_zone(&reply, z)?;
            for row in records(&reply)? {
                let name = text(&row["recordName"])?;
                if !chunk.iter().any(|n| *n == name) || result.contains_key(name) {
                    return Err(Error::Conflict);
                }
                if row["serverErrorCode"] == "NOT_FOUND" && kind == "CPLAsset" {
                    result.insert(name.into(), Value::Null);
                    continue;
                }
                verify_zone(row, z)?;
                if row["recordType"] != kind {
                    return Err(Error::Invalid);
                }
                result.insert(name.into(), row.clone());
            }
        }
        if result.len() != names.len() {
            return Err(Error::Missing);
        }
        Ok(result)
    }

    pub fn snapshot(&mut self, z: &Zone, ignore_indexing: bool) -> Result<Snapshot, Error> {
        if !std::sync::Arc::ptr_eq(&z.scope, &self.scope) {
            return Err(Error::Scope);
        }
        if !ignore_indexing {
            let state = self.post(
                z.database,
                "records/query",
                json!({"zoneID":z.id,"query":{"recordType":"CheckIndexingState"}}),
            )?;
            verify_zone(&state, z)?;
            if records(&state)?
                .first()
                .is_none_or(|r| field(r, "state") != "FINISHED")
            {
                return Err(Error::Indexing);
            }
        }
        let (items, _, token) = self.pages(z, collections::VISIBLE, None)?;
        Ok(Snapshot {
            items,
            zone: z.clone(),
            token: token.ok_or(Error::Stale)?,
        })
    }

    fn pages(
        &mut self,
        z: &Zone,
        kind: &str,
        extra_filter: Option<Value>,
    ) -> Result<PageSet, Error> {
        let mut order = Vec::new();
        let mut rank = 0usize;
        let mut marker = None::<String>;
        let mut seen = HashSet::new();
        let mut items = BTreeMap::new();
        let mut token = None;
        loop {
            let mut query = json!({"zoneID":z.id,"resultsLimit":200,"query":{
                "recordType":kind,
                "filterBy":[{"fieldName":"direction","fieldValue":{"type":"STRING","value":"ASCENDING"},"comparator":"EQUALS"},
                            {"fieldName":"startRank","fieldValue":{"type":"INT64","value":rank},"comparator":"EQUALS"}]}});
            if let Some(f) = &extra_filter {
                query["query"]["filterBy"]
                    .as_array_mut()
                    .ok_or(Error::Invalid)?
                    .push(f.clone());
            }
            if let Some(m) = marker.take() {
                query["continuationMarker"] = json!(m)
            }
            let reply = self.post(z.database, "records/query", query)?;
            verify_zone(&reply, z)?;
            if let Some(t) = reply.get("syncToken") {
                let current = text(t)?;
                if token.as_deref().is_some_and(|earlier| earlier != current) {
                    return Err(Error::Stale);
                }
                token = Some(current.to_string())
            }
            let mut masters = BTreeMap::new();
            let mut assets = Vec::new();
            let old = rank;
            for row in records(&reply)? {
                verify_zone(row, z)?;
                let key = text(&row["recordName"])?;
                match text(&row["recordType"])? {
                    "CPLAsset" => {
                        rank += 1;
                        if !flag(&row["deleted"])? {
                            assets.push(row)
                        }
                    }
                    "CPLMaster" => {
                        if masters.insert(key, row).is_some() {
                            return Err(Error::Conflict);
                        }
                    }
                    _ => return Err(Error::Invalid),
                }
            }
            let mut missing = BTreeSet::new();
            for a in &assets {
                let id = master_id(a)?;
                if !masters.contains_key(id) {
                    missing.insert(id.to_string());
                }
            }
            let extra = self.lookup(z, &missing, "CPLMaster")?;
            for a in assets {
                let id = master_id(a)?;
                let item = pair(
                    a,
                    masters
                        .get(id)
                        .copied()
                        .or_else(|| extra.get(id))
                        .ok_or(Error::Missing)?,
                )?;
                if let Some(prev) = items.get(&item.id) {
                    if prev != &item {
                        return Err(Error::Conflict);
                    }
                } else {
                    order.push(item.id.clone());
                    items.insert(item.id.clone(), item);
                }
            }
            if let Some(m) = reply
                .get("continuationMarker")
                .filter(|m| !m.is_null() && *m != "")
            {
                let m = text(m)?.to_string();
                if !seen.insert(m.clone()) {
                    return Err(Error::Cursor);
                }
                marker = Some(m);
            } else if rank == old {
                break;
            }
        }
        Ok((items, order, token))
    }

    /// Exercise a conditional edit only against the pinned loopback test service.
    /// After an uncertain response the caller must rescan before making another edit.
    pub fn test_favorite(&mut self, snapshot: &mut Snapshot, name: &str) -> Result<(), Error> {
        let z = &snapshot.zone;
        if self.ca.is_none()
            || z.database != "private"
            || !std::sync::Arc::ptr_eq(&z.scope, &self.scope)
        {
            return Err(Error::Denied);
        }
        let asset = snapshot.items.get(name).ok_or(Error::Missing)?;
        if asset.hidden || asset.deleted || asset.favorite {
            return Err(Error::Conflict);
        }
        let current = self.lookup(z, &BTreeSet::from([name.to_owned()]), "CPLAsset")?;
        let row = &current[name];
        let tag = text(&row["recordChangeTag"])?;
        for key in ["isFavorite", "isHidden", "isDeleted", "isExpunged"] {
            if flag(field(row, key))? {
                return Err(Error::Conflict);
            }
        }
        if flag(&row["deleted"])? {
            return Err(Error::Conflict);
        }
        let change = json!({"recordType":"CPLAsset","recordName":name,"recordChangeTag":tag,
                            "fields":{"isFavorite":{"value":1,"type":"INT64"}}});
        let reply = self.post(
            z.database,
            "records/modify",
            json!({"zoneID":z.id,"atomic":true,
            "operations":[{"operationType":"update","record":change}]}),
        )?;
        verify_zone(&reply, z)?;
        let [ack] = records(&reply)? else {
            return Err(Error::Conflict);
        };
        verify_zone(ack, z)?;
        if ack["zoneID"] != z.id
            || ack["recordName"] != name
            || ack["recordType"] != "CPLAsset"
            || text(&ack["recordChangeTag"])? == tag
            || !flag(field(ack, "isFavorite"))?
        {
            return Err(Error::Conflict);
        }
        let mut next = Snapshot {
            zone: z.clone(),
            items: snapshot.items.clone(),
            token: snapshot.token.clone(),
        };
        self.refresh(&mut next)?;
        if !next
            .items
            .get(name)
            .is_some_and(|a| a.favorite && !a.hidden && !a.deleted)
        {
            return Err(Error::Conflict);
        }
        *snapshot = next;
        Ok(())
    }

    /// Keep a private working copy until the final token is validated.
    pub fn refresh(&mut self, snapshot: &mut Snapshot) -> Result<(), Error> {
        let z = &snapshot.zone;
        if !std::sync::Arc::ptr_eq(&z.scope, &self.scope) {
            return Err(Error::Scope);
        }
        let mut token = snapshot.token.clone();
        let mut seen = HashSet::from([token.clone()]);
        let mut items = snapshot.items.clone();
        loop {
            let reply=self.post(z.database,"changes/zone",json!({"zones":[{"zoneID":z.id,"syncToken":token,"reverse":false,
                "desiredRecordTypes":["CPLAsset"],"desiredKeys":["isExpunged"]}],"resultsLimit":200}))?;
            let [answer] = reply["zones"].as_array().ok_or(Error::Invalid)?.as_slice() else {
                return Err(Error::Scope);
            };
            verify_zone(answer, z)?;
            if answer["zoneID"] != z.id {
                return Err(Error::Scope);
            }
            token = text(&answer["syncToken"])?.into();
            let more = answer["moreComing"].as_bool().ok_or(Error::Invalid)?;
            if !seen.insert(token.clone())
                && (more
                    || token != snapshot.token
                    || !records(answer)?.is_empty()
                    || seen.len() != 1)
            {
                return Err(Error::Cursor);
            }
            let mut ids = BTreeSet::new();
            for row in records(answer)? {
                verify_zone(row, z)?;
                let id = text(&row["recordName"])?;
                if flag(&row["deleted"])? || flag(field(row, "isExpunged"))? {
                    items.remove(id);
                    ids.remove(id);
                } else if row["recordType"] == "CPLAsset" {
                    ids.insert(id.to_string());
                } else {
                    return Err(Error::Invalid);
                }
            }
            let changes = self.lookup(z, &ids, "CPLAsset")?;
            let mut names = BTreeSet::new();
            for (id, a) in &changes {
                if a.is_null() || flag(field(a, "isExpunged"))? || flag(&a["deleted"])? {
                    items.remove(id);
                } else {
                    names.insert(master_id(a)?.to_string());
                }
            }
            let masters = self.lookup(z, &names, "CPLMaster")?;
            for (id, a) in changes {
                if !a.is_null() && !flag(field(&a, "isExpunged"))? && !flag(&a["deleted"])? {
                    items.insert(
                        id,
                        pair(&a, masters.get(master_id(&a)?).ok_or(Error::Missing)?)?,
                    );
                }
            }
            if !more {
                break;
            }
        }
        self.client.check()?;
        snapshot.items = items;
        snapshot.token = token;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Session;
    struct Fixture;
    impl Store for Fixture {
        fn load(&mut self, owner: &str) -> Result<Session, Error> {
            Ok(Session {
                owner: owner.into(),
                origin: "https://localhost:9000".into(),
                address: None,
                token: "synthetic-session-only".into(),
                expires: u64::MAX,
            })
        }
        fn clear(&mut self, _: &str) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn reusing_a_profile_name_does_not_authorize_an_old_snapshot() {
        let open = || {
            Cloud::open(
                Fixture,
                "same",
                Some("unused.pem".into()),
                Cancellation::default(),
            )
            .unwrap()
        };
        let mut first = open();
        let mut second = open();
        let zone = Zone {
            scope: first.scope.clone(),
            database: "private",
            id: json!({"zoneName":"z"}),
        };
        first.logout().unwrap();
        assert!(matches!(first.snapshot(&zone, true), Err(Error::Expired)));
        assert!(matches!(second.snapshot(&zone, true), Err(Error::Scope)));
        let mut snapshot = Snapshot {
            zone,
            items: BTreeMap::new(),
            token: "opaque".into(),
        };
        assert_eq!(second.refresh(&mut snapshot), Err(Error::Scope));
        assert_eq!(snapshot.token, "opaque");
        assert_eq!(second.client.requests, 0);
        assert!(matches!(
            Cloud::open(Fixture, "same", None, Cancellation::default()),
            Err(Error::Denied)
        ));
    }
}

use super::*;
use std::collections::{BTreeMap, HashSet};
mod collections;
mod files;
fn array(v: &V) -> Result<&Vec<V>> {
    v.as_array().ok_or(Failure)
}
fn one(v: &V) -> Result<&V> {
    let rows = array(v)?;
    check(rows.len() == 1)?;
    Ok(&rows[0])
}
fn field<'a>(r: &'a V, k: &str) -> &'a V {
    &r["fields"][k]["value"]
}
fn flag(r: &V, k: &str) -> Result<bool> {
    if r["fields"].get(k).is_none() {
        return Ok(false);
    }
    let n = number(field(r, k))?;
    check(n <= 1)?;
    Ok(n == 1)
}
fn tag(r: &V) -> Result<&str> {
    let v = text(&r["recordChangeTag"])?;
    check(v.len() <= 256)?;
    Ok(v)
}
fn valid(row: &V, z: &V) -> Result<()> {
    check(row["serverErrorCode"].is_null() && (row.get("zoneID").is_none() || row["zoneID"] == *z))
}
fn identities<'a>(v: &'a V, out: &mut HashSet<&'a str>) -> Result<()> {
    if let Some(identity) = v.get("userIdentity") {
        out.insert(id(text(&identity["userRecordName"])?)?);
    }
    if let Some(a) = v.as_array() {
        for x in a {
            identities(x, out)?
        }
    }
    if let Some(a) = v.as_object() {
        for x in a.values() {
            identities(x, out)?
        }
    }
    Ok(())
}
const DB: &str = "/database/1/com.apple.photos.cloud/production";
impl Direct<'_> {
    pub(super) fn libraries(&mut self) -> Result<()> {
        let mut names = HashSet::new();
        let mut zones = vec![];
        for database in ["private", "shared"] {
            let (_, reply) = self.call(
                "libraries",
                &self.cloud.clone(),
                &format!("{DB}/{database}/zones/list?dsid={}", self.owner),
                "POST",
                json!({}),
                &[200],
            )?;
            check(
                reply["serverErrorCode"].is_null() && reply["moreComing"].as_bool() != Some(true),
            )?;
            for zone in array(&reply["zones"])? {
                check(zone["serverErrorCode"].is_null())?;
                if zone["deleted"] == true {
                    continue;
                }
                check(zone["deleted"].is_null() || zone["deleted"] == false)?;
                let raw = &zone["zoneID"];
                let name = id(text(&raw["zoneName"])?)?;
                if database == "shared" {
                    id(text(&raw["ownerRecordName"])?)?;
                }
                check(names.insert(name.to_owned()) && names.len() <= 256)?;
                zones.push(json!({"name":name,"database":database}));
            }
        }
        self.result["libraries"] = json!(zones);
        Ok(())
    }
    pub(super) fn quota(&mut self, opts: &[String]) -> Result<()> {
        self.read_quota(SETUP, opts)
    }
    pub(super) fn read_quota(&mut self, endpoint: &str, opts: &[String]) -> Result<()> {
        let (_, v) = self.call(
            "quota",
            endpoint,
            &format!("/storageUsageInfo?dsid={}", self.owner),
            "POST",
            V::Null,
            &[200],
        )?;
        let q = &v["storageUsageInfo"];
        let total = number(&q["totalStorageInBytes"])?;
        let used = number(&q["usedStorageInBytes"])?;
        check(used <= total && total <= i64::MAX as u64)?;
        let mut amounts = Vec::new();
        if let Some(a) = v["familyStorageUsageInfo"].get("familyMembers") {
            check(array(a)?.len() <= 64)?;
            for row in array(a)? {
                let n = number(&row["usageInBytes"])?;
                check(n <= total)?;
                amounts.push(n)
            }
        }
        if !opts.is_empty() {
            check(opts.len() == 3 && opts[0] == "--shared" && opts[1].starts_with("SharedSync-"))?;
            let z = json!({"zoneName":id(&opts[1])?,"ownerRecordName":id(&opts[2])?,"zoneType":"REGULAR_CUSTOM_ZONE"});
            let (_, page) = self.call(
                "participants",
                &self.cloud.clone(),
                &format!("{DB}/shared/records/lookup?dsid={}", self.owner),
                "POST",
                json!({"zoneID":z,"records":[{"recordName":"cloudkit.zoneshare"}]}),
                &[200],
            )?;
            let share = one(&page["records"])?;
            valid(share, &z)?;
            check(
                share["zoneID"] == z
                    && share["recordName"] == "cloudkit.zoneshare"
                    && share["deleted"] != true,
            )?;
            let mut users = HashSet::new();
            identities(share, &mut users)?;
            check((1..=256).contains(&users.len()))?;
            self.result["participantCount"] = json!(users.len());
        }
        self.result["total"] = json!(total);
        self.result["used"] = json!(used);
        let mut categories = BTreeMap::new();
        if let Some(media) = v.get("storageUsageByMedia") {
            check(array(media)?.len() <= 128)?;
            for item in array(media)? {
                let key = id(text(&item["mediaKey"])?)?;
                let bytes = number(&item["usageInBytes"])?;
                check(bytes <= total && categories.insert(key, bytes).is_none())?;
            }
        }
        // Never expose arbitrary provider labels, account names or media keys.
        self.result["categoryBytes"] = json!(categories.values().collect::<Vec<_>>());
        let quota = &v["quotaStatus"];
        check(quota.is_null() || quota.is_object())?;
        for (src, dst) in [("almost-full", "almostFull"), ("overQuota", "overQuota")] {
            self.result[dst] = json!(match quota.get(src) {
                None => false,
                Some(value) => value.as_bool().ok_or(Failure)?,
            });
        }
        self.result["free"] = json!(total - used);
        self.result["full"] = json!(used == total);
        self.result["familyBytes"] = json!(amounts);
        Ok(())
    }
    pub(super) fn media(
        &mut self,
        op: &str,
        opts: &[String],
        ask: &mut dyn FnMut(&str) -> Option<String>,
    ) -> Result<()> {
        let (zone, args) = opts.split_first().ok_or(Failure)?;
        let mut z = json!({"zoneName":id(zone)?,"zoneType":"REGULAR_CUSTOM_ZONE"});
        // Shared policy is strictly read-only remotely. Resolve the owner afresh
        // before opening a receipt or issuing any record request.
        let args = if let [flag, owner, rest @ ..] = args {
            if flag == "--shared-owner" {
                check(
                    zone.starts_with("SharedSync-")
                        && matches!(
                            op,
                            "download"
                                | "plan-adopt"
                                | "apply-adopt"
                                | "plan-cleanup"
                                | "quarantine"
                                | "restore-local"
                                | "baseline"
                        ),
                )?;
                z["ownerRecordName"] = json!(id(owner)?);
                let (_, page) = self.call(
                    "libraries",
                    &self.cloud.clone(),
                    &format!("{DB}/shared/zones/list?dsid={}", self.owner),
                    "POST",
                    json!({}),
                    &[200],
                )?;
                check(
                    page["serverErrorCode"].is_null()
                        && (page["moreComing"].is_null() || page["moreComing"] == false),
                )?;
                let mut found = false;
                for item in array(&page["zones"])? {
                    check(item["serverErrorCode"].is_null())?;
                    if item["zoneID"]["zoneName"] == zone.as_str() {
                        check(
                            !found
                                && item["zoneID"] == z
                                && (item["deleted"].is_null() || item["deleted"] == false),
                        )?;
                        found = true;
                    }
                }
                check(found)?;
                rest
            } else {
                args
            }
        } else {
            args
        };
        let key = hash(json!([self.binding, self.owner, self.cloud, z]).to_string());
        let mut lib = Library {
            session: self,
            z,
            key,
            samples: BTreeMap::new(),
            first_cursor: None,
            diagnostic: match op {
                "albums" | "album-check" => Some("albums"),
                "people" | "people-check" => Some("people"),
                _ => None,
            },
        };
        if let Some(name) = args.first() {
            id(name)?;
        }
        match (op, args) {
            ("create-folder", [job]) | ("create-album", [job]) => {
                let label = lib.session.prompt(ask, "Title")?;
                lib.create_collection(job, None, op == "create-folder", label.trim())
            }
            ("reconcile-album", [job, parent]) => {
                let label = lib.session.prompt(ask, "Title")?;
                let since = lib.session.prompt(ask, "Change token")?;
                lib.reconcile_album(job, parent, label.trim(), &since)
            }
            ("create-album", [job, parent]) => {
                let label = lib.session.prompt(ask, "Title")?;
                lib.create_collection(job, Some(parent), false, label.trim())
            }
            ("add-member", [album, asset]) => lib.add_member(album, id(asset)?),
            ("add-member", [album, assets @ ..]) if (2..=64).contains(&assets.len()) => {
                let mut unique = HashSet::new();
                for asset in assets {
                    check(id(asset)? != album && unique.insert(asset))?;
                    id(&format!("{asset}-IN-{album}"))?;
                }
                // Validate the entire input before writing. A retry rereads
                // every relation, including ones from an interrupted batch.
                lib.session.result["completed"] = json!(0);
                for (i, asset) in assets.iter().enumerate() {
                    lib.add_member(album, asset)?;
                    lib.session.result["completed"] = json!(i + 1);
                }
                Ok(())
            }
            ("albums" | "album-check" | "people" | "people-check", []) => {
                if matches!(op, "album-check" | "people-check") {
                    lib.session.libraries()?;
                    let listed = lib
                        .session
                        .result
                        .as_object_mut()
                        .ok_or(Failure)?
                        .remove("libraries")
                        .ok_or(Failure)?;
                    let zones = array(&listed)?;
                    check(
                        zones
                            .iter()
                            .any(|z| z["database"] == "private" && z["name"] == zone.as_str()),
                    )?;
                    let private = zones.iter().filter(|z| z["database"] == "private").count();
                    lib.session.result["zones"] =
                        json!({"private":private,"shared":zones.len()-private});
                }
                lib.collection_pages(true, false, false)?;
                if op == "album-check" {
                    lib.smart("ALL")?;
                    let raw = lib
                        .session
                        .result
                        .as_object_mut()
                        .ok_or(Failure)?
                        .remove("items")
                        .ok_or(Failure)?;
                    let visible = array(&raw)?
                        .iter()
                        .map(text)
                        .collect::<Result<HashSet<_>>>()?;
                    let mut counts = json!({});
                    let mut sample = None;
                    for (album, members) in
                        lib.session.result["albums"].as_object().ok_or(Failure)?
                    {
                        let members = array(members)?;
                        let mut indexed = 0usize;
                        for item in members {
                            let name = text(item)?;
                            if visible.contains(name) {
                                indexed += 1;
                            } else if sample.is_none() {
                                sample = Some(name.to_owned());
                            }
                        }
                        counts[album] =
                            json!({"indexed":indexed,"outsideIndex":members.len()-indexed});
                    }
                    if let Some(name) = sample {
                        lib.outside_index(&name)?;
                    }
                    lib.session.result["visibility"] = counts;
                }
                let fields = if !matches!(op, "people" | "people-check") {
                    &["persons", "people", "memories"][..]
                } else {
                    &["albums", "collections"][..]
                };
                let report = lib.session.result.as_object_mut().ok_or(Failure)?;
                for key in fields {
                    report.remove(*key);
                }
                lib.session.pending = false;
                lib.session.stage(match op {
                    "album-check" => "albums",
                    "people-check" => "people",
                    _ => op,
                });
                Ok(())
            }
            ("live-check", []) => {
                lib.session.libraries()?;
                check(
                    array(&lib.session.result["libraries"])?
                        .iter()
                        .any(|z| z["name"] == zone.as_str() && z["database"] == "private"),
                )?;
                let snapshot = lib.probe()?;
                lib.seeks()?;
                // This diagnostic must never consume the application's change token.
                lib.key = hash(format!("live-check/{}", lib.key));
                if lib.session.state["cursors"][&lib.key].is_null() {
                    lib.session.state["cursors"][&lib.key] =
                        json!(lib.first_cursor.take().ok_or(Failure)?);
                }
                lib.pages(true)?;
                // Count links per album, even when multiple queries returned the same asset.
                let visible = array(&snapshot)?
                    .iter()
                    .map(text)
                    .collect::<Result<HashSet<_>>>()?;
                let collections = lib.session.result["collections"]
                    .as_object()
                    .ok_or(Failure)?;
                let album_count = collections
                    .values()
                    .filter(|z| z["folder"] == false)
                    .count();
                let folders = collections.values().filter(|z| z["folder"] == true).count();
                let mut links = 0usize;
                let mut indexed = 0usize;
                for members in lib.session.result["albums"]
                    .as_object()
                    .ok_or(Failure)?
                    .values()
                {
                    for item in array(members)? {
                        links += 1;
                        indexed += usize::from(visible.contains(text(item)?));
                    }
                }
                lib.session.result["albumSummary"] =
                    json!({"folders":folders,"members":links,"indexed":indexed});
                let result = lib.session.result.as_object_mut().ok_or(Failure)?;
                for key in ["albums", "collections", "persons", "people", "memories"] {
                    result.remove(key);
                }
                lib.session.result["albumCount"] = json!(album_count);
                lib.pages(false)?;
                lib.session.stage("live-check");
                Ok(())
            }
            ("contract", []) => lib.probe().map(drop),
            ("contract" | "upload", items)
                if items.len() > 3 && items.len() <= 192 && items.len().is_multiple_of(3) =>
            {
                let mut unique = HashSet::new();
                for item in items.chunks_exact(3) {
                    check(unique.insert(&item[0]))?;
                    files::Source::open(lib.session, &item[0], &item[1], &item[2])?;
                }
                if op == "contract" {
                    lib.probe()?;
                }
                lib.session.result["completed"] = json!(0);
                for (i, item) in items.chunks_exact(3).enumerate() {
                    lib.upload(&item[0], &item[1], &item[2], None)?;
                    lib.session.result["completed"] = json!(i + 1);
                }
                Ok(())
            }
            ("contract", [job, file, digest]) => {
                lib.probe()?;
                lib.upload(job, file, digest, None)
            }
            ("catalog", []) => lib.collection_pages(true, false, false),
            ("catalog", [opt]) if opt == "--labels" => lib.collection_pages(true, true, false),
            ("catalog-changes", []) => lib.collection_pages(true, false, true),
            ("smart", [kind]) => lib.smart(kind),
            ("face", [person, crop, digest]) => lib.face(person, id(crop)?, digest, None),
            ("face-file", [person, crop, digest, name]) => {
                lib.face(person, id(crop)?, digest, Some(name))
            }
            ("delta", []) => lib.pages(false),
            ("plan-restore" | "plan-hide" | "plan-unhide" | "plan-trash", [name]) => {
                lib.update(op, name, "")
            }
            (
                "favorite" | "restore-asset" | "hide-asset" | "unhide-asset" | "trash-asset",
                [name, proof],
            ) => lib.update(op, name, proof),
            ("rename-album", [name, version]) => {
                let label = lib.session.prompt(ask, "Album name")?;
                lib.rename(name, version, label.trim())
            }
            #[cfg(target_os = "linux")]
            (
                "baseline" | "plan-retention" | "apply-retention" | "plan-cleanup" | "quarantine"
                | "plan-list" | "apply-list" | "plan-adopt" | "apply-adopt" | "restore-local",
                [asset, master, name, rest @ ..],
            ) => lib.safety(op, asset, id(master)?, name, rest),
            ("check-retention", [asset, master, name, cutoff]) => {
                let cutoff = cutoff.parse::<u64>().map_err(|_| Failure)?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Failure)?;
                check(cutoff > 0 && u128::from(cutoff) <= now.as_millis())?;
                lib.check_copy(asset, id(master)?, name, Some(cutoff))
            }
            ("check-cleanup", [asset, master, name]) => {
                lib.check_copy(asset, id(master)?, name, None)
            }
            ("verify-write" | "verify-capture", [group, name, digest]) => {
                lib.audit(group, Some((name, digest)), op == "verify-capture")
            }
            ("observe-location", [group]) => lib.observe_location(group),
            ("observe-cleanup", [group]) => lib.audit(group, None, false),
            ("recover-upload", [group, master, asset]) => {
                lib.recover(group, id(master)?, id(asset)?)
            }
            ("verify-live", [master, asset, still, movie]) => {
                lib.verify_registration(master, id(asset)?, still, Some(movie))
            }
            ("upload", [group, name, digest]) => lib.upload(group, name, digest, None),
            ("upload-live", [group, name, digest, slot, file, checksum]) => {
                lib.upload(group, name, digest, Some((slot, file, checksum)))
            }
            ("original", [record, digest]) => lib.original(record, digest, false),
            ("original", [record, digest, flag]) if flag == "--ranges" => {
                lib.original(record, digest, true)
            }
            ("download", [record, name, digest]) => lib.download(record, name, digest, None),
            ("download", [record, name, digest, opt, motion]) if opt == "--motion" => {
                lib.download(record, name, digest, Some(motion))
            }
            _ => Err(Failure),
        }
    }
}
struct Library<'a, 'b> {
    session: &'a mut Direct<'b>,
    z: V,
    key: String,
    first_cursor: Option<String>,
    diagnostic: Option<&'static str>,
    samples: BTreeMap<&'static str, (String, u64)>,
}
impl Library<'_, '_> {
    fn post(&mut self, path: &str, data: V) -> Result<V> {
        let s = &mut self.session;
        let db = if self.z.get("ownerRecordName").is_some() {
            check(matches!(path, "changes/zone" | "records/lookup"))?;
            "shared"
        } else {
            "private"
        };
        let (_, v) = s.call(
            path,
            &s.cloud.clone(),
            &format!("{DB}/{db}/{path}?dsid={}", s.owner),
            "POST",
            data,
            &[200],
        )?;
        check(v["serverErrorCode"].is_null())?;
        Ok(v)
    }
    // A diagnostic sample must never convert denied or incomplete reads into absence.
    fn outside_index(&mut self, name: &str) -> Result<()> {
        let v = self.post(
            "records/lookup",
            json!({"zoneID":self.z,"records":[{"recordName":name}]}),
        )?;
        let r = one(&v["records"])?;
        check(r["recordName"] == name && (r.get("zoneID").is_none() || r["zoneID"] == self.z))?;
        let state = if r["serverErrorCode"] == "NOT_FOUND" {
            check(r.get("fields").is_none() && r.get("recordType").is_none())?;
            "missing"
        } else {
            valid(r, &self.z)?;
            check(r["recordType"] == "CPLAsset" && r["zoneID"] == self.z)?;
            if r["deleted"] == true || flag(r, "isDeleted")? || flag(r, "isExpunged")? {
                "deleted"
            } else {
                id(text(&field(r, "masterRef")["recordName"])?)?;
                "present"
            }
        };
        self.session.result["outsideIndexSample"] = json!(state);
        Ok(())
    }
    fn lookup(&mut self, names: &[&str]) -> Result<Vec<V>> {
        let req: Vec<_> = names.iter().map(|n| json!({"recordName":n})).collect();
        let v = self.post("records/lookup", json!({"zoneID":self.z,"records":req}))?;
        let rows = array(&v["records"])?;
        check(rows.len() == names.len())?;
        names
            .iter()
            .map(|n| {
                let r = rows.iter().find(|r| r["recordName"] == *n).ok_or(Failure)?;
                valid(r, &self.z)?;
                check(r["deleted"] != true)?;
                Ok(r.clone())
            })
            .collect()
    }
    fn pages(&mut self, catalog: bool) -> Result<()> {
        self.collection_pages(catalog, false, false)
    }
    fn collection_pages(&mut self, catalog: bool, labels: bool, incremental: bool) -> Result<()> {
        let mut req = if catalog {
            json!({"desiredRecordTypes":["CPLAlbum","CPLContainerRelation","CPLPerson","CPLFaceCrop","CPLMemory"],"desiredKeys":["albumNameEnc","isDeleted","containerId","itemId","position","personRef","mergeTargetRef","albumType","parentId","manualSortOrder","createDate","isFavorite","isRejected","isUserCreated","assetList","graphData"]})
        } else {
            json!({"desiredRecordTypes":["CPLAsset"],"desiredKeys":["isExpunged"]})
        };
        if catalog && self.diagnostic.is_some() {
            req["desiredRecordTypes"]
                .as_array_mut()
                .ok_or(Failure)?
                .extend(["CPLAsset", "CPLMaster"].map(V::from));
            req["desiredKeys"]
                .as_array_mut()
                .ok_or(Failure)?
                .extend(["masterRef", "assetDate"].map(V::from));
        }
        if labels {
            req["desiredKeys"]
                .as_array_mut()
                .ok_or(Failure)?
                .extend(["personFullNameEnc", "displayName", "title", "subtitle"].map(V::from));
        }
        let mut changed = std::collections::BTreeSet::new();
        req["zoneID"] = self.z.clone();
        req["reverse"] = json!(false);
        let mut seen = HashSet::new();
        let cursor = if catalog { "albumCursors" } else { "cursors" };
        if !catalog || incremental {
            if let Some(token) = self.session.state[cursor].get(&self.key) {
                seen.insert(text(token)?.to_owned());
                req["syncToken"] = token.clone()
            } else if incremental {
                return Err(Failure);
            }
        }
        let mut rows = BTreeMap::new();
        let mut reset = false;
        for _ in 0..64 {
            let v = self.post("changes/zone", json!({"zones":[req],"resultsLimit":200}))?;
            let p = one(&v["zones"])?;
            check(p["zoneID"] == self.z)?;
            if (!catalog || incremental)
                && p["serverErrorCode"] == "CHANGE_TOKEN_EXPIRED"
                && !reset
                && req.get("syncToken").is_some()
            {
                reset = true;
                changed.clear();
                rows.clear();
                seen.clear();
                req.as_object_mut().ok_or(Failure)?.remove("syncToken");
                continue;
            }
            valid(p, &self.z)?;
            let items = array(&p["records"])?;
            check(items.len() <= 200)?;
            let more = p["moreComing"].as_bool().ok_or(Failure)?;
            let next = text(&p["syncToken"])?;
            check(
                next.len() <= 4096
                    && (seen.insert(next.into())
                        || !more && items.is_empty() && req["syncToken"] == next),
            )?;
            req["syncToken"] = json!(next);
            for r in items {
                valid(r, &self.z)?;
                let key = id(text(&r["recordName"])?)?.to_owned();
                let deleted = r["deleted"] == true;
                check(deleted || array(&req["desiredRecordTypes"])?.contains(&r["recordType"]))?;
                if catalog {
                    changed.insert(key.clone());
                    if deleted || flag(r, "isDeleted")? {
                        rows.remove(&key);
                    } else {
                        rows.insert(key, r.clone());
                    }
                } else {
                    rows.insert(key, json!(deleted || flag(r, "isExpunged")?));
                }
            }
            if !more {
                if catalog {
                    if incremental && !reset {
                        self.session.stage("catalog-changes");
                        self.session.result["changed"] = json!(changed);
                    } else {
                        if let Some(kind) = self.diagnostic {
                            let mut types = BTreeMap::<String, usize>::new();
                            for row in rows.values() {
                                let t = text(&row["recordType"])?;
                                *types.entry(format!("records.{t}")).or_default() += 1;
                                if !matches!(
                                    (kind, t),
                                    (_, "CPLAsset")
                                        | ("albums", "CPLAlbum" | "CPLContainerRelation")
                                        | ("people", "CPLPerson" | "CPLFaceCrop" | "CPLMemory")
                                ) {
                                    continue;
                                }
                                *types.entry(t.into()).or_default() += 1;
                                for key in [
                                    "masterRef",
                                    "assetDate",
                                    "albumType",
                                    "containerId",
                                    "itemId",
                                    "position",
                                    "personRef",
                                    "mergeTargetRef",
                                    "parentId",
                                    "manualSortOrder",
                                    "assetList",
                                    "graphData",
                                ] {
                                    let form = match field(row, key) {
                                        V::String(_) => "string",
                                        V::Object(_) => "object",
                                        V::Number(_) => "number",
                                        V::Array(_) => "array",
                                        V::Bool(_) => "boolean",
                                        V::Null => continue,
                                    };
                                    *types.entry(format!("{t}.{key}.{form}")).or_default() += 1;
                                    let declared = match row["fields"][key]["type"].as_str() {
                                        Some(
                                            v @ ("REFERENCE" | "STRING" | "BYTES" | "INT64"
                                            | "DOUBLE" | "TIMESTAMP" | "ASSETID"),
                                        ) => v,
                                        None => "unspecified",
                                        _ => "other",
                                    };
                                    *types
                                        .entry(format!("{t}.{key}.wire.{declared}"))
                                        .or_default() += 1;
                                    if let Some(target) = field(row, key)["recordName"].as_str() {
                                        let ty = rows
                                            .get(target)
                                            .and_then(|r| r["recordType"].as_str())
                                            .unwrap_or("unresolved");
                                        *types
                                            .entry(format!("{t}.{key}.target.{ty}"))
                                            .or_default() += 1;
                                    }
                                }
                            }
                            self.session.result["fieldTypes"] = json!(types);
                        }
                        self.details(&rows, labels)?;
                        self.catalog(rows)?;
                    }
                    self.session.result["reset"] = json!(reset);
                    self.session.state[cursor][&self.key] = json!(next);
                    self.session.pending = true;
                    return Ok(());
                }
                let mut changes = json!({});
                let mut names = vec![];
                for (n, removed) in &rows {
                    changes[n] = V::Null;
                    if removed == false {
                        names.push(n.as_str())
                    }
                }
                for batch in names.chunks(100) {
                    for r in self.lookup(batch)? {
                        check(r["recordType"] == "CPLAsset")?;
                        if !flag(&r, "isExpunged")? {
                            changes[text(&r["recordName"])?] = json!({"tag":tag(&r)?,"favorite":flag(&r,"isFavorite")?,"trash":flag(&r,"isDeleted")?,"hidden":flag(&r,"isHidden")?})
                        }
                    }
                }
                self.session.state["cursors"][&self.key] = json!(next);
                self.session.pending = true;
                self.session.result["changes"] = changes;
                self.session.result["reset"] = json!(reset);
                self.session.stage("delta");
                return Ok(());
            }
        }
        Err(Failure)
    }
    fn catalog(&mut self, rows: BTreeMap<String, V>) -> Result<()> {
        let mut albums = json!({});
        let mut people = json!({});
        for (name, row) in &rows {
            if row["recordType"] == "CPLAlbum" && field(row, "albumType") == 0 {
                albums[name] = json!([])
            }
            if row["recordType"] == "CPLPerson" && field(row, "mergeTargetRef").is_null() {
                people[name] = json!([])
            }
        }
        let mut membership = BTreeMap::new();
        for (name, row) in &rows {
            match row["recordType"].as_str() {
                Some("CPLContainerRelation") => {
                    let album = id(text(field(row, "containerId"))?)?;
                    let item = id(text(field(row, "itemId"))?)?;
                    let rank = if row["fields"].get("position").is_none() {
                        0
                    } else {
                        field(row, "position").as_i64().ok_or(Failure)?
                    };
                    if albums.get(album).is_some() {
                        membership
                            .entry((album, item))
                            .and_modify(|p: &mut i64| *p = (*p).min(rank))
                            .or_insert(rank);
                    }
                }
                Some("CPLFaceCrop") => {
                    let Some(mut person) = field(row, "personRef")["recordName"].as_str() else {
                        continue;
                    };
                    let mut seen = HashSet::new();
                    while let Some(parent) = rows.get(person) {
                        check(
                            seen.len() < 64
                                && seen.insert(person)
                                && parent["recordType"] == "CPLPerson",
                        )?;
                        let target = field(parent, "mergeTargetRef");
                        if target.is_null() {
                            people[person]
                                .as_array_mut()
                                .ok_or(Failure)?
                                .push(json!(name));
                            break;
                        }
                        person = id(text(&target["recordName"])?)?;
                    }
                }
                _ => {}
            }
        }
        let mut ordered: Vec<_> = membership
            .into_iter()
            .map(|((album, item), rank)| (album, rank, item))
            .collect();
        ordered.sort_unstable();
        for (album, _, item) in ordered {
            albums[album]
                .as_array_mut()
                .ok_or(Failure)?
                .push(json!(item));
        }
        self.session.stage("catalog");
        self.session.result["albums"] = albums;
        self.session.result["people"] = people;
        Ok(())
    }
    fn modify(&mut self, name: &str, version: &str, kind: &str, key: &str, value: V) -> Result<V> {
        let record = json!({"recordName":name,"recordChangeTag":version,"recordType":kind,"fields":{(key):{"value":value}}});
        let v=self.post("records/modify",json!({"zoneID":self.z,"atomic":true,"operations":[{"operationType":"update","record":record}]}))?;
        let r = one(&v["records"])?;
        valid(r, &self.z)?;
        check(
            r["recordName"] == name
                && r["recordType"] == kind
                && tag(r)? != version
                && r["deleted"] != true,
        )?;
        check(r["fields"].get(key).is_none() || field(r, key) == &value)?;
        Ok(r.clone())
    }
    fn rename(&mut self, name: &str, version: &str, label: &str) -> Result<()> {
        check(self.z["zoneName"] == "PrimarySync" && (1..=256).contains(&label.len()))?;
        let r = &self.lookup(&[name])?[0];
        let encoded = json!(B64.encode(label));
        check(
            r["recordType"] == "CPLAlbum" && field(r, "albumType") == 0 && !flag(r, "isDeleted")?,
        )?;
        if field(r, "albumNameEnc") != &encoded {
            check(tag(r)? == version)?;
            let ack = self.modify(name, version, "CPLAlbum", "albumNameEnc", encoded.clone())?;
            let saved = &self.lookup(&[name])?[0];
            check(tag(saved)? == tag(&ack)? && field(saved, "albumNameEnc") == &encoded)?;
        }
        self.session.stage("rename");
        Ok(())
    }
    fn update(&mut self, op: &str, name: &str, proof: &str) -> Result<()> {
        let r = &self.lookup(&[name])?[0];
        let marker = hash(json!([self.key, name, proof]).to_string());
        if self.session.state["unverified"][&marker] == true {
            self.session.stage("write-uncertain");
            return Err(Failure);
        }
        check(r["recordType"] == "CPLAsset" && !flag(r, "isExpunged")?)?;
        let version = tag(r)?;
        let action = op.trim_start_matches("plan-").trim_end_matches("-asset");
        let (key, value, property) = if action == "favorite" {
            check(
                proof == version
                    && !flag(r, "isDeleted")?
                    && !flag(r, "isHidden")?
                    && !flag(r, "isFavorite")?,
            )?;
            ("isFavorite", 1, "favorite")
        } else {
            check(
                field(r, "isDeleted") == i32::from(action == "restore")
                    && field(r, "isExpunged") == 0
                    && field(r, "isHidden") == i32::from(action == "unhide"),
            )?;
            let confirmation = hash(json!([action, self.key, name, version]).to_string());
            if op.starts_with("plan-") {
                self.session.stage("plan");
                self.session.result["confirmation"] = json!(confirmation);
                return Ok(());
            }
            check(confirmation == proof)?;
            match action {
                "hide" | "unhide" => ("isHidden", i32::from(action == "hide"), "hidden"),
                "trash" | "restore" => ("isDeleted", i32::from(action == "trash"), "trash"),
                _ => return Err(Failure),
            }
        };
        if self.session.state["cursors"].get(&self.key).is_none() {
            self.pages(false)?;
        }
        let ack = self.modify(name, version, "CPLAsset", key, json!(value))?;
        if action != "favorite" || ack.get("zoneID").is_none() || ack["fields"].get(key).is_none() {
            // Persist the uncertainty before readback, including interrupted lookups.
            self.session.state["unverified"][&marker] = json!(true);
            self.session.save()?;
            let saved = &self.lookup(&[name])?[0];
            if field(saved, key).is_null() {
                self.session.stage("write-uncertain");
                return Err(Failure);
            }
            if tag(saved)? == version && field(saved, key) == field(r, key) {
                // No change is visible. A new conditional attempt still requires the original version.
                self.session.state["unverified"]
                    .as_object_mut()
                    .ok_or(Failure)?
                    .remove(&marker);
                self.session.save()?;
                self.session.stage("records/lookup");
                return Err(Failure);
            }
            check(
                saved["zoneID"] == self.z
                    && saved["recordType"] == "CPLAsset"
                    && tag(saved)? == tag(&ack)?
                    && field(saved, key) == value
                    && !flag(saved, "isExpunged")?
                    && flag(saved, "isHidden")? == (action == "hide")
                    && flag(saved, "isDeleted")? == (action == "trash"),
            )?;
            self.session.state["unverified"]
                .as_object_mut()
                .ok_or(Failure)?
                .remove(&marker);
        }
        self.pages(false)?;
        let change = &self.session.result["changes"][name];
        check(
            change["tag"] == tag(&ack)?
                && change[property] == (value == 1)
                && change["hidden"] == (action == "hide")
                && change["trash"] == (action == "trash"),
        )
    }
}

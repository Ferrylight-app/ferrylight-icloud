use super::*;
use std::collections::{BTreeMap, HashSet};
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
    pub(super) fn quota(&mut self, opts: &[String]) -> Result<()> {
        let (_, v) = self.call(
            "quota",
            SETUP,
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
        let z = json!({"zoneName":id(zone)?,"zoneType":"REGULAR_CUSTOM_ZONE"});
        let key = hash(json!([self.binding, self.owner, self.cloud, z]).to_string());
        let mut lib = Library {
            session: self,
            z,
            key,
        };
        if let Some(name) = args.first() {
            id(name)?;
        }
        match (op, args) {
            ("catalog", []) => lib.pages(true),
            ("delta", []) => lib.pages(false),
            ("plan-restore", [name]) => lib.update(op, name, ""),
            ("favorite" | "restore-asset", [name, proof]) => lib.update(op, name, proof),
            ("rename-album", [name, version]) => {
                let label = lib.session.prompt(ask, "Album name")?;
                lib.rename(name, version, label.trim())
            }
            ("upload", [group, name, digest]) => lib.upload(group, name, digest),
            ("original", [record, digest]) => lib.original(record, digest),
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
}
impl Library<'_, '_> {
    fn post(&mut self, path: &str, data: V) -> Result<V> {
        let s = &mut self.session;
        let (_, v) = s.call(
            path,
            &s.cloud.clone(),
            &format!("{DB}/private/{path}?dsid={}", s.owner),
            "POST",
            data,
            &[200],
        )?;
        check(v["serverErrorCode"].is_null())?;
        Ok(v)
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
        let mut req = if catalog {
            json!({"desiredRecordTypes":["CPLAlbum","CPLContainerRelation","CPLPerson","CPLFaceCrop"],"desiredKeys":["albumNameEnc","isDeleted","containerId","itemId","personRef","mergeTargetRef","albumType"]})
        } else {
            json!({"desiredRecordTypes":["CPLAsset"],"desiredKeys":["isExpunged"]})
        };
        req["zoneID"] = self.z.clone();
        req["reverse"] = json!(false);
        let mut seen = HashSet::new();
        if !catalog {
            if let Some(token) = self.session.state["cursors"].get(&self.key) {
                seen.insert(text(token)?.to_owned());
                req["syncToken"] = token.clone()
            }
        }
        let mut rows = BTreeMap::new();
        let mut reset = false;
        for _ in 0..64 {
            let v = self.post("changes/zone", json!({"zones":[req],"resultsLimit":200}))?;
            let p = one(&v["zones"])?;
            check(p["zoneID"] == self.z)?;
            if !catalog
                && p["serverErrorCode"] == "CHANGE_TOKEN_EXPIRED"
                && !reset
                && req.get("syncToken").is_some()
            {
                reset = true;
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
                    return self.catalog(rows);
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
        for (name, row) in &rows {
            if row["recordType"] == "CPLContainerRelation" {
                if let Some(a) = albums[text(field(row, "containerId"))?].as_array_mut() {
                    a.push(json!(id(text(field(row, "itemId"))?)?))
                }
            }
            if row["recordType"] == "CPLFaceCrop" {
                if let Some(a) =
                    people[text(&field(row, "personRef")["recordName"])?].as_array_mut()
                {
                    a.push(json!(name))
                }
            }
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
        check(r["recordType"] == "CPLAsset" && !flag(r, "isExpunged")? && !flag(r, "isHidden")?)?;
        let version = tag(r)?;
        let (key, value, property) = if op == "favorite" {
            check(proof == version && !flag(r, "isDeleted")? && !flag(r, "isFavorite")?)?;
            ("isFavorite", 1, "favorite")
        } else {
            check(
                field(r, "isDeleted") == 1
                    && field(r, "isExpunged") == 0
                    && field(r, "isHidden") == 0,
            )?;
            let confirmation = hash(json!(["restore", self.key, name, version]).to_string());
            if op == "plan-restore" {
                self.session.stage("plan");
                self.session.result["confirmation"] = json!(confirmation);
                return Ok(());
            }
            check(confirmation == proof)?;
            ("isDeleted", 0, "trash")
        };
        if self.session.state["cursors"].get(&self.key).is_none() {
            self.pages(false)?;
        }
        let ack = self.modify(name, version, "CPLAsset", key, json!(value))?;
        if ack.get("zoneID").is_none() || ack["fields"].get(key).is_none() {
            let saved = &self.lookup(&[name])?[0];
            check(
                saved["zoneID"] == self.z
                    && saved["recordType"] == "CPLAsset"
                    && tag(saved)? == tag(&ack)?
                    && field(saved, key) == value
                    && !flag(saved, "isExpunged")?
                    && !flag(saved, "isHidden")?,
            )?;
        }
        self.pages(false)?;
        let change = &self.session.result["changes"][name];
        check(
            change["tag"] == tag(&ack)?
                && change[property] == (value == 1)
                && change["hidden"] == false
                && change["trash"] == false,
        )
    }
}

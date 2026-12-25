use super::*;

fn label(row: &V, key: &str) -> Result<V> {
    let Some(s) = field(row, key).as_str() else {
        return Ok(V::Null);
    };
    check(s.len() <= 4096)?;
    let value = String::from_utf8(B64.decode(s).map_err(|_| Failure)?).map_err(|_| Failure)?;
    check(!value.chars().any(char::is_control) && !value.contains("://"))?;
    Ok(json!(value))
}

fn references(row: &V, key: &str) -> Result<Vec<String>> {
    let Some(s) = field(row, key).as_str() else {
        return Ok(Vec::new());
    };
    let raw = B64.decode(s).map_err(|_| Failure)?;
    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    for token in raw.split(|b| !b.is_ascii_hexdigit() && *b != b'-') {
        if token.len() == 36
            && token
                .iter()
                .enumerate()
                .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) == (*c == b'-'))
            && seen.insert(token)
        {
            check(ids.len() < 1000)?;
            ids.push(std::str::from_utf8(token).map_err(|_| Failure)?.to_owned());
        }
    }
    Ok(ids)
}

fn parent(row: &V) -> Result<Option<&str>> {
    match field(row, "parentId").as_str() {
        None | Some("----Root-Folder----" | "----Project-Root-Folder----") => Ok(None),
        Some(s) => Ok(Some(id(s)?)),
    }
}

impl Library<'_, '_> {
    pub(super) fn details(&mut self, rows: &BTreeMap<String, V>, labels: bool) -> Result<()> {
        let mut albums = json!({});
        let mut persons = json!({});
        let mut memories = json!({});
        for (name, row) in rows {
            match row["recordType"].as_str() {
                Some("CPLAlbum")
                    if !matches!(
                        name.as_str(),
                        "----Root-Folder----" | "----Project-Root-Folder----"
                    ) =>
                {
                    let mut ancestor = parent(row)?;
                    let mut seen = HashSet::new();
                    while let Some(p) = ancestor {
                        check(seen.len() < 64 && seen.insert(p))?;
                        let r = rows.get(p).ok_or(Failure)?;
                        check(r["recordType"] == "CPLAlbum" && field(r, "albumType") == 3)?;
                        ancestor = parent(r)?;
                    }
                    albums[name] = json!({"folder":field(row,"albumType")==3,"parent":parent(row)?,
                        "position":field(row,"position").as_i64().unwrap_or(0),"tag":tag(row)?});
                    if labels {
                        albums[name]["title"] = label(row, "albumNameEnc")?;
                    }
                }
                Some("CPLPerson") if field(row, "mergeTargetRef").is_null() => {
                    persons[name] =
                        json!({"order":field(row,"manualSortOrder").as_i64().unwrap_or(0)});
                    if labels {
                        let key = if field(row, "personFullNameEnc").is_null() {
                            "displayName"
                        } else {
                            "personFullNameEnc"
                        };
                        persons[name]["name"] = label(row, key)?;
                    }
                }
                Some("CPLMemory") => {
                    memories[name] = json!({"created":field(row,"createDate").as_i64().unwrap_or(0),
                        "favorite":flag(row,"isFavorite")?,"rejected":flag(row,"isRejected")?,
                        "userCreated":flag(row,"isUserCreated")?,"assets":references(row,"assetList")?,
                        "persons":references(row,"graphData")?});
                    if labels {
                        for key in ["title", "subtitle"] {
                            memories[name][key] = label(row, key)?;
                        }
                    }
                }
                _ => {}
            }
        }
        self.session.result["collections"] = albums;
        self.session.result["persons"] = persons;
        self.session.result["memories"] = memories;
        Ok(())
    }

    pub(super) fn smart(&mut self, kind: &str) -> Result<()> {
        self.walk(kind, false)
    }
    pub(super) fn walk(&mut self, kind: &str, probe: bool) -> Result<()> {
        let query = match kind {
            "ALL" => "CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted",
            "DELETED" => "CPLAssetAndMasterDeletedByExpungedDate",
            "HIDDEN" => "CPLAssetAndMasterHiddenByAssetDate",
            "BURST" => "CPLBurstStackAssetAndMasterByAssetDate",
            "TIMELAPSE" | "VIDEO" | "SLOMO" | "FAVORITE" | "PANORAMA" | "SCREENSHOT" | "LIVE" => {
                "CPLAssetAndMasterInSmartAlbumByAssetDate"
            }
            _ => return Err(Failure),
        };
        let mut items = Vec::new();
        let mut pages = 0usize;
        let (mut video, mut live, mut heic, mut missing) = (0usize, 0usize, 0usize, 0usize);
        let mut seen = HashSet::new();
        for _ in 0..64 {
            let eq = |name: &str, t: &str, v: V| json!({"fieldName":name,"comparator":"EQUALS","fieldValue":{"type":t,"value":v}});
            let mut filters = vec![
                eq("startRank", "INT64", json!(items.len())),
                eq("direction", "STRING", json!("ASCENDING")),
            ];
            if query.contains("SmartAlbum") {
                filters.push(eq("smartAlbum", "STRING", json!(kind)));
            }
            let page=self.post("records/query",json!({"zoneID":self.z,"query":{"recordType":query,"filterBy":filters},
                "desiredKeys":["masterRef","isExpunged","isHidden","isDeleted","assetDate","filenameEnc","resOriginalFingerprint","resOriginalRes","resOriginalVidComplRes"],"resultsLimit":200}))?;
            let records = array(&page["records"])?;
            check(records.len() <= 200)?;
            if probe && !records.is_empty() {
                validate_snapshot(&page, records)?;
                if items.is_empty() && kind == "ALL" {
                    let token = text(&page["syncToken"])?;
                    check(token.len() <= 4096)?;
                    self.first_cursor = Some(token.into());
                }
                pages += 1;
                let linked: Vec<_> = records
                    .iter()
                    .filter(|r| r["recordType"] == "CPLAsset")
                    .filter_map(|r| field(r, "masterRef")["recordName"].as_str())
                    .collect();
                for r in records.iter().filter(|r| r["recordType"] == "CPLMaster") {
                    let master = id(text(&r["recordName"])?)?;
                    let count = linked.iter().filter(|v| **v == master).count();
                    if count == 0 {
                        continue;
                    }
                    let name = String::from_utf8(
                        B64.decode(text(field(r, "filenameEnc"))?)
                            .map_err(|_| Failure)?,
                    )
                    .map_err(|_| Failure)?;
                    let kind = match name.to_ascii_lowercase().rsplit('.').next() {
                        Some("heic") => Some("heic"),
                        Some("mp4" | "mov" | "m4v") => Some("video"),
                        _ => None,
                    };
                    let motion = field(r, "resOriginalVidComplRes");
                    if kind == Some("video") {
                        video += count;
                    }
                    if kind == Some("heic") {
                        heic += count;
                    }
                    if !motion.is_null() {
                        live += count;
                    }
                    if field(r, "resOriginalFingerprint")
                        .as_str()
                        .is_none_or(str::is_empty)
                    {
                        missing += count;
                    }
                    for (label, res) in [
                        (kind, field(r, "resOriginalRes")),
                        ((!motion.is_null()).then_some("live"), motion),
                    ] {
                        if let Some(label) = label {
                            let size = number(&res["size"])?;
                            self.samples
                                .entry(label)
                                .or_insert_with(|| (master.into(), size));
                        }
                    }
                }
            }
            if records.is_empty() {
                if probe && self.session.trace.is_none() {
                    // A diagnostic counts occurrences. Operational queries and contract
                    // validation still reject ambiguous identity.
                    self.session.result["indexSummary"] = json!({"pages":pages,"duplicateIds":items.len()-seen.len(),"images":items.len().checked_sub(video).ok_or(Failure)?,
                        "videos":video,"live":live,"heic":heic,"missingFingerprint":missing});
                }
                self.session.stage("smart");
                self.session.result["items"] = json!(items);
                return Ok(());
            }
            let start = items.len();
            for r in records {
                valid(r, &self.z)?;
                check(r["deleted"] != true)?;
                if r["recordType"] == "CPLMaster" {
                    continue;
                }
                let n = id(text(&r["recordName"])?)?.to_owned();
                check(
                    r["recordType"] == "CPLAsset"
                        && !flag(r, "isExpunged")?
                        && (seen.insert(n.clone()) || probe && self.session.trace.is_none())
                        && (!flag(r, "isDeleted")? || kind == "DELETED")
                        && (!flag(r, "isHidden")? || kind == "HIDDEN"),
                )?;
                items.push(n)
            }
            check(start < items.len())?;
        }
        Err(Failure)
    }
}

impl Library<'_, '_> {
    fn create_record(&mut self, record: V) -> Result<String> {
        let v = self.post(
            "records/modify",
            json!({"zoneID":self.z,"atomic":true,
            "operations":[{"operationType":"create","record":record}]}),
        )?;
        let row = one(&v["records"])?;
        valid(row, &self.z)?;
        check(row["recordType"] == record["recordType"] && row["deleted"] != true)?;
        Ok(id(text(&row["recordName"])?)?.to_owned())
    }
    /// Reconcile an earlier create from a private cursor. Never retry a write
    /// on missing, stale or ambiguous evidence.
    pub(super) fn reconcile_album(
        &mut self,
        job: &str,
        parent: &str,
        title: &str,
        since: &str,
    ) -> Result<()> {
        check(
            self.z["zoneName"] == "PrimarySync"
                && job.len() >= 16
                && (1..=256).contains(&title.len())
                && since.len() <= 4096,
        )?;
        let key = hash(json!([self.key, job]).to_string());
        let fingerprint = hash(json!([parent, false, title]).to_string());
        if let Some(saved) = self.session.state["creates"].get(&key) {
            check(saved["fingerprint"] == fingerprint)?;
        }
        let folder = &self.lookup(&[id(parent)?])?[0];
        check(
            folder["zoneID"] == self.z
                && folder["recordType"] == "CPLAlbum"
                && field(folder, "albumType") == 3
                && !flag(folder, "isDeleted")?
                && !flag(folder, "isExpunged")?,
        )?;
        let mut seen = HashSet::from([since.to_owned()]);
        let mut cursor = since.to_owned();
        let mut candidates = HashSet::new();
        let encoded = B64.encode(title);
        let matches = |r: &V| -> Result<bool> {
            Ok(r["deleted"] != true
                && r["recordType"] == "CPLAlbum"
                && field(r, "albumType") == 0
                && field(r, "parentId") == parent
                && field(r, "albumNameEnc") == &encoded
                && !flag(r, "isDeleted")?
                && !flag(r, "isExpunged")?)
        };
        for _ in 0..64 {
            let v=self.post("changes/zone",json!({"zones":[{"zoneID":self.z,"syncToken":cursor,"reverse":false,
              "desiredRecordTypes":["CPLAlbum"],"desiredKeys":["albumType","albumNameEnc","parentId","isDeleted","isExpunged"]}],"resultsLimit":200}))?;
            let page = one(&v["zones"])?;
            valid(page, &self.z)?;
            check(page["zoneID"] == self.z)?;
            let records = array(&page["records"])?;
            check(records.len() <= 200)?;
            for row in records {
                valid(row, &self.z)?;
                let name = id(text(&row["recordName"])?)?.to_owned();
                if matches(row)? {
                    candidates.insert(name);
                } else {
                    candidates.remove(&name);
                }
            }
            cursor = text(&page["syncToken"])?.to_owned();
            check(cursor.len() <= 4096)?;
            if page["moreComing"] == false {
                check(candidates.len() == 1)?;
                let name = candidates.into_iter().next().ok_or(Failure)?;
                let current = &self.lookup(&[&name])?[0];
                check(current["zoneID"] == self.z && matches(current)?)?;
                let prior = &self.session.state["creates"][&key]["id"];
                check(prior.is_null() || prior == &name)?;
                self.session.state["creates"][&key] = json!({"fingerprint":fingerprint,"id":name});
                self.session.save()?;
                self.session.stage("collection");
                self.session.result["id"] = json!(name);
                return Ok(());
            }
            check(page["moreComing"] == true && seen.insert(cursor.clone()))?;
        }
        Err(Failure)
    }
    pub(super) fn create_collection(
        &mut self,
        job: &str,
        parent: Option<&str>,
        folder: bool,
        title: &str,
    ) -> Result<()> {
        check(
            self.z["zoneName"] == "PrimarySync"
                && (1..=256).contains(&title.len())
                && job.len() >= 16,
        )?;
        let key = hash(json!([self.key, job]).to_string());
        let fingerprint = hash(json!([parent, folder, title]).to_string());
        let encoded = B64.encode(title);
        let kind = if folder { 3 } else { 0 };
        if let Some(p) = parent {
            let container = &self.lookup(&[id(p)?])?[0];
            check(
                container["recordType"] == "CPLAlbum"
                    && field(container, "albumType") == 3
                    && !flag(container, "isDeleted")?,
            )?;
        }
        let name = if self.session.state["creates"].get(&key).is_some() {
            self.session.stage("create-uncertain");
            let row = &self.session.state["creates"][&key];
            check(row["fingerprint"] == fingerprint)?;
            id(text(&row["id"])?)?.to_string()
        } else {
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Failure)?
                .as_millis() as u64;
            let mut fields = json!({"albumType":{"value":kind},"albumNameEnc":{"value":encoded},
                "position":{"value":time},"isDeleted":{"value":0},"isExpunged":{"value":0},
                "sortAscending":{"value":1},"sortType":{"value":1}});
            if let Some(p) = parent {
                fields["parentId"] = json!({"value":p})
            }
            self.session.state["creates"][&key] = json!({"fingerprint":fingerprint});
            self.session.save()?;
            let created = self.create_record(json!({"recordType":"CPLAlbum","fields":fields}))?;
            self.session.state["creates"][&key]["id"] = json!(created);
            self.session.save()?;
            created
        };
        let row = &self.lookup(&[&name])?[0];
        check(
            row["zoneID"] == self.z
                && row["recordType"] == "CPLAlbum"
                && field(row, "albumType") == kind
                && field(row, "albumNameEnc") == &encoded
                && field(row, "parentId").as_str() == parent
                && !flag(row, "isDeleted")?
                && !flag(row, "isExpunged")?,
        )?;
        self.session.stage("collection");
        self.session.result["id"] = json!(name);
        Ok(())
    }

    pub(super) fn add_member(&mut self, album: &str, item: &str) -> Result<()> {
        check(self.z["zoneName"] == "PrimarySync" && album != item)?;
        let pair = self.lookup(&[album, item])?;
        check(
            pair[0]["recordType"] == "CPLAlbum"
                && field(&pair[0], "albumType") == 0
                && pair[1]["recordType"] == "CPLAsset"
                && !flag(&pair[1], "isHidden")?,
        )?;
        for r in &pair {
            check(!flag(r, "isDeleted")? && !flag(r, "isExpunged")?)?;
        }
        let key = format!("{item}-IN-{album}");
        id(&key)?;
        let found = self.post(
            "records/lookup",
            json!({"zoneID":self.z,"records":[{"recordName":key}]}),
        )?;
        let link = one(&found["records"])?;
        check(
            link["recordName"] == key && (link.get("zoneID").is_none() || link["zoneID"] == self.z),
        )?;
        if link["serverErrorCode"] == "NOT_FOUND" {
            let eq = |name: &str, t: &str, v: V| json!({"fieldName":name,"comparator":"EQUALS","fieldValue":{"type":t,"value":v}});
            let page=self.post("records/query",json!({"zoneID":self.z,"resultsLimit":3,
                "query":{"recordType":"CPLContainerRelationLiveByPosition","filterBy":[
                    eq("startRank","INT64",json!(9007199254740991i64)),eq("endRank","INT64",json!(0)),
                    eq("parentId","STRING",json!(album)),eq("direction","STRING",json!("DESCENDING"))]}}))?;
            let mut last = 0i64;
            for r in array(&page["records"])? {
                valid(r, &self.z)?;
                check(
                    r["recordType"] == "CPLContainerRelation" && field(r, "containerId") == album,
                )?;
                last = last.max(field(r, "position").as_i64().ok_or(Failure)?);
            }
            let position = last.checked_add(1024).ok_or(Failure)?;
            let created=self.create_record(json!({"recordType":"CPLContainerRelation","recordName":key,
                "fields":{"position":{"value":position},"itemId":{"value":item},"containerId":{"value":album}}}))?;
            check(created == key)?;
        } else {
            valid(link, &self.z)?;
        }
        let saved = &self.lookup(&[&key])?[0];
        check(
            saved["zoneID"] == self.z
                && saved["recordType"] == "CPLContainerRelation"
                && field(saved, "itemId") == item
                && field(saved, "containerId") == album
                && !flag(saved, "isDeleted")?,
        )?;
        self.session.stage("membership");
        Ok(())
    }
}

// Validate the joined first page before trusting a later resource lookup.
fn validate_snapshot(page: &V, records: &[V]) -> Result<()> {
    check(!text(&page["syncToken"])?.trim().is_empty())?;
    let mut masters = HashSet::new();
    for r in records.iter().filter(|r| r["recordType"] == "CPLMaster") {
        let name = text(field(r, "filenameEnc"))?;
        check(
            name.len() <= 4096
                && !String::from_utf8(B64.decode(name).map_err(|_| Failure)?)
                    .map_err(|_| Failure)?
                    .trim()
                    .is_empty()
                && number(&field(r, "resOriginalRes")["size"])? > 0
                && masters.insert(id(text(&r["recordName"])?)?),
        )?;
    }
    let mut found = false;
    for r in records.iter().filter(|r| r["recordType"] == "CPLAsset") {
        found = true;
        check(
            number(field(r, "assetDate"))? > 0
                && masters.contains(text(&field(r, "masterRef")["recordName"])?),
        )?;
    }
    check(found)
}

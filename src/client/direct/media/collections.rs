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
                "desiredKeys":["masterRef","isExpunged","isHidden","isDeleted"],"resultsLimit":200}))?;
            let records = array(&page["records"])?;
            check(records.len() <= 200)?;
            if records.is_empty() {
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
                        && seen.insert(n.clone())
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

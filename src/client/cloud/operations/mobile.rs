use super::*;
impl<S: Store> Probe<'_, S> {
    // Loopback report transport. No server strings, cursors or identifiers in the summary.
    pub(super) fn inventory(&mut self, write: bool) -> Result<Value, Error> {
        let changes = self.call("changes/zone", json!({"phase":"inventory"}))?;
        let cursor = text(&changes["syncToken"])?;
        if changes["moreComing"] != false {
            return Err(Error::Stale);
        }
        let mut assets = BTreeSet::new();
        let mut albums = Vec::new();
        let mut ids = BTreeSet::new();
        let (mut masters, mut dates, mut links, mut relations, mut folders) = (0, 0, 0, 0, 0);
        for row in records(&changes)? {
            verify_zone(row, &self.zone)?;
            let id = text(&row["recordName"])?;
            if !ids.insert(id) {
                return Err(Error::Conflict);
            }
            let fields = &row["fields"];
            match text(&row["recordType"])? {
                "CPLMaster" => masters += 1,
                "CPLAsset" => {
                    assets.insert(id.to_owned());
                    if fields["assetDate"]["value"].is_i64() {
                        dates += 1;
                    }
                    if fields.get("masterRef").is_some() {
                        text(&fields["masterRef"]["value"]["recordName"])?;
                        links += 1;
                    }
                }
                "CPLAlbum" => {
                    let kind = fields["albumType"]["value"]
                        .as_u64()
                        .ok_or(Error::Invalid)?;
                    if kind == 3 {
                        folders += 1;
                    } else {
                        albums.push(json!({"type":kind,"parent":fields.get("parentId").is_some()}));
                    }
                }
                "CPLContainerRelation" => relations += 1,
                _ => return Err(Error::Invalid),
            }
        }
        let mut index = BTreeSet::new();
        let mut pages = 0;
        let mut count = 0;
        let mut images = 0;
        let mut missing_fingerprints = 0;
        let mut videos = 0;
        let mut live = 0;
        let mut heic = 0;
        for phase in if write {
            &["visible", "hidden", "deleted"][..]
        } else {
            &["visible"][..]
        } {
            let mut marker = String::new();
            let mut markers = BTreeSet::new();
            loop {
                if pages >= 64 || !markers.insert(marker.clone()) {
                    return Err(Error::Limit);
                }
                let data = self.call(
                    "records/query",
                    json!({"phase":"inventory","scope":phase,"marker":marker}),
                )?;
                if text(&data["syncToken"])? != cursor {
                    return Err(Error::Stale);
                }
                pages += 1;
                let rows = records(&data)?;
                if rows.len() > 200 {
                    return Err(Error::Limit);
                }
                for item in rows {
                    verify_zone(item, &self.zone)?;
                    if item["recordType"] != "CPLAsset" {
                        return Err(Error::Invalid);
                    }
                    index.insert(text(&item["recordName"])?.to_owned());
                    count += 1;
                    match text(&item["fields"]["kind"])? {
                        "image" => images += 1,
                        "video" => videos += 1,
                        _ => return Err(Error::Invalid),
                    }
                    live += usize::from(item["fields"]["live"].as_bool().ok_or(Error::Invalid)?);
                    heic += usize::from(item["fields"]["heic"].as_bool().ok_or(Error::Invalid)?);
                    if item["fields"].get("fingerprint").is_none() {
                        missing_fingerprints += 1;
                    }
                    if !item["fields"]["date"].is_i64()
                        || item["fields"]["size"].as_u64().is_none_or(|v| v == 0)
                    {
                        return Err(Error::Invalid);
                    }
                }
                let Some(next) = data.get("continuationMarker") else {
                    break;
                };
                marker = text(next)?.to_owned();
            }
        }
        let delta = self.call(
            "changes/zone",
            json!({"phase":"checkpoint","syncToken":cursor}),
        )?;
        if delta["moreComing"] != false
            || !records(&delta)?.is_empty()
            || text(&delta["syncToken"])? != cursor
        {
            return Err(Error::Stale);
        }
        Ok(
            json!({"masters":masters,"assets":assets.len(),"dated":dates,"linked":links,
            "albums":albums,"relations":relations,"folders":folders,"outside":assets.difference(&index).count(),
            "pages":pages,"indexed":count,"duplicates":count-index.len(),"images":images,"videos":videos,
            "live":live,"heic":heic,"missingFingerprint":missing_fingerprints}),
        )
    }

    pub(super) fn upload_events(&mut self, bytes: &[u8], capture: i64) -> Result<Value, Error> {
        let digest = hash(bytes);
        let first = self.call(
            "changes/zone",
            json!({"phase":"publication","digest":digest}),
        )?;
        let [item] = records(&first)? else {
            return Err(Error::Missing);
        };
        verify_zone(item, &self.zone)?;
        let id = text(&item["recordName"])?;
        let token = text(&first["syncToken"])?;
        let f = &item["fields"];
        if first["moreComing"] != false
            || item["recordType"] != "CPLAsset"
            || f["digest"] != digest
            || f["size"] != bytes.len()
            || f["capture"] != capture
            || f["location"] != true
            || f["kind"] != "image"
        {
            return Err(Error::Integrity);
        }
        let reply = self.call("changes/zone", json!({"phase":"removal","syncToken":token}))?;
        let [deleted] = records(&reply)? else {
            return Err(Error::Missing);
        };
        verify_zone(deleted, &self.zone)?;
        if reply["moreComing"] != false
            || deleted["recordName"] != id
            || deleted["deleted"] != true
            || text(&reply["syncToken"])? == token
        {
            return Err(Error::Stale);
        }
        Ok(
            json!({"capture":capture,"size":bytes.len(),"digest":digest,"location":true,"kind":"image","deleted":true}),
        )
    }
}

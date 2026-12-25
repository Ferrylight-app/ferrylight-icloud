use super::*;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
fn signed(v: &V) -> Result<(&str, &str)> {
    let url = text(v)?.strip_prefix("https://").ok_or(Failure)?;
    let (host, _) = url.split_once('/').ok_or(Failure)?;
    let (name, suffix) = host.split_once('.').ok_or(Failure)?;
    check(
        !name.is_empty()
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && matches!(suffix, "icloud.com" | "icloud-content.com"),
    )?;
    Ok((host, &url[host.len()..]))
}
fn filename(name: &str) -> Result<()> {
    check(
        !name.starts_with('.')
            && (1..=181).contains(&name.len())
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c)),
    )
}
fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    o
}

pub(super) struct Source<'a> {
    group: &'a str,
    name: &'a str,
    digest: &'a str,
    file: File,
    size: u64,
    millis: u64,
}
impl<'a> Source<'a> {
    pub(super) fn open(
        s: &mut Direct<'_>,
        group: &'a str,
        name: &'a str,
        digest: &'a str,
    ) -> Result<Self> {
        check(
            group.len() == 36
                && group.bytes().enumerate().all(|(i, c)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        c == b'-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                }),
        )?;
        filename(name)?;
        let mut f = match s.host.upload_root() {
            Some(root) => {
                check(root.is_absolute() && root.canonicalize()? == root)?;
                options().open(root.join(name))?
            }
            None => options().open(name)?,
        };
        let m = f.metadata()?;
        let size = m.len();
        check(m.is_file() && m.nlink() == 1 && (8..=(1 << 34)).contains(&size))?;
        let mut head = [0; 8];
        f.read_exact(&mut head)?;
        match name.to_ascii_lowercase().rsplit('.').next() {
            Some("jpg" | "jpeg") => {
                let mut end = [0; 2];
                f.seek(std::io::SeekFrom::End(-2))?;
                f.read_exact(&mut end)?;
                check(head.starts_with(&[255, 216]) && end == [255, 217])?
            }
            Some("heic") => {
                let mut brand = [0; 4];
                f.read_exact(&mut brand)?;
                check(
                    &head[4..8] == b"ftyp"
                        && matches!(&brand, b"heic" | b"heix" | b"hevc" | b"hevx"),
                )?;
            }
            Some("mov" | "mp4") => check(&head[4..8] == b"ftyp")?,
            _ => return Err(Failure),
        }
        let millis = m
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Failure)?
            .as_millis() as u64;

        let mut input = Self {
            group,
            name,
            digest,
            file: f,
            size,
            millis,
        };
        input.verify(s)?;
        Ok(input)
    }
    fn verify(&mut self, s: &mut Direct<'_>) -> Result<()> {
        let file = &mut self.file;
        let size = self.size;
        let digest = self.digest;
        file.rewind()?;
        let mut h = Sha256::new();
        let mut buffer = [0; 65536];
        let mut left = size;
        while left > 0 {
            s.active()?;
            let n = file.read(&mut buffer)?;
            check(n > 0 && n as u64 <= left)?;
            h.update(&buffer[..n]);
            left -= n as u64;
        }
        check(file.metadata()?.len() == size && crate::hex(&h.finalize()) == digest)?;
        file.rewind()?;
        Ok(())
    }
    fn send(&mut self, s: &mut Direct<'_>, host: &str) -> Result<V> {
        let group = self.group;
        let size = self.size;
        let mut retry = true;
        let r = loop {
            let (_, reservation) = s.call(
                "reserve",
                host,
                &format!("/photosupload/createUploadUrl?dsid={}", s.owner),
                "POST",
                json!({"zoneName":"PrimarySync","assets":{(group):size}}),
                &[200],
            )?;
            let (cdn, path) = signed(&reservation["uploadUrls"][group])?;
            s.stage("transfer");
            s.active()?;
            let req = s
                .request("POST", cdn, path)
                .body(&self.file)
                .map_err(|_| Failure)?;
            let req = s
                .agent
                .configure_request(req)
                .timeout_global(Some(Duration::from_secs(300)))
                .build();
            s.last_status = None;
            let response = s.agent.run(req);
            s.active()?;
            match response {
                Ok(r) => {
                    s.observe(&r)?;
                    check(matches!(r.status().as_u16(), 200 | 201))?;
                    break r;
                }
                Err(ureq::Error::Io(_)) if retry => {
                    retry = false;
                    self.verify(s)?;
                }
                Err(_) => return Err(Failure),
            }
        };
        self.verify(s)?;
        let receipt = &s.parse(r)?["singleFile"];
        check(
            receipt.as_object().is_some_and(|o| !o.is_empty())
                && (receipt.get("size").is_none() || receipt["size"] == size),
        )?;

        Ok(
            json!({"fileName":self.name,"lastModDate":self.millis,"timeZoneOffset":0,"singleFileUploadRequest":receipt}),
        )
    }
}
impl Library<'_, '_> {
    // A caller may nominate a candidate from a delta. Never infer identity
    // from the filename, original size or a successful HTTP status alone.
    pub(super) fn recover(&mut self, group: &str, master: &str, asset: &str) -> Result<()> {
        self.session.stage("commit-uncertain");
        let mut job = self.session.state["imports"][group].clone();
        check(job["pending"] == true && job.get("phase").is_none() && job["scope"] == self.key)?;
        if !job["master"].is_null() || !job["asset"].is_null() {
            check(job["master"] == master && job["asset"] == asset)?;
        }
        self.verify_registration(master, asset, text(&job["digest"])?, job["movie"].as_str())?;
        job["master"] = json!(master);
        job["asset"] = json!(asset);
        job["pending"] = json!(false);
        self.session.state["imports"][group] = job;
        self.session.save()?;
        self.session.stage("reconciled");
        Ok(())
    }
    pub(super) fn verify_registration(
        &mut self,
        master: &str,
        asset: &str,
        still: &str,
        movie: Option<&str>,
    ) -> Result<()> {
        self.verify_remote(master, asset, still, movie, None)
    }
    fn verify_remote(
        &mut self,
        master: &str,
        asset: &str,
        still: &str,
        movie: Option<&str>,
        expected: Option<(&str, &str, bool)>,
    ) -> Result<()> {
        check(
            master != asset
                && (self.z["zoneName"] == "PrimarySync"
                    || (expected.is_some() && self.z.get("ownerRecordName").is_some())),
        )?;
        let rows = self.lookup(&[master, asset])?;
        let zone = self.z.clone();
        let linked = |pair: &[V]| -> Result<()> {
            if let Some((original, version, deleted)) = expected {
                check(
                    tag(&pair[0])? == original
                        && tag(&pair[1])? == version
                        && field(&pair[1], "isDeleted") == i32::from(deleted)
                        && field(&pair[1], "isHidden") == 0
                        && field(&pair[1], "isExpunged") == 0
                        && field(&pair[0], "isDeleted") == 0
                        && field(&pair[0], "isExpunged") == 0
                        && field(&pair[0], "resOriginalVidComplRes").is_null() == movie.is_none(),
                )?;
            }
            check(
                pair[0]["recordType"] == "CPLMaster"
                    && pair[1]["recordType"] == "CPLAsset"
                    && pair.iter().all(|r| r["zoneID"] == zone)
                    && field(&pair[1], "masterRef")["recordName"] == master
                    && flag(&pair[1], "isDeleted")? == expected.is_some_and(|x| x.2)
                    && !flag(&pair[1], "isExpunged")?,
            )
        };
        linked(&rows)?;
        for (key, expected) in [
            ("resOriginalRes", Some(still)),
            ("resOriginalVidComplRes", movie),
        ] {
            let Some(digest) = expected else { continue };
            self.session.stage("verify-original");
            check(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))?;
            let resource = field(&rows[0], key);
            let mut left = number(&resource["size"])?;
            check((1..=1 << 34).contains(&left))?;
            let (host, path) = signed(&resource["downloadURL"])?;
            let req = self
                .session
                .request("GET", host, path)
                .body(())
                .map_err(|_| Failure)?;
            let req = self
                .session
                .agent
                .configure_request(req)
                .timeout_global(Some(Duration::from_secs(300)))
                .build();
            self.session.active()?;
            self.session.last_status = None;
            let mut response = self.session.agent.run(req).map_err(|_| Failure)?;
            self.session.observe(&response)?;
            check(
                response.status().as_u16() == 200
                    && response
                        .headers()
                        .get("content-length")
                        .is_some_and(|x| x == left.to_string().as_str()),
            )?;
            let mut h = Sha256::new();
            let mut buf = [0; 65536];
            let mut input = response.body_mut().as_reader();
            while left > 0 {
                self.session.active()?;
                let count = input.read(&mut buf)?;
                check(count > 0 && count as u64 <= left)?;
                h.update(&buf[..count]);
                left -= count as u64;
            }
            check(crate::hex(&h.finalize()) == digest)?;
        }
        let current = self.lookup(&[master, asset])?;
        linked(&current)?;
        for (a, b) in rows.iter().zip(&current) {
            check(tag(a)? == tag(b)?)?;
        }
        self.session.stage("verified");
        self.session.result["paired"] = json!(movie.is_some());
        Ok(())
    }

    pub(super) fn upload(
        &mut self,
        group: &str,
        name: &str,
        digest: &str,
        movie: Option<(&str, &str, &str)>,
    ) -> Result<()> {
        let s = &mut self.session;
        s.stage("source");
        check(self.z["zoneName"] == "PrimarySync")?;
        let mut still = Source::open(s, group, name, digest)?;
        let size = still.size;
        let mut total = size;
        let mut identity = json!({"name":name,"digest":digest,"scope":self.key});
        let mut clip = None;
        if let Some((slot, file, checksum)) = movie {
            // The pinned client documents only a one-file registration.
            // Keep the two-receipt extension confined to the isolated peer.
            check(
                s.port.is_some()
                    && group != slot
                    && name.ends_with(".jpg")
                    && file == format!("{}.mov", name.strip_suffix(".jpg").ok_or(Failure)?)
                    && checksum != digest,
            )?;
            let companion = Source::open(s, slot, file, checksum)?;
            total += companion.size;
            clip = Some(companion);
            identity["movie"] = json!(checksum);
            identity["slot"] = json!(slot);
        }
        let host = service(&s.upload, &["photosupload", "uploadphotos"])?;
        if let Some(job) = s.state["imports"].get(group) {
            check(
                job["name"] == name
                    && job["digest"] == digest
                    && job["movie"] == identity["movie"]
                    && job["slot"] == identity["slot"]
                    && (job["scope"].is_null() || job["scope"] == self.key),
            )?;
        } else {
            let mut job = identity.clone();
            job["phase"] = json!("transfer");
            job["pending"] = json!(true);
            s.state["imports"][group] = job;
            s.save()?;
        }
        if s.state["imports"][group]["phase"] == "transfer" {
            s.quota(&[])?;
            check(number(&s.result["total"])? - number(&s.result["used"])? >= total)?;
            if movie.is_none() {
                let (_, index) = s.call(
                    "indexing",
                    &s.cloud.clone(),
                    &format!("{DB}/private/records/query?dsid={}", s.owner),
                    "POST",
                    json!({"zoneID":self.z,"query":{"recordType":"CheckIndexingState"}}),
                    &[200],
                )?;
                valid(&index, &self.z)?;
                let record = one(&index["records"])?;
                valid(record, &self.z)?;
                check(record["deleted"] != true && field(record, "state") == "FINISHED")?;
            }
            let mut files = vec![still.send(s, &host)?];
            if let Some(other) = clip.as_mut() {
                files.push(other.send(s, &host)?);
                still.verify(s)?;
            }
            identity["pending"] = json!(true);
            s.state["imports"][group] = identity.clone();
            s.save()?;
            let (status,v)=s.call("commit",&host,&format!("/photosupload/putAsset?dsid={}",s.owner),"POST",json!({"zoneName":"PrimarySync","importGroup":group,"localTimeZoneId":"UTC","files":files}),&[200,201,409])?;
            let row = one(&v)?;
            check(matches!(
                row["response"]
                    .get("status")
                    .map(number)
                    .transpose()?
                    .unwrap_or(status.into()),
                200 | 201 | 409
            ))?;

            let master = id(text(&row["cplMaster"])?)?;
            let asset = id(text(&row["cplAsset"])?)?;
            // Keep the acknowledgement across a restart. No registration
            // retry is safe while CloudKit is indexing the returned IDs.
            if movie.is_some() {
                self.verify_registration(master, asset, digest, movie.map(|p| p.2))?;
            }
            identity["pending"] = json!(movie.is_none());
            identity["duplicate"] = json!(status == 409 || row["response"]["status"] == 409);
            identity["master"] = json!(master);
            identity["asset"] = json!(asset);
            self.session.state["imports"][group] = identity;
            self.session.save()?;
        }
        let job = self.session.state["imports"][group].clone();
        if job["pending"] != false && (movie.is_some() || job["master"].is_null()) {
            self.session.stage("commit-uncertain");
            return Err(Failure);
        }
        if let Some((_, _, checksum)) = movie {
            self.verify_registration(
                text(&job["master"])?,
                text(&job["asset"])?,
                digest,
                Some(checksum),
            )?;
        } else {
            self.verify_registration(text(&job["master"])?, text(&job["asset"])?, digest, None)?;
            if job["pending"] == true {
                self.session.state["imports"][group]["pending"] = json!(false);
                self.session.save()?;
            }
            self.session.result["duplicate"] = json!(job["duplicate"] == true);
        }
        self.session.stage("readback");
        for k in ["master", "asset"] {
            self.session.result[k] = job[k].clone()
        }
        self.session.result["bytes"] = json!(size);
        Ok(())
    }
    // The audit cursor is disjoint from normal sync. Do not retain unrelated
    // asset changes in the CLI output or advance on a failed verification.
    fn audit_delta(&mut self, group: &str) -> Result<V> {
        let key = self.key.clone();
        self.key = hash(format!("audit/{key}/{group}"));
        let result = self.pages(false);
        self.key = key;
        let object = self.session.result.as_object_mut().ok_or(Failure)?;
        let changes = object.remove("changes");
        let reset = object.remove("reset");
        result?;
        self.session.stage("audit");
        check(reset == Some(json!(false)))?;
        changes.ok_or(Failure)
    }
    pub(super) fn observe_location(&mut self, group: &str) -> Result<()> {
        self.session.stage("audit");
        let job = self.session.state["imports"][group].clone();
        check(
            job["pending"] == false
                && job["scope"] == self.key
                && text(&job["name"])?.to_ascii_lowercase().ends_with(".mp4"),
        )?;
        let asset = text(&job["asset"])?;
        let mut baseline = None;
        for poll in 0..=6 {
            if poll > 0 {
                for _ in 0..100 {
                    self.session.active()?;
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            let change = self.audit_delta(group)?;
            if poll > 0 && change.get(asset).is_none() {
                continue;
            }
            if let Some(value) = change.get(asset) {
                check(value["trash"] == false && value["hidden"] == false)?;
            }
            let r = &self.lookup(&[asset])?[0];
            check(
                r["recordType"] == "CPLAsset"
                    && field(r, "masterRef")["recordName"] == job["master"]
                    && !flag(r, "isDeleted")?
                    && !flag(r, "isHidden")?
                    && !flag(r, "isExpunged")?,
            )?;
            let date = number(field(r, "assetDate"))?;
            check(date > 0 && *baseline.get_or_insert(date) == date)?;
            if let Some(value) = change.get(asset) {
                check(value["tag"] == tag(r)?)?;
            }
            if r["fields"]
                .as_object()
                .ok_or(Failure)?
                .iter()
                .any(|(key, v)| key.starts_with("location") && !v["value"].is_null())
            {
                self.session.state["audits"][group] = json!({"asset":asset,"confirmed":true});
                self.session.save()?;
                self.session.result["captureTimeMs"] = json!(date);
                self.session.result["locationPolls"] = json!(poll);
                self.session.result["hasLocation"] = json!(true);
                self.session.stage("location-observed");
                return Ok(());
            }
        }
        self.session.stage("location-pending");
        Err(Failure)
    }
    pub(super) fn audit(
        &mut self,
        group: &str,
        source: Option<(&str, &str)>,
        capture: bool,
    ) -> Result<()> {
        self.session.stage("audit");
        check(self.z["zoneName"] == "PrimarySync")?;
        let cursor = hash(format!("audit/{}/{group}", self.key));
        let job = self.session.state["imports"][group].clone();
        if let Some((name, digest)) = source {
            check(name.to_ascii_lowercase().ends_with(".jpg"))?;
            let mut original = Source::open(self.session, group, name, digest)?;
            let expected = if capture {
                let f = options().open("capture-epoch")?;
                let meta = f.metadata()?;
                check(meta.is_file() && meta.nlink() == 1 && (1..=16).contains(&meta.len()))?;
                let mut marker = String::new();
                f.take(17).read_to_string(&mut marker)?;
                let epoch = marker.trim_end().parse::<u64>().map_err(|_| Failure)?;
                let mut prefix = Zeroizing::new(Vec::new());
                (&mut original.file)
                    .take(1024 * 1024)
                    .read_to_end(&mut prefix)?;
                crate::metadata::fixture_date(&prefix, epoch).ok_or(Failure)?;
                Some(epoch.checked_mul(1000).ok_or(Failure)?)
            } else {
                None
            };
            drop(original);
            if job.is_null() {
                if self.session.state["cursors"][&cursor].is_null() {
                    self.audit_delta(group)?;
                    self.session.save()?;
                }
            } else {
                check(
                    job["name"] == name
                        && job["scope"] == self.key
                        && job["digest"] == digest
                        && job["movie"].is_null()
                        && self.session.state["cursors"][&cursor].is_string(),
                )?;
                // A missing acknowledgement permits reads only. One delta
                // candidate is necessary but never sufficient without a
                // byte-for-byte readback and stable linked record versions.
                if job["pending"] == true && job.get("phase").is_none() && job["master"].is_null() {
                    let changes = self.audit_delta(group)?;
                    let items = changes.as_object().ok_or(Failure)?;
                    check(items.len() == 1)?;
                    let (asset, change) = items.iter().next().ok_or(Failure)?;
                    check(change["trash"] == false && change["hidden"] == false)?;
                    let rows = self.lookup(&[asset])?;
                    let row = &rows[0];
                    check(
                        row["recordType"] == "CPLAsset"
                            && change["tag"] == tag(row)?
                            && !flag(row, "isHidden")?,
                    )?;
                    let master = id(text(&field(row, "masterRef")["recordName"])?)?;
                    return self.recover(group, master, asset);
                }
                // Only a known original creation permits the deliberate
                // duplicate check. A recovered unknown status cannot.
                check(job["pending"] == true || job["duplicate"] == false)?;
            }
            self.upload(group, name, digest, None)?;
            let saved = self.session.state["imports"][group].clone();
            let asset = text(&saved["asset"])?;
            let master = text(&saved["master"])?;
            self.session.stage("audit");
            check(saved["duplicate"] == false)?;
            if self.session.state["audits"][group].is_null() {
                let changes = self.audit_delta(group)?;
                check(changes[asset]["trash"] == false && changes[asset]["hidden"] == false)?;
                let metadata = &self.lookup(&[asset])?[0];
                check(
                    metadata["recordType"] == "CPLAsset"
                        && field(metadata, "masterRef")["recordName"] == master
                        && changes[asset]["tag"] == tag(metadata)?,
                )?;
                let date = number(field(metadata, "assetDate"))?;
                check(date > 0 && expected.is_none_or(|t| t.abs_diff(date) <= 2000))?;
                let located = metadata["fields"]
                    .as_object()
                    .ok_or(Failure)?
                    .keys()
                    .any(|k| k.starts_with("location"));
                let seed = hash(format!("control/{}/{group}", self.key));
                let control = format!(
                    "{}-{}-8{}-a{}-{}",
                    &seed[..8],
                    &seed[8..12],
                    &seed[13..16],
                    &seed[17..20],
                    &seed[20..32]
                );
                check(self.session.state["imports"][&control].is_null())?;
                self.session.state["audits"][group] = json!({"control":control,"asset":asset,"master":master,"date":date,"located":located});
                self.session.save()?;
            }
            let audit = self.session.state["audits"][group].clone();
            check(audit["asset"] == asset && audit["master"] == master)?;
            if let Some(t) = expected {
                check(t.abs_diff(number(&audit["date"])?) <= 2000)?;
                self.session.result["auditJob"] = json!(group);
            }
            self.upload(text(&audit["control"])?, name, digest, None)?;
            self.session.stage("audit");
            let r = &self.session.result;
            check(r["duplicate"] == true && r["asset"] == asset && r["master"] == master)?;
            let metadata = &self.lookup(&[asset])?[0];
            check(
                metadata["recordType"] == "CPLAsset"
                    && field(metadata, "masterRef")["recordName"] == master
                    && number(field(metadata, "assetDate"))? > 0
                    && field(metadata, "assetDate") == &audit["date"]
                    && audit["located"]
                        == metadata["fields"]
                            .as_object()
                            .ok_or(Failure)?
                            .keys()
                            .any(|k| k.starts_with("location")),
            )?;
            self.session.result["captureTimeMs"] = audit["date"].clone();
            self.session.result["hasLocation"] = audit["located"].clone();
            self.session.state["audits"][group]["confirmed"] = json!(true);
            self.session.save()?;
            self.session.stage("duplicate-verified");
        } else {
            let audit = self.session.state["audits"][group].clone();
            let asset = text(&audit["asset"])?;
            check(job["scope"] == self.key && job["asset"] == asset && audit["confirmed"] == true)?;
            let changes = self.audit_delta(group)?;
            let change = changes.get(asset).ok_or(Failure)?;
            check(change.is_null() || change["trash"] == true)?;
            let row = &self.lookup(&[asset])?[0];
            check(
                row["recordType"] == "CPLAsset"
                    && field(row, "masterRef")["recordName"] == job["master"]
                    && (flag(row, "isDeleted")? || flag(row, "isExpunged")?),
            )?;
            self.session.stage("cleanup-observed");
        }
        Ok(())
    }
    pub(super) fn seeks(&mut self) -> Result<()> {
        let mut results = json!({});
        for (kind, (master, size)) in std::mem::take(&mut self.samples) {
            let rows = self.lookup(&[&master])?;
            let row = &rows[0];
            check(
                row["recordType"] == "CPLMaster"
                    && !flag(row, "isDeleted")?
                    && !flag(row, "isExpunged")?,
            )?;
            let res = field(
                row,
                if kind == "live" {
                    "resOriginalVidComplRes"
                } else {
                    "resOriginalRes"
                },
            );
            self.session.stage("seek");
            check(size > 1024 && number(&res["size"])? == size)?;
            let (host, path) = signed(&res["downloadURL"])?;
            let mut r = self.session.send(
                self.session
                    .request("GET", host, path)
                    .header("Range", "bytes=1024-2047"),
                &[],
            )?;
            let end = (size - 1).min(2047);
            check(
                r.status().as_u16() == 206
                    && r.headers().get_all("content-range").iter().count() == 1
                    && r.headers()["content-range"] == format!("bytes 1024-{end}/{size}"),
            )?;
            let mut bytes = Zeroizing::new(Vec::new());
            r.body_mut()
                .as_reader()
                .take(1025)
                .read_to_end(&mut bytes)?;
            check(bytes.len() as u64 == end - 1023)?;
            results[kind] = json!({"offset":1024,"bytes":bytes.len(),"sha256":hash(&*bytes)});
        }
        self.session.result["ranges"] = results;
        Ok(())
    }
    pub(super) fn probe(&mut self) -> Result<V> {
        self.walk("ALL", true)?;
        let mut ids = self.session.result["items"].take();
        if self.session.trace.is_none() {
            let mut stats = self.session.result["indexSummary"].take();
            for phase in ["HIDDEN", "DELETED"] {
                self.walk(phase, true)?;
                let more = self.session.result["items"].take();
                ids.as_array_mut()
                    .ok_or(Failure)?
                    .extend(array(&more)?.iter().cloned());
                let page = &self.session.result["indexSummary"];
                for k in [
                    "pages",
                    "images",
                    "videos",
                    "live",
                    "heic",
                    "missingFingerprint",
                ] {
                    stats[k] = json!(number(&stats[k])? + number(&page[k])?);
                }
            }
            let items = array(&ids)?;
            let unique = items.iter().map(text).collect::<Result<HashSet<_>>>()?;
            stats["duplicateIds"] = json!(items.len() - unique.len());
            stats["requests"] = json!(number(&stats["pages"])? + 3);
            self.session.result["indexSummary"] = stats;
        }
        self.session
            .result
            .as_object_mut()
            .ok_or(Failure)?
            .remove("items");
        let assets = array(&ids)?;
        let asset = text(assets.first().ok_or(Failure)?)?;
        let row = &self.lookup(&[asset])?[0];
        check(
            row["recordType"] == "CPLAsset"
                && !flag(row, "isHidden")?
                && !flag(row, "isDeleted")?
                && !flag(row, "isExpunged")?,
        )?;
        let master = id(text(&field(row, "masterRef")["recordName"])?)?;
        let original = &self.lookup(&[master])?[0];
        check(
            original["recordType"] == "CPLMaster"
                && !flag(original, "isDeleted")?
                && !flag(original, "isExpunged")?,
        )?;
        self.session.stage("thumbnail");
        let res = field(original, "resJPEGThumbRes");
        let size = number(&res["size"])?;
        check((4..=LIMIT as u64).contains(&size))?;
        let (host, path) = signed(&res["downloadURL"])?;
        let n = size.min(1024);
        let mut partial = self.session.send(
            self.session
                .request("GET", host, path)
                .header("Range", "bytes=0-1023"),
            &[],
        )?;
        check(
            partial.status().as_u16() == 206
                && partial.headers().get_all("content-range").iter().count() == 1
                && partial.headers()["content-range"] == format!("bytes 0-{}/{size}", n - 1),
        )?;
        let mut prefix = Zeroizing::new(Vec::new());
        partial
            .body_mut()
            .as_reader()
            .take(n + 1)
            .read_to_end(&mut prefix)?;
        check(prefix.len() as u64 == n)?;
        let mut r = self
            .session
            .send(self.session.request("GET", host, path), &[])?;
        check(r.status().as_u16() == 200)?;
        let mut bytes = Zeroizing::new(Vec::new());
        r.body_mut()
            .as_reader()
            .take(size + 1)
            .read_to_end(&mut bytes)?;
        check(
            bytes.len() as u64 == size
                && bytes.starts_with(&prefix)
                && bytes.starts_with(&[255, 216])
                && bytes.ends_with(&[255, 217]),
        )?;
        self.session.stage("contract");
        self.session.result["snapshot"] = json!(assets.len());
        self.session.result["thumbnail"] = json!({"bytes":size,"sha256":hash(&*bytes)});
        Ok(ids)
    }
    pub(super) fn face(
        &mut self,
        person: &str,
        crop: &str,
        digest: &str,
        out: Option<&str>,
    ) -> Result<()> {
        let row = &self.lookup(&[crop])?[0];
        check(
            row["recordType"] == "CPLFaceCrop"
                && !flag(row, "isDeleted")?
                && field(row, "personRef")["recordName"] == person,
        )?;
        self.session.stage("face");
        let (host, path) = signed(&field(row, "resFaceCropRes")["downloadURL"])?;
        check(digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()))?;
        let req = self.session.request("GET", host, path);
        let mut response = self.session.send(req, &[])?;
        check(response.status().as_u16() == 200)?;
        let mut bytes = Zeroizing::new(Vec::new());
        response
            .body_mut()
            .as_reader()
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)?;
        check((1..=LIMIT).contains(&bytes.len()) && hash(&*bytes) == digest)?;
        self.session.active()?;
        if let Some(name) = out {
            filename(name)?;
            check(File::open(".")?.metadata()?.mode() & 0o077 == 0)?;
            let mut file = options()
                .write(true)
                .mode(0o600)
                .create_new(true)
                .open(name)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        } else {
            check(self.session.host.receive_media(bytes.to_vec()))?;
        }
        self.session.result["bytes"] = json!(bytes.len());
        Ok(())
    }
    pub(super) fn original(&mut self, record: &str, digest: &str, ranges: bool) -> Result<()> {
        let row = &self.lookup(&[record])?[0];
        check(row["recordType"] == "CPLMaster")?;
        self.session.stage("original");
        let res = field(row, "resOriginalRes");
        let size = number(&res["size"])?;
        check(
            (1..=8 * LIMIT as u64).contains(&size)
                && digest.len() == 64
                && digest.bytes().all(|c| c.is_ascii_hexdigit()),
        )?;
        let (cdn, path) = signed(&res["downloadURL"])?;
        let mut bytes = Vec::with_capacity(size as usize);
        while (bytes.len() as u64) < size {
            let start = bytes.len() as u64;
            let mut req = self.session.request("GET", cdn, path);
            let stop = if ranges {
                let stop = (start + 65536).min(size);
                req = req.header("Range", format!("bytes={start}-{}", stop - 1));
                stop
            } else {
                size
            };
            let mut r = self.session.send(req, &[])?;
            let headers = r.headers();
            check(
                r.status().as_u16() == if ranges { 206 } else { 200 }
                    && headers.get_all("content-length").iter().count() == 1
                    && headers["content-length"] == (stop - start).to_string(),
            )?;
            if ranges {
                check(
                    headers.get_all("content-range").iter().count() == 1
                        && headers["content-range"] == format!("bytes {start}-{}/{size}", stop - 1),
                )?;
            }
            r.body_mut()
                .as_reader()
                .take(stop - start + 1)
                .read_to_end(&mut bytes)?;
            check(bytes.len() as u64 == stop)?;
        }
        self.session.active()?;
        check(
            bytes.len() as u64 == size
                && hash(&bytes) == digest
                && self.session.host.receive_media(bytes),
        )?;
        self.session.result["bytes"] = json!(size);
        Ok(())
    }
    // A read-only prerequisite. Never emit a conditional write permit here.
    pub(super) fn check_copy(
        &mut self,
        asset: &str,
        master: &str,
        name: &str,
        cutoff: Option<u64>,
    ) -> Result<()> {
        self.session.stage("copy");
        filename(name)?;
        check(asset != master && File::open(".")?.metadata()?.mode() & 0o022 == 0)?;
        let key = hash(json!([self.key, master, name]).to_string());
        let receipt = self.session.state["copies"]
            .get(&key)
            .ok_or(Failure)?
            .clone();
        let rows = self.lookup(&[asset, master])?;
        self.session.stage("copy");
        check(
            rows[0]["recordType"] == "CPLAsset"
                && rows[1]["recordType"] == "CPLMaster"
                && rows.iter().all(|r| {
                    r["zoneID"] == self.z
                        && field(r, "isExpunged") == 0
                        && field(r, "isDeleted") == 0
                })
                && tag(&rows[1])? == receipt["tag"]
                && field(&rows[0], "masterRef")["recordName"] == master
                && field(&rows[0], "isHidden") == 0,
        )?;
        if let Some(limit) = cutoff {
            let date = number(field(&rows[0], "assetDate"))?;
            check(date > 0 && date < limit)?;
        }
        let motion = field(&rows[1], "resOriginalVidComplRes");
        check(motion.is_null() == receipt["motion"].is_null())?;
        let mut files = vec![(
            name.to_owned(),
            field(&rows[1], "resOriginalRes"),
            &receipt["still"],
        )];
        if !motion.is_null() {
            files.push((format!("{name}.mov"), motion, &receipt["motion"]));
        }
        for (path, res, digest) in files {
            let size = number(&res["size"])?;
            let mut f = options().open(&path)?;
            let m = f.metadata()?;
            check(
                (1..=1 << 34).contains(&size)
                    && m.is_file()
                    && m.nlink() == 1
                    && m.mode() & 0o077 == 0
                    && m.len() == size,
            )?;
            let mut h = Sha256::new();
            let mut buf = [0; 65536];
            let mut left = size;
            while left > 0 {
                self.session.active()?;
                let count = f.read(&mut buf)?;
                check(count > 0 && count as u64 <= left)?;
                h.update(&buf[..count]);
                left -= count as u64;
            }
            let last = fs::symlink_metadata(&path)?;
            check(
                last.dev() == m.dev()
                    && last.ino() == m.ino()
                    && last.len() == size
                    && last.nlink() == 1
                    && last.ctime() == m.ctime()
                    && last.ctime_nsec() == m.ctime_nsec()
                    && crate::hex(&h.finalize()) == *digest,
            )?;
        }
        let current = self.lookup(&[asset, master])?;
        for (a, b) in rows.iter().zip(current.iter()) {
            check(
                tag(a)? == tag(b)?
                    && b["zoneID"] == self.z
                    && a["recordType"] == b["recordType"]
                    && field(b, "isDeleted") == 0
                    && field(b, "isExpunged") == 0,
            )?;
        }
        check(
            field(&current[0], "masterRef")["recordName"] == master
                && field(&current[0], "isHidden") == 0,
        )?;
        self.session.stage("copy-verified");
        self.session.result["paired"] = json!(!motion.is_null());
        Ok(())
    }
    fn reserve_receipt(&mut self, key: &str) -> Result<()> {
        // Never evict ownership evidence for a held file or interrupted pair.
        let protected = self.session.state["heldCopies"].clone();
        let attempted = self.session.state["attemptedDownloads"].clone();
        // A batch can cross the receipt limit. Evict one oldest unheld
        // entry, never the entire preceding portion of the batch.
        let mut order = self.session.state["copyOrder"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if let Some(receipts) = self.session.state["copies"].as_object_mut() {
            order.retain(|v| {
                v.as_str()
                    .is_some_and(|k| k != key && receipts.contains_key(k))
            });
            if receipts.len() >= 100 && !receipts.contains_key(key) {
                let victim = receipts
                    .keys()
                    .filter(|k| protected[*k] != true && attempted[*k].is_null())
                    .min_by_key(|k| {
                        order
                            .iter()
                            .position(|v| v == *k)
                            .map(|p| p + 1)
                            .unwrap_or(0)
                    })
                    .cloned()
                    .ok_or(Failure)?;
                receipts.remove(&victim);
                order.retain(|v| v != &victim);
                check(receipts.len() < 100)?;
            }
        }

        order.push(json!(key));
        self.session.state["copyOrder"] = V::Array(order);
        Ok(())
    }

    pub(super) fn download(
        &mut self,
        record: &str,
        name: &str,
        expected: &str,
        motion: Option<&str>,
    ) -> Result<()> {
        let key = hash(json!([self.key, record, name]).to_string());
        check(self.session.state["heldCopies"][&key] != true)?;
        let row = &self.lookup(&[record])?[0];
        check(row["recordType"] == "CPLMaster")?;
        self.session.stage("download");
        filename(name)?;
        let dir = File::open(".")?;
        check(dir.metadata()?.mode() & 0o022 == 0)?;
        let mut assets = vec![(name.to_owned(), expected, field(row, "resOriginalRes"))];
        if let Some(video) = motion {
            assets.push((
                format!("{name}.mov"),
                video,
                field(row, "resOriginalVidComplRes"),
            ))
        }
        let mut ready = Vec::new();
        let mut total = 0;
        for (output, digest, res) in assets {
            let size = number(&res["size"])?;
            check(
                (1..=1 << 34).contains(&size)
                    && digest.len() == 64
                    && digest
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            )?;
            let tmp = format!(
                ".direct-{}.part",
                hash(json!([self.key, record, output, digest]).to_string())
            );
            let existing = match fs::symlink_metadata(&output) {
                Ok(m) => Some(m),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(Failure),
            };
            let mut f = options()
                .create(existing.is_none())
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            let m = f.metadata()?;
            check(
                m.is_file()
                    && m.mode() & 0o077 == 0
                    && m.uid() == unsafe { libc::getuid() }
                    && m.len() <= size,
            )?;
            if let Some(ref dest) = existing {
                check(
                    motion.is_some()
                        && dest.is_file()
                        && m.nlink() == 2
                        && m.len() == size
                        && dest.ino() == m.ino()
                        && dest.dev() == m.dev(),
                )?
            } else {
                check(m.nlink() == 1)?
            }
            let mut h = Sha256::new();
            let mut buf = [0; 65536];
            loop {
                self.session.active()?;
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            let mut offset = m.len();
            if offset < size {
                let (cdn, path) = signed(&res["downloadURL"])?;
                let mut req = self.session.request("GET", cdn, path);
                if offset > 0 {
                    req = req.header("range", format!("bytes={offset}-"))
                }
                let mut r = self.session.send(req, &[])?;
                // A server ignoring Range may send a complete object. Never append it.
                if offset > 0
                    && r.status().as_u16() == 200
                    && r.headers()
                        .get("content-length")
                        .is_some_and(|x| x == size.to_string().as_str())
                    && !r.headers().contains_key("content-range")
                {
                    f.set_len(0)?;
                    f.rewind()?;
                    h = Sha256::new();
                    offset = 0;
                }
                check(
                    r.status().as_u16() == if offset > 0 { 206 } else { 200 }
                        && r.headers()
                            .get("content-length")
                            .is_some_and(|x| x == &format!("{}", size - offset)),
                )?;
                if offset > 0 {
                    check(
                        r.headers()
                            .get("content-range")
                            .is_some_and(|x| x == &format!("bytes {offset}-{}/{size}", size - 1)),
                    )?
                }
                let mut reader = r.body_mut().as_reader();
                let mut left = size - offset;
                while left > 0 {
                    self.session.active()?;
                    let n = reader.read(&mut buf)?;
                    check(n > 0 && n as u64 <= left)?;
                    f.write_all(&buf[..n])?;
                    h.update(&buf[..n]);
                    left -= n as u64;
                }
            }
            f.sync_all()?;
            if crate::hex(&h.finalize()) != digest {
                if existing.is_none() {
                    fs::remove_file(tmp)?
                }
                return Err(Failure);
            }
            ready.push((tmp, output, existing.is_some()));
            total += size;
        }
        for (tmp, out, exists) in &ready {
            self.session.active()?;
            if !exists {
                fs::hard_link(tmp, out)?;
                dir.sync_all()?
            }
        }
        let mut ownership = Vec::new();
        for (tmp, out, _) in ready {
            let file = fs::symlink_metadata(&out)?;
            let staged = fs::symlink_metadata(&tmp)?;
            check(file.dev() == staged.dev() && file.ino() == staged.ino())?;
            ownership.push(json!([file.dev(), file.ino()]));
            fs::remove_file(tmp)?
        }
        dir.sync_all()?;
        self.reserve_receipt(&key)?;
        self.session.state["copies"][key] =
            json!({"tag":tag(row)?,"still":expected,"motion":motion,"ownership":ownership});
        self.session.pending = true;
        self.session.result["bytes"] = json!(total);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod safety;

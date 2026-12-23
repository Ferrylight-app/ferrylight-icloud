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
impl Library<'_, '_> {
    // A caller may nominate a candidate from a delta. Never infer identity
    // from the filename, original size or a successful HTTP status alone.
    pub(super) fn recover(&mut self, group: &str, master: &str, asset: &str) -> Result<()> {
        self.session.stage("commit-uncertain");
        let mut job = self.session.state["imports"][group].clone();
        check(job["pending"] == true && job.get("phase").is_none() && job["scope"] == self.key)?;
        self.verify_registration(master, asset, text(&job["digest"])?, None)?;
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
        check(master != asset && self.z["zoneName"] == "PrimarySync")?;
        let rows = self.lookup(&[master, asset])?;
        let zone = self.z.clone();
        let linked = |pair: &[V]| -> Result<()> {
            check(
                pair[0]["recordType"] == "CPLMaster"
                    && pair[1]["recordType"] == "CPLAsset"
                    && pair.iter().all(|r| r["zoneID"] == zone)
                    && field(&pair[1], "masterRef")["recordName"] == master
                    && !flag(&pair[1], "isDeleted")?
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
            let mut response = self.session.agent.run(req).map_err(|_| Failure)?;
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
    pub(super) fn upload(&mut self, group: &str, name: &str, digest: &str) -> Result<()> {
        let s = &mut self.session;
        s.stage("source");
        check(
            self.z["zoneName"] == "PrimarySync"
                && group.len() == 36
                && group.bytes().enumerate().all(|(i, c)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        c == b'-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                }),
        )?;
        filename(name)?;
        let mut f = options().open(name)?;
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
            Some("mov" | "mp4") => check(&head[4..8] == b"ftyp")?,
            _ => return Err(Failure),
        }
        let verify = |s: &mut Direct<'_>, file: &mut File| -> Result<()> {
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
        };
        verify(s, &mut f)?;
        let host = service(&s.upload, &["photosupload", "uploadphotos"])?;
        if let Some(job) = s.state["imports"].get(group) {
            check(job["name"] == name && job["digest"] == digest)?;
        } else {
            s.state["imports"][group] =
                json!({"digest":digest,"name":name,"phase":"transfer","pending":true});
            s.save()?;
        }
        if s.state["imports"][group]["phase"] == "transfer" {
            s.quota(&[])?;
            check(number(&s.result["total"])? - number(&s.result["used"])? >= size)?;
            // A transfer receipt alone does not register a library item.
            // Only a failed body transfer may be retried. Never repeat putAsset.
            let mut retry = true;
            let r = loop {
                let (_, reservation) = s.call(
                    "reserve",
                    &host,
                    &format!("/photosupload/createUploadUrl?dsid={}", s.owner),
                    "POST",
                    json!({"zoneName":"PrimarySync","assets":{(group):size}}),
                    &[200],
                )?;
                let (cdn, path) = signed(&reservation["uploadUrls"][group])?;
                s.stage("transfer");
                s.active()?;
                let req = s.request("POST", cdn, path).body(&f).map_err(|_| Failure)?;
                let req = s
                    .agent
                    .configure_request(req)
                    .timeout_global(Some(Duration::from_secs(300)))
                    .build();
                let response = s.agent.run(req);
                s.active()?;
                match response {
                    Ok(r) => {
                        check(matches!(r.status().as_u16(), 200 | 201))?;
                        break r;
                    }
                    Err(ureq::Error::Io(_)) if retry => {
                        retry = false;
                        verify(s, &mut f)?;
                    }
                    Err(_) => return Err(Failure),
                }
            };
            verify(s, &mut f)?;
            let receipt = &Direct::parse(r)?["singleFile"];
            check(
                receipt.as_object().is_some_and(|o| !o.is_empty())
                    && (receipt.get("size").is_none() || receipt["size"] == size),
            )?;
            s.state["imports"][group] =
                json!({"digest":digest,"name":name,"pending":true,"scope":self.key});
            s.save()?;
            let millis = m
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Failure)?
                .as_millis() as u64;
            let (status,v)=s.call("commit",&host,&format!("/photosupload/putAsset?dsid={}",s.owner),"POST",json!({"zoneName":"PrimarySync","importGroup":group,"localTimeZoneId":"UTC","files":[{"fileName":name,"lastModDate":millis,"timeZoneOffset":0,"singleFileUploadRequest":receipt}]}),&[200,201,409])?;
            let row = one(&v)?;
            check(matches!(
                row["response"]
                    .get("status")
                    .map(number)
                    .transpose()?
                    .unwrap_or(status.into()),
                200 | 201 | 409
            ))?;
            if status == 409 || row["response"]["status"] == 409 {
                let master = id(text(&row["cplMaster"])?)?;
                let asset = id(text(&row["cplAsset"])?)?;
                self.verify_registration(master, asset, digest, None)?;
            }
            let s = &mut self.session;
            s.state["imports"][group] = json!({"digest":digest,"name":name,"pending":false,"master":id(text(&row["cplMaster"])?)?,"asset":id(text(&row["cplAsset"])?)?});
            s.save()?;
        }
        let s = &mut self.session;
        let job = s.state["imports"][group].clone();
        if job["pending"] != false {
            s.stage("commit-uncertain");
            return Err(Failure);
        }
        check(job["digest"] == digest && job["name"] == name)?;
        let rows = self.lookup(&[text(&job["master"])?, text(&job["asset"])?])?;
        check(
            rows[0]["recordType"] == "CPLMaster"
                && rows[1]["recordType"] == "CPLAsset"
                && !flag(&rows[1], "isDeleted")?
                && !flag(&rows[1], "isExpunged")?
                && field(&rows[1], "masterRef")["recordName"] == job["master"]
                && field(&rows[0], "resOriginalRes")["size"] == size,
        )?;
        self.session.stage("readback");
        for k in ["master", "asset"] {
            self.session.result[k] = job[k].clone()
        }
        self.session.result["bytes"] = json!(size);
        Ok(())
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
    pub(super) fn original(&mut self, record: &str, digest: &str) -> Result<()> {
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
        let req = self.session.request("GET", cdn, path);
        let mut r = self.session.send(req, &[])?;
        check(
            r.status().as_u16() == 200
                && r.headers()
                    .get("content-length")
                    .is_some_and(|x| x == size.to_string().as_str()),
        )?;
        let mut bytes = Vec::with_capacity(size as usize);
        r.body_mut()
            .as_reader()
            .take(size + 1)
            .read_to_end(&mut bytes)?;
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
    pub(super) fn download(
        &mut self,
        record: &str,
        name: &str,
        expected: &str,
        motion: Option<&str>,
    ) -> Result<()> {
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
        for (tmp, _, _) in ready {
            fs::remove_file(tmp)?
        }
        dir.sync_all()?;
        // Bound receipts so losing an old one only disables the preflight.
        let key = hash(json!([self.key, record, name]).to_string());
        if let Some(receipts) = self.session.state["copies"].as_object_mut() {
            if receipts.len() >= 32 {
                receipts.clear();
            }
        }
        self.session.state["copies"][key] =
            json!({"tag":tag(row)?,"still":expected,"motion":motion});
        self.session.pending = true;
        self.session.result["bytes"] = json!(total);
        Ok(())
    }
}

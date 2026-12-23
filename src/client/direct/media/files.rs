use super::*;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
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
        let f = options().open(name)?;
        let m = f.metadata()?;
        check(m.is_file() && m.nlink() == 1 && (1..=16 * LIMIT as u64).contains(&m.len()))?;
        let mut data = Vec::new();
        f.take(m.len() + 1).read_to_end(&mut data)?;
        check(data.len() as u64 == m.len() && hash(&data) == digest)?;
        match name.to_ascii_lowercase().rsplit('.').next() {
            Some("jpg" | "jpeg") => {
                check(data.starts_with(&[255, 216]) && data.ends_with(&[255, 217]))?
            }
            Some("mov" | "mp4") => check(data.get(4..8) == Some(b"ftyp"))?,
            _ => return Err(Failure),
        }
        let host = service(&s.upload, &["photosupload", "uploadphotos"])?;
        if s.state["imports"].get(group).is_none() {
            let (_, reservation) = s.call(
                "reserve",
                &host,
                &format!("/photosupload/createUploadUrl?dsid={}", s.owner),
                "POST",
                json!({"zoneName":"PrimarySync","assets":{(group):data.len()}}),
                &[200],
            )?;
            let (cdn, path) = signed(&reservation["uploadUrls"][group])?;
            s.stage("transfer");
            let r = s.send(s.request("POST", cdn, path), &data)?;
            check(matches!(r.status().as_u16(), 200 | 201))?;
            let receipt = &Direct::parse(r)?["singleFile"];
            check(
                receipt.as_object().is_some_and(|o| !o.is_empty())
                    && (receipt.get("size").is_none() || receipt["size"] == data.len()),
            )?;
            s.state["imports"][group] = json!({"digest":digest,"name":name,"pending":true});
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
            s.state["imports"][group] = json!({"digest":digest,"name":name,"pending":false,"master":id(text(&row["cplMaster"])?)?,"asset":id(text(&row["cplAsset"])?)?});
            s.save()?;
        }
        let job = s.state["imports"][group].clone();
        check(job["digest"] == digest && job["name"] == name && job["pending"] == false)?;
        let rows = self.lookup(&[text(&job["master"])?, text(&job["asset"])?])?;
        check(
            rows[0]["recordType"] == "CPLMaster"
                && rows[1]["recordType"] == "CPLAsset"
                && field(&rows[1], "masterRef")["recordName"] == job["master"]
                && field(&rows[0], "resOriginalRes")["size"] == data.len(),
        )?;
        self.session.stage("readback");
        for k in ["master", "asset"] {
            self.session.result[k] = job[k].clone()
        }
        self.session.result["bytes"] = json!(data.len());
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
                    use std::io::Seek;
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
        self.session.result["bytes"] = json!(total);
        Ok(())
    }
}

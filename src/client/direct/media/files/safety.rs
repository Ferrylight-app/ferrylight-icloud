//! Single-item, reversible policies. Never infer deletion from absence.
use super::*;
use std::ffi::CString;

struct Component {
    visible: String,
    held: String,
    digest: String,
    identity: V,
}
impl Component {
    fn verify(&self, s: &mut Direct<'_>) -> Result<bool> {
        s.stage("local-copy");
        let exists = |path: &str| match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(Failure),
        };
        let held = exists(&self.held)?;
        check(held != exists(&self.visible)?)?;
        let path = if held { &self.held } else { &self.visible };
        let mut f = options().open(path)?;
        let m = f.metadata()?;
        check(
            m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o077 == 0
                && (1..=1 << 34).contains(&m.len())
                && self.identity == json!([m.dev(), m.ino()]),
        )?;
        let mut left = m.len();
        let mut digest = Sha256::new();
        let mut buffer = [0; 65536];
        while left > 0 {
            s.active()?;
            let n = f.read(&mut buffer)?;
            check(n > 0 && n as u64 <= left)?;
            digest.update(&buffer[..n]);
            left -= n as u64;
        }
        let last = fs::symlink_metadata(path)?;
        check(
            last.ino() == m.ino()
                && last.dev() == m.dev()
                && last.ctime() == m.ctime()
                && last.ctime_nsec() == m.ctime_nsec()
                && self.digest == crate::hex(&digest.finalize()),
        )?;
        Ok(held)
    }
    fn place(&self, s: &mut Direct<'_>, dir: &File, hold: bool) -> Result<()> {
        if self.verify(s)? != hold {
            let from = CString::new(if hold { &self.visible } else { &self.held }.as_bytes())
                .map_err(|_| Failure)?;
            let to = CString::new(if hold { &self.held } else { &self.visible }.as_bytes())
                .map_err(|_| Failure)?;
            use std::os::fd::AsRawFd;
            let fd = dir.as_raw_fd();
            s.active()?;
            // SAFETY: both checked basenames and the directory FD outlive the syscall.
            check(
                unsafe {
                    libc::renameat2(fd, from.as_ptr(), fd, to.as_ptr(), libc::RENAME_NOREPLACE)
                } == 0,
            )?;
            dir.sync_all()?;
            check(self.verify(s)? == hold)?;
        }
        Ok(())
    }
}
impl Library<'_, '_> {
    // Traverse the whole feed without advancing the user's incremental cursor.
    // One explicit asset per approval. Refuse ambiguous, filtered or partial pages.
    fn selection(&mut self, asset: &str, master: &str, cutoff: Option<u64>) -> Result<String> {
        let mut request = json!({"zoneID":self.z,"reverse":false,"desiredRecordTypes":["CPLAsset"],
            "desiredKeys":["masterRef","isExpunged","isHidden","isDeleted","assetDate"]});
        let mut seen = HashSet::new();
        let mut names = HashSet::new();
        let mut selected = None;
        for _ in 0..64 {
            let v = self.post(
                "changes/zone",
                json!({"zones":[request],"resultsLimit":200}),
            )?;
            let page = one(&v["zones"])?;
            valid(page, &self.z)?;
            let next = text(&page["syncToken"])?;
            let rows = array(&page["records"])?;
            check(
                next.len() <= 4096
                    && seen.insert(next.to_owned())
                    && rows.len() <= 200
                    && page["zoneID"] == self.z,
            )?;
            for row in rows {
                valid(row, &self.z)?;
                let key = id(text(&row["recordName"])?)?;
                check(
                    names.insert(key.to_owned())
                        && row["zoneID"] == self.z
                        && row["recordType"] == "CPLAsset",
                )?;
                if key != asset && row["deleted"] != true {
                    check(id(text(&field(row, "masterRef")["recordName"])?)? != master)?;
                }
                if key == asset {
                    selected = Some(row.clone());
                }
            }
            if !page["moreComing"].as_bool().ok_or(Failure)? {
                self.session.stage("selection");
                let r = selected.ok_or(Failure)?;
                check(
                    r["deleted"] != true
                        && field(&r, "masterRef")["recordName"] == master
                        && field(&r, "isHidden") == 0
                        && field(&r, "isExpunged") == 0
                        && field(&r, "isDeleted") == i32::from(cutoff.is_none()),
                )?;
                if let Some(limit) = cutoff {
                    check((1..limit).contains(&number(field(&r, "assetDate"))?))?;
                }
                return Ok(tag(&r)?.to_owned());
            }
            request["syncToken"] = json!(next);
        }
        Err(Failure)
    }

    pub(in super::super) fn safety(
        &mut self,
        op: &str,
        asset: &str,
        master: &str,
        name: &str,
        args: &[String],
    ) -> Result<()> {
        check(self.z["zoneName"] == "PrimarySync")?;
        filename(name)?;
        let dir = File::open(".")?;
        let meta = dir.metadata()?;
        check(meta.mode() & 0o077 == 0)?;
        let planning = op.starts_with("plan-");
        let retention = op.ends_with("retention");
        check(args.len() == usize::from(retention) + usize::from(!planning))?;
        let cutoff = if retention {
            let limit = args[0].parse::<u64>().map_err(|_| Failure)?;
            check(
                limit > 0
                    && u128::from(limit)
                        <= std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_err(|_| Failure)?
                            .as_millis(),
            )?;
            Some(limit)
        } else {
            None
        };
        let key = hash(json!([self.key, master, name]).to_string());
        let receipt = self.session.state["copies"][&key].clone();
        let scope = hash(
            json!([
                self.key,
                asset,
                master,
                name,
                meta.dev(),
                meta.ino(),
                receipt
            ])
            .to_string(),
        );
        let mut parts = vec![];
        for (index, (kind, path)) in [
            ("still", name.to_owned()),
            ("motion", format!("{name}.mov")),
        ]
        .into_iter()
        .enumerate()
        {
            if index == 1 && receipt[kind].is_null() {
                break;
            }
            parts.push(Component {
                visible: path,
                held: format!(
                    ".hold-{scope}.{}",
                    if index == 0 { "still" } else { "movie" }
                ),
                identity: receipt["ownership"][index].clone(),
                digest: text(&receipt[kind])?.to_owned(),
            });
        }
        let moving = matches!(op, "quarantine" | "restore-local");
        for part in &parts {
            check(!part.verify(self.session)? || moving)?;
        }
        if op == "restore-local" {
            self.session.stage("approval");
            check(self.session.state["holds"][&scope] == args[0])?;
        } else {
            let version = self.selection(asset, master, cutoff)?;
            let proof = hash(json!([scope, version, cutoff]).to_string());
            self.session.stage("approval");
            if !planning {
                check(args.last() == Some(&proof))?;
            }
            if !retention {
                check(
                    self.session.state["baselines"][&scope]
                        .as_str()
                        .is_some_and(|t| t != version),
                )?;
            }
            self.verify_remote(
                master,
                asset,
                &parts[0].digest,
                receipt["motion"].as_str(),
                Some((text(&receipt["tag"])?, &version, !retention)),
            )?;
            for part in &parts {
                check(!part.verify(self.session)? || moving)?;
            }
            if planning {
                if retention {
                    self.session.state["baselines"][&scope] = json!(version);
                    self.session.pending = true;
                }
                self.session.stage("planned");
                self.session.result["confirmation"] = json!(proof);
                return Ok(());
            }
            if retention {
                check(self.session.state["baselines"][&scope] == version)?;
                let ack = self.modify(asset, &version, "CPLAsset", "isDeleted", json!(1))?;
                let changed = self.selection(asset, master, None)?;
                check(changed == tag(&ack)?)?;
                self.verify_remote(
                    master,
                    asset,
                    &parts[0].digest,
                    receipt["motion"].as_str(),
                    Some((text(&receipt["tag"])?, &changed, true)),
                )?;
                self.session.stage("retained");
                return Ok(());
            }
            // The first complete deletion observation and the final one must
            // bracket byte verification, even after a previous interrupted run.
            check(self.selection(asset, master, None)? == version)?;
            self.session.state["holds"][&scope] = json!(proof);
            self.session.state["heldCopies"][&key] = json!(true);
            self.session.save()?;
        }
        let hold = op == "quarantine";
        for part in &parts {
            part.place(self.session, &dir, hold)?;
        }
        if !hold {
            self.session.state["heldCopies"]
                .as_object_mut()
                .ok_or(Failure)?
                .remove(&key);
            self.session.state["holds"]
                .as_object_mut()
                .ok_or(Failure)?
                .remove(&scope);
            self.session.save()?;
        }
        self.session.stage(if hold {
            "quarantined"
        } else {
            "restored-local"
        });
        Ok(())
    }
}

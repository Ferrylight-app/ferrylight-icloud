//! Single-item, reversible policies. Never infer deletion from absence.
use super::*;
use std::ffi::CString;

const DAY_MS: u64 = 86_400_000;

// Elapsed days include the exact boundary. The inventory uses a strict
// upper bound. An explicit historical snapshot can only narrow selection.
fn elapsed(spec: &str, now: u64) -> Result<u64> {
    let (days, snapshot) = spec.split_once(':').ok_or(Failure)?;
    let (snapshot, shift) = snapshot.split_once(':').ok_or(Failure)?;
    let shift = shift.parse::<i64>().map_err(|_| Failure)?;
    check((-86_400..=86_400).contains(&shift))?;
    let days = days.parse::<u64>().map_err(|_| Failure)?;
    let seconds = snapshot.parse::<u64>().map_err(|_| Failure)?;
    check(days <= 36500 && seconds <= now / 1000)?;
    let at = if seconds == 0 { now } else { seconds * 1000 };
    at.checked_sub(days * DAY_MS)
        .and_then(|limit| limit.checked_add_signed(shift * 1000))
        .filter(|limit| *limit <= at)
        .and_then(|limit| limit.checked_add(1))
        .ok_or(Failure)
}

struct Component {
    visible: String,
    held: String,
    digest: String,
    identity: V,
}
impl Component {
    fn verify(&self, s: &mut Direct<'_>) -> Result<bool> {
        let (held, identity, digest, _) = self.observe(s)?;
        check(self.identity == identity && self.digest == digest)?;
        Ok(held)
    }

    fn observe(&self, s: &mut Direct<'_>) -> Result<(bool, V, String, u64)> {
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
                && m.uid() == File::open(".")?.metadata()?.uid()
                && m.nlink() == 1
                && m.mode() & 0o077 == 0
                && (1..=1 << 34).contains(&m.len()),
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
                && last.ctime_nsec() == m.ctime_nsec(),
        )?;
        Ok((
            held,
            json!([m.dev(), m.ino()]),
            crate::hex(&digest.finalize()),
            m.len(),
        ))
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
        self.inventory(asset, master, cutoff, false)
    }

    fn inventory(
        &mut self,
        asset: &str,
        master: &str,
        cutoff: Option<u64>,
        missing: bool,
    ) -> Result<String> {
        let mut active = std::collections::BTreeMap::new();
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
                if missing {
                    check(row["deleted"].is_null() || row["deleted"] == false)?;
                    check(field(row, "isHidden") == 0 || field(row, "isHidden") == 1)?;
                    check(field(row, "isExpunged") == 0 && field(row, "isDeleted") == 0)?;
                    active.insert(key.to_owned(), (tag(row)?.to_owned(), row.clone()));
                }
                if key == asset {
                    selected = Some(row.clone());
                }
            }
            if !page["moreComing"].as_bool().ok_or(Failure)? {
                self.session.stage("selection");
                if missing {
                    check(selected.is_none() && !active.is_empty())?;
                    return Ok(hash(json!(active).to_string()));
                }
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

    // Existing bytes become managed only after complete selection, a full
    // remote read and a second invocation with the same inode and proof.
    fn adopt(
        &mut self,
        asset: &str,
        master: &str,
        name: &str,
        planning: bool,
        args: &[String],
    ) -> Result<()> {
        check(args.len() == usize::from(!planning))?;
        let key = hash(json!([self.key, master, name]).to_string());
        check(
            self.session.state["copies"][&key].is_null()
                && self.session.state["heldCopies"][&key] != true
                && self.session.state["copies"]
                    .as_object()
                    .is_none_or(|v| v.len() < 32),
        )?;
        let version = self.selection(asset, master, Some(u64::MAX))?;
        let rows = self.lookup(&[master, asset])?;
        let original = &rows[0];
        let rev = tag(original)?;
        let mut parts = Vec::new();
        for (resource, path) in [
            ("resOriginalRes", name.to_owned()),
            ("resOriginalVidComplRes", format!("{name}.mov")),
        ] {
            if resource == "resOriginalVidComplRes" && field(original, resource).is_null() {
                break;
            }
            let mut file = options().open(&path)?;
            let m = file.metadata()?;
            check(
                m.is_file()
                    && m.uid() == File::open(".")?.metadata()?.uid()
                    && m.nlink() == 1
                    && m.mode() & 0o077 == 0
                    && m.len() == number(&field(original, resource)["size"])?
                    && (1..=1 << 34).contains(&m.len()),
            )?;
            let mut h = Sha256::new();
            let mut buf = [0; 65536];
            let mut left = m.len();
            while left > 0 {
                self.session.active()?;
                let n = file.read(&mut buf)?;
                check(n > 0 && n as u64 <= left)?;
                h.update(&buf[..n]);
                left -= n as u64;
            }
            parts.push(Component {
                visible: path,
                held: format!(".hold-{key}.adopt"),
                identity: json!([m.dev(), m.ino()]),
                digest: crate::hex(&h.finalize()),
            });
        }
        let movie = parts.get(1).map(|p| p.digest.as_str());
        self.verify_remote(
            master,
            asset,
            &parts[0].digest,
            movie,
            Some((rev, &version, false)),
        )?;
        check(self.selection(asset, master, Some(u64::MAX))? == version)?;
        for part in &parts {
            check(!part.verify(self.session)?)?;
        }
        let receipt = json!({"tag":rev,"still":parts[0].digest,"motion":movie,"ownership":parts.iter().map(|p|&p.identity).collect::<Vec<_>>()});
        let meta = File::open(".")?.metadata()?;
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
        let proof = hash(json!(["adopt", scope, version]).to_string());
        self.session.stage("approval");
        if planning {
            self.session.result["confirmation"] = json!(proof);
            self.session.stage("planned");
        } else {
            check(args[0] == proof)?;
            self.session.state["copies"][key] = receipt;
            self.session.state["baselines"][scope] = json!(version);
            self.session.pending = true;
            self.session.stage("adopted");
        }
        Ok(())
    }

    pub(in super::super) fn safety(
        &mut self,
        op: &str,
        asset: &str,
        master: &str,
        name: &str,
        args: &[String],
    ) -> Result<()> {
        check(self.z["zoneName"] == "PrimarySync" || self.z.get("ownerRecordName").is_some())?;
        filename(name)?;
        let dir = File::open(".")?;
        let meta = dir.metadata()?;
        check(meta.mode() & 0o077 == 0)?;
        let baseline = op == "baseline";
        let planning = baseline || op.starts_with("plan-");
        let list = op.ends_with("-list");
        let retention = op.ends_with("retention") || list;
        if op.ends_with("-adopt") {
            return self.adopt(asset, master, name, planning, args);
        }
        let n = usize::from(retention) + 2 * usize::from(list) + usize::from(!planning);
        check(args.len() >= n)?;
        let (args, extra) = args.split_at(n);
        if !extra.is_empty() {
            check(
                matches!(op, "plan-cleanup" | "quarantine" | "restore-local")
                    && extra[0] == "--show-quarantine"
                    && extra.len() <= 9
                    && (extra.len() == 1 || self.z.get("ownerRecordName").is_some()),
            )?;
        }
        let mut elapsed_policy = None;
        let cutoff = if baseline {
            Some(u64::MAX)
        } else if retention {
            let now = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Failure)?
                    .as_millis(),
            )
            .map_err(|_| Failure)?;
            if let Some(spec) = args[0].strip_prefix("elapsed:") {
                check(!list)?;
                elapsed_policy = Some((&args[0], now / DAY_MS));
                Some(elapsed(spec, now)?)
            } else {
                let limit = args[0].parse::<u64>().map_err(|_| Failure)?;
                check(limit > 0 && limit <= now)?;
                Some(limit)
            }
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
        let mut manifest = Vec::new();
        if !extra.is_empty() {
            let mut files = Vec::new();
            let mut total = 0;
            let managed = parts.len();
            let selected = &extra[1..];
            for path in selected {
                filename(path)?;
                let lower = path.to_ascii_lowercase();
                let jpeg = lower.strip_suffix(".xmp").unwrap_or(&lower);
                check(
                    path.len() <= 120
                        && (jpeg.ends_with(".jpg") || jpeg.ends_with(".jpeg"))
                        && !parts.iter().any(|p| p.visible.eq_ignore_ascii_case(path))
                        && (jpeg == lower
                            || selected
                                .iter()
                                .any(|base| base.as_str() == &path[..path.len() - 4])),
                )?;
                parts.push(Component {
                    visible: path.clone(),
                    held: format!(".hold-{scope}.extra-{path}"),
                    identity: V::Null,
                    digest: String::new(),
                });
            }
            for (i, part) in parts.iter_mut().enumerate() {
                let (held, identity, digest, size) = part.observe(self.session)?;
                if i >= managed {
                    // A second managed receipt cannot be co-opted as a sidecar.
                    check(
                        !self.session.state["copies"]
                            .as_object()
                            .ok_or(Failure)?
                            .values()
                            .any(|copy| {
                                copy["ownership"]
                                    .as_array()
                                    .is_some_and(|ids| ids.contains(&identity))
                            }),
                    )?;
                    manifest.push(json!([part.visible, identity, digest, size]));
                    part.identity = identity;
                    part.digest = digest;
                }
                check(!held || !planning)?;
                files.push(json!({"name":part.visible,"bytes":size}));
                total += size;
            }
            self.session.result["quarantine"] =
                json!({"files":files,"bytes":total,"restoreFlag":"--restore"});
        }
        let binding = if manifest.is_empty() {
            V::Null
        } else {
            json!(hash(json!(manifest).to_string()))
        };
        let moving = matches!(op, "quarantine" | "restore-local");
        if moving {
            let previous = &self.session.state["holds"][&scope];
            check(
                (previous.is_null()
                    || previous.as_str() == Some(args[0].as_str())
                        && self.session.state["holdManifest"][&scope] == binding)
                    && (!previous.is_null() || self.session.state["heldCopies"][&key] != true),
            )?;
        }
        for part in &parts {
            check(
                !part.verify(self.session)?
                    || moving && !self.session.state["holds"][&scope].is_null(),
            )?;
        }
        if op == "restore-local" {
            self.session.stage("approval");
            check(self.session.state["holds"][&scope] == args[0])?;
        } else if self.z.get("ownerRecordName").is_some() && !baseline {
            // A missing shared member permits only reversible local quarantine.
            check(matches!(op, "plan-cleanup" | "quarantine"))?;
            let initial = text(&self.session.state["baselines"][&scope])?.to_owned();
            let version = self.inventory(asset, master, None, true)?;
            let proof = if binding.is_null() {
                hash(json!(["shared-prune", scope, initial, version]).to_string())
            } else {
                hash(json!(["explicit-mirror", scope, initial, version, binding]).to_string())
            };
            self.session.stage("approval");
            if planning {
                self.session.stage("planned");
                self.session.result["confirmation"] = json!(proof);
                return Ok(());
            }
            check(args[0] == proof)?;
            for part in &parts {
                part.verify(self.session)?;
            }
            check(self.inventory(asset, master, None, true)? == version)?;
            if !binding.is_null() {
                self.session.state["holdManifest"][&scope] = binding;
            }
            self.session.state["holds"][&scope] = json!(proof);
            self.session.state["heldCopies"][&key] = json!(true);
            self.session.save()?;
        } else {
            let version = self.selection(asset, master, cutoff)?;
            let proof = if list {
                let rows = self.lookup(&[master, asset])?;
                let original = &rows[0];
                let encoded = text(field(original, "filenameEnc"))?;
                let same = if original["fields"]["filenameEnc"]["type"] == "STRING" {
                    encoded == name
                } else {
                    B64.decode(encoded).is_ok_and(|v| v == name.as_bytes())
                };
                let bytes = args[1].parse::<u64>().map_err(|_| Failure)?;
                let millis = args[2].parse::<u64>().map_err(|_| Failure)?;
                check(
                    same && tag(&rows[1])? == version
                        && receipt["tag"] == tag(original)?
                        && number(&field(original, "resOriginalRes")["size"])? == bytes
                        && (millis == 0 || number(field(&rows[1], "assetDate"))? == millis),
                )?;
                hash(json!([scope, version, cutoff, bytes, millis]).to_string())
            } else if let Some(policy) = elapsed_policy {
                // Invalidate midnight approvals and never accept a legacy
                // cutoff proof for the wider elapsed-day selection.
                hash(json!(["elapsed-v1", scope, version, policy]).to_string())
            } else {
                hash(json!([scope, version, cutoff]).to_string())
            };
            self.session.stage("approval");
            if !planning {
                check(args.last() == Some(&proof))?;
            }
            if !retention && !baseline {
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
                Some((text(&receipt["tag"])?, &version, !retention && !baseline)),
            )?;
            for part in &parts {
                check(!part.verify(self.session)? || moving)?;
            }
            if planning {
                if retention || baseline {
                    self.session.state["baselines"][&scope] = json!(version);
                    self.session.pending = true;
                }
                if baseline {
                    self.session.stage("baseline");
                    return Ok(());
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
            if let Some(entries) = self.session.state["holdManifest"].as_object_mut() {
                entries.remove(&scope);
            }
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

#[cfg(test)]
mod age_tests {
    use super::*;

    #[test]
    fn elapsed_days_are_inclusive_and_snapshots_cannot_advance_time() {
        let now = 1_700_000_000_000;
        assert_eq!(elapsed("2:0:0", now).ok(), Some(now - 2 * DAY_MS + 1));
        assert_eq!(elapsed("0:0:0", now).ok(), Some(now + 1));
        assert_eq!(elapsed("0:1699999999:0", now).ok(), Some(now - 999));
        for spec in [
            "0:1700000001:0",
            "2:1:0",
            "36501:0:0",
            "-1:0:0",
            "0:0:1",
            "2:0:86401",
            "0:1:0:0",
        ] {
            assert!(elapsed(spec, now).is_err());
        }
    }
}

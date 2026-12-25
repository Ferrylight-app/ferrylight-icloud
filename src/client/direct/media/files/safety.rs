//! Single-item policies with action-bound approvals. Never infer deletion from absence.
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
fn missing(path: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(Failure),
    }
}
impl Component {
    fn stamp(&self, s: &mut Direct<'_>) -> Result<V> {
        check(self.verify(s)?)?;
        let m = fs::symlink_metadata(&self.held)?;
        check(m.is_file() && m.nlink() == 1 && self.identity == json!([m.dev(), m.ino()]))?;
        Ok(json!([m.uid(), m.ctime(), m.ctime_nsec(), m.len()]))
    }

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
fn directory_slot(library: &str, dev: u64, ino: u64, birth: std::time::Duration) -> String {
    hash(json!([library, dev, ino, birth.as_secs(), birth.subsec_nanos()]).to_string())
}

fn marker_id(slot: &str, token: &[u8; 32]) -> String {
    hash(json!([slot, token]).to_string())
}

fn validate_marker(
    slot: &str,
    token: Option<&[u8; 32]>,
    sealed: &V,
    create: bool,
) -> Result<Option<String>> {
    if let Some(token) = token {
        let id = marker_id(slot, token);
        check(sealed == &id)?;
        Ok(Some(id))
    } else {
        check(create && sealed.is_null())?;
        Ok(None)
    }
}

fn bind_directory(
    dir: &File,
    slot: &str,
    sealed: &V,
    create: bool,
    save: impl FnOnce(&str) -> Result<()>,
) -> Result<[u8; 32]> {
    use std::os::fd::AsRawFd;
    let name = c"user.ferrylight.review";
    let mut token = [0u8; 32];
    // SAFETY: the directory descriptor, terminated name and sized buffer
    // live through both calls. Never replace an existing marker.
    let n = unsafe {
        libc::fgetxattr(
            dir.as_raw_fd(),
            name.as_ptr(),
            token.as_mut_ptr().cast(),
            token.len(),
        )
    };
    if n < 0 {
        check(
            std::io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA)
                && validate_marker(slot, None, sealed, create)?.is_none(),
        )?;
        getrandom::getrandom(&mut token).map_err(|_| Failure)?;
        check(
            unsafe {
                libc::fsetxattr(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    token.as_ptr().cast(),
                    token.len(),
                    libc::XATTR_CREATE,
                )
            } == 0,
        )?;
        dir.sync_all()?;
        let id = marker_id(slot, &token);
        save(&id)?;
        // Read back the live attribute even when the save succeeded.
        let mut observed = [0u8; 32];
        // SAFETY: the live directory and output buffer cover this call.
        let size = unsafe {
            libc::fgetxattr(
                dir.as_raw_fd(),
                name.as_ptr(),
                observed.as_mut_ptr().cast(),
                observed.len(),
            )
        };
        check(size == 32 && observed == token)?;
    } else {
        check(n == 32)?;
        validate_marker(slot, Some(&token), sealed, false)?;
    }
    Ok(token)
}

// Key includes the authenticated library (profile, owner, service and zone).
// Keep the affected object blocked even if its version or directory changes.
fn review_attempts(state: &V) -> Result<Vec<(String, V)>> {
    let mut result = Vec::new();
    if !state["backupAttempts"].is_null() {
        for (key, row) in state["backupAttempts"].as_object().ok_or(Failure)? {
            check(
                row.as_array()
                    .is_some_and(|r| r.len() == 7 && r.iter().all(V::is_string))
                    && *key == hash(json!([row[4], row[0], row[3]]).to_string()),
            )?;
            result.push((key.clone(), row.clone()));
        }
    }
    Ok(result)
}

// Standalone trash has no local receipt and cannot be resolved by a
// retention proof. Bind its denial to the private zone, not the service URL.
fn trash_intent(zone: &V, asset: &str, master: &str, version: &str) -> (String, V) {
    let row = json!([hash(zone.to_string()), asset, master, version]);
    (hash(row.to_string()), row)
}

fn available(state: &V, library: &str, zone: &V, asset: &str, master: &str) -> Result<()> {
    if !state["trashPending"].is_null() {
        let scope = hash(zone.to_string());
        for (key, row) in state["trashPending"].as_object().ok_or(Failure)? {
            check(
                row.as_array()
                    .is_some_and(|r| r.len() == 4 && r.iter().all(V::is_string))
                    && *key == hash(row.to_string())
                    && (row[0] != scope || (row[1] != asset && row[2] != master)),
            )?;
        }
    }
    // Older policies only write in private PrimarySync. Widen denial across
    // service moves, never authorisation or resolution of a receipt.
    let primary = zone["zoneName"] == "PrimarySync" && zone.get("ownerRecordName").is_none();
    // A disconnected list or age operation is not permission to submit again.
    // Block the subject across versions, confirmations and destination changes.
    if !state["retentionPending"].is_null() {
        for (key, row) in state["retentionPending"].as_object().ok_or(Failure)? {
            check(
                row.as_array()
                    .is_some_and(|r| r.len() == 5 && r.iter().all(V::is_string))
                    && *key == hash(json!([row[0], row[1], row[3]]).to_string())
                    && ((!primary && row[0] != library) || (row[1] != asset && row[2] != master)),
            )?;
        }
    }
    // Pre-generation receipts cannot prove directory identity. Fence only
    // their subjects and require manual review; never bind them to a new inode.
    if !state["backupReview"].is_null() {
        for row in state["backupReview"]
            .as_object()
            .ok_or(Failure)?
            .values()
            .filter(|r| !r.is_null())
        {
            check(
                row.as_array()
                    .is_some_and(|r| r.len() == 4 && r.iter().all(V::is_string))
                    && row[0] != asset
                    && row[1] != master,
            )?;
        }
    }
    check(
        review_attempts(state)?
            .iter()
            .all(|(_, r)| (!primary && r[4] != library) || (r[0] != asset && r[1] != master)),
    )
}

impl Library<'_, '_> {
    // A transient exclusion only. Do not share sessions, plans, receipts, or
    // persistent denials. Bind before the final reads and hold through readback.
    // The logical private zone survives changes of service address and version.
    pub(in super::super) fn trash_guard(
        &mut self,
        kind: &str,
        record: &str,
    ) -> Result<std::os::unix::net::UnixListener> {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixListener},
        };
        check(!self.session.owner.is_empty())?;
        let key = hash(json!([self.session.owner, self.z, kind, record]).to_string());
        let addr =
            SocketAddr::from_abstract_name(format!("fl-trash-{key}")).map_err(|_| Failure)?;
        UnixListener::bind_addr(&addr).map_err(|_error| {
            #[cfg(test)]
            if let Some(peer) = self.session.peer {
                peer.guard_failure(kind, &_error);
            }
            self.session.stage("write-busy");
            Failure
        })
    }

    // A durable intent precedes each unlink. Only an armed position can
    // account for an absence after a crash between unlink and directory sync.
    fn finish_unlink(&mut self, dir: &File, parts: &[Component], scope: &str) -> Result<()> {
        let s = &mut *self.session;
        let mut log = s.state["unlinks"][scope].clone();
        let start = usize::try_from(number(&log["next"])?).map_err(|_| Failure)?;
        check(start <= parts.len() && array(&log["stamps"])?.len() == parts.len())?;
        for i in start..=parts.len() {
            s.result["unconfirmed"] = json!(parts.len() - i);
            s.stage("unlink-review");
            for part in &parts[..i] {
                check(missing(&part.visible)? && missing(&part.held)?)?;
            }
            if i == parts.len() {
                break;
            }
            let current = &parts[i];
            let gone = missing(&current.held)?;
            check(!gone || (log["armed"] == true && missing(&current.visible)?))?;
            for (j, p) in parts.iter().enumerate().skip(i + usize::from(gone)) {
                check(p.stamp(s)? == log["stamps"][j])?;
            }
            if !gone {
                log["armed"] = json!(true);
                s.state["unlinks"][scope] = log.clone();
                s.save()?;
                check(current.stamp(s)? == log["stamps"][i])?;
                s.active()?;
                fs::remove_file(&current.held)?;
            }
            dir.sync_all()?;
            check(missing(&current.visible)? && missing(&current.held)?)?;
            log["next"] = json!(i + 1);
            log["armed"] = json!(false);
            s.state["unlinks"][scope] = log.clone();
            s.save()?;
        }
        Ok(())
    }
    // The launcher consumes this local inventory over a private pipe. Every
    // mutation still requires the existing receipt and a fresh approval.
    pub(in super::super) fn policy_index(&mut self, kind: &str) -> Result<()> {
        let (targets, _) = self.discover(kind)?;
        self.session.result["targets"] = json!(targets);
        self.session.stage("inventory");
        Ok(())
    }

    fn discover(&mut self, kind: &str) -> Result<(Vec<V>, Vec<V>)> {
        let mut created = Vec::new();
        check(matches!(
            kind,
            "backup" | "active" | "trash" | "missing" | "adopt"
        ))?;
        let dir = File::open(".")?.metadata()?;
        check(dir.mode() & 0o077 == 0 && dir.uid() == unsafe { libc::getuid() })?;
        let directory = hash(json!([self.key, dir.dev(), dir.ino()]).to_string());
        let mut request = json!({"zoneID":self.z,"reverse":false,"desiredRecordTypes":["CPLAsset"],
            "desiredKeys":["masterRef","isExpunged","isHidden","isDeleted","assetDate"]});
        let mut tokens = HashSet::new();
        let mut assets = HashSet::new();
        let mut masters = HashSet::new();
        let mut items = Vec::new();
        loop {
            check(tokens.len() < 64)?;
            let response = self.post(
                "changes/zone",
                json!({"zones":[request],"resultsLimit":200}),
            )?;
            let page = one(&response["zones"])?;
            valid(page, &self.z)?;
            let token = text(&page["syncToken"])?;
            let rows = array(&page["records"])?;
            check(
                page["zoneID"] == self.z
                    && token.len() <= 4096
                    && tokens.insert(token.to_owned())
                    && rows.len() <= 200,
            )?;
            for row in rows {
                valid(row, &self.z)?;
                let a = id(text(&row["recordName"])?)?.to_owned();
                let m = id(text(&field(row, "masterRef")["recordName"])?)?.to_owned();
                check(
                    row["recordType"] == "CPLAsset"
                        && row["zoneID"] == self.z
                        && row["deleted"] != true
                        && field(row, "isExpunged") == 0
                        && assets.insert(a.clone())
                        && masters.insert(m.clone())
                        && matches!(field(row, "isHidden").as_u64(), Some(0 | 1))
                        && matches!(field(row, "isDeleted").as_u64(), Some(0 | 1)),
                )?;
                if field(row, "isHidden") == 0 && flag(row, "isDeleted")? == (kind == "trash") {
                    items.push((a, m));
                }
            }
            if !page["moreComing"].as_bool().ok_or(Failure)? {
                break;
            }
            request["syncToken"] = json!(token);
        }
        check(!assets.is_empty())?;
        let mut targets = Vec::new();
        let mut names = HashSet::new();
        if kind == "missing" {
            check(!items.is_empty() && self.z.get("ownerRecordName").is_some())?;
            if let Some(anchors) = self.session.state["mirrorAnchors"][directory].as_object() {
                for (a, row) in anchors {
                    if !assets.contains(a) && !masters.contains(text(&row[0])?) {
                        targets.push(json!([a, row[0], row[1]]));
                    }
                }
            }
        } else {
            for group in items.chunks(200) {
                let keys = group.iter().map(|(_, m)| m.as_str()).collect::<Vec<_>>();
                for ((a, m), row) in group.iter().zip(self.lookup(&keys)?) {
                    check(row["recordType"] == "CPLMaster" && row["zoneID"] == self.z)?;
                    let raw = text(field(&row, "filenameEnc"))?;
                    let name = if row["fields"]["filenameEnc"]["type"] == "STRING" {
                        raw.to_owned()
                    } else {
                        String::from_utf8(B64.decode(raw).map_err(|_| Failure)?)
                            .map_err(|_| Failure)?
                    };
                    filename(&name)?;
                    check(name.len() <= 120 && names.insert(name.clone()))?;
                    if kind == "adopt" && missing(&name)? {
                        continue;
                    }
                    targets.push(json!([a, m, name]));
                }
            }
        }
        if kind == "backup" {
            check(self.z["zoneName"] == "PrimarySync" && targets.len() <= 100)?;
            for item in &targets {
                let m = text(&item[1])?;
                let name = text(&item[2])?;
                if !missing(name)? {
                    continue;
                }
                self.ensure_available(text(&item[0])?, m)?;
                let row = &self.lookup(&[m])?[0];
                let mut sums = Vec::new();
                for resource in ["resOriginalRes", "resOriginalVidComplRes"] {
                    let r = field(row, resource);
                    if resource == "resOriginalVidComplRes" && r.is_null() {
                        break;
                    }
                    let (host, path) = signed(&r["downloadURL"])?;
                    let mut n = number(&r["size"])?;
                    check((1..=1 << 34).contains(&n))?;
                    let req = self.session.request("GET", host, path);
                    let mut response = self.session.send(req, &[])?;
                    check(
                        response.status().as_u16() == 200
                            && response
                                .headers()
                                .get("content-length")
                                .is_some_and(|x| x == n.to_string().as_str()),
                    )?;
                    let mut buf = [0; 65536];
                    let mut h = Sha256::new();
                    let mut input = response.body_mut().as_reader();
                    while n > 0 {
                        self.session.active()?;
                        let got = input.read(&mut buf)?;
                        check(got > 0 && got as u64 <= n)?;
                        h.update(&buf[..got]);
                        n -= got as u64;
                    }
                    sums.push(crate::hex(&h.finalize()));
                }
                check(missing(name)?)?;
                self.download(m, name, &sums[0], sums.get(1).map(String::as_str))?;
                self.session.save()?;
                created.push(item.clone());
            }
        }
        Ok((targets, created))
    }

    // Confirmation is private to this process. Never emit target names, tags,
    // component proofs or signed URLs in the machine-readable result.
    fn reviewed_plan(&mut self, batch: &[V], cutoff: &str) -> Result<Vec<String>> {
        let mut proofs = Vec::new();
        for row in batch {
            self.safety(
                "plan-retention",
                text(&row[0])?,
                text(&row[1])?,
                text(&row[2])?,
                &[cutoff.to_owned(), "--download-once".into()],
            )?;
            let proof = self
                .session
                .result
                .as_object_mut()
                .ok_or(Failure)?
                .remove("confirmation")
                .ok_or(Failure)?;
            check(self.session.result["stage"] == "planned")?;
            proofs.push(text(&proof)?.to_owned());
        }
        Ok(proofs)
    }

    // A rename keeps both the filesystem birth time and the random marker.
    // The marker alone grants nothing: only this profile's vault can bind it.
    pub(in super::super) fn ensure_available(&mut self, asset: &str, master: &str) -> Result<()> {
        if available(&self.session.state, &self.key, &self.z, asset, master).is_err() {
            self.session.stage("pending-review");
            self.session.result["unconfirmed"] = json!(1);
            return Err(Failure);
        }
        Ok(())
    }

    pub(in super::super) fn arm_trash(
        &mut self,
        asset: &str,
        master: &str,
        version: &str,
    ) -> Result<String> {
        self.ensure_available(asset, master)?;
        self.save_trash_link(asset, master, version)
    }

    pub(in super::super) fn save_trash_link(
        &mut self,
        asset: &str,
        master: &str,
        version: &str,
    ) -> Result<String> {
        let (key, row) = trash_intent(&self.z, asset, master, version);
        self.session.state["trashPending"][&key] = row;
        self.session.save()?;
        Ok(key)
    }

    pub(in super::super) fn clear_trash(&mut self, key: &str) -> Result<()> {
        self.session.state["trashPending"]
            .as_object_mut()
            .ok_or(Failure)?
            .remove(key)
            .ok_or(Failure)?;
        Ok(())
    }

    pub(in super::super) fn modification_refused(&self) -> bool {
        self.session.last_status == Some(403)
            || self.session.last_status == Some(409)
                && self.session.result["deleteFailure"] == "retry"
    }

    fn generation(&mut self, create: bool) -> Result<String> {
        let dir = File::open(".")?;
        let meta = dir.metadata()?;
        check(meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::getuid() })?;
        let birth = meta
            .created()?
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Failure)?;
        let slot = directory_slot(&self.key, meta.dev(), meta.ino(), birth);
        let sealed = self.session.state["backupDirectories"][&slot].clone();
        let marker = bind_directory(&dir, &slot, &sealed, create, |id| {
            self.session.state["backupDirectories"][&slot] = json!(id);
            self.session.save()
        })?;
        validate_marker(
            &slot,
            Some(&marker),
            &self.session.state["backupDirectories"][&slot],
            false,
        )?
        .ok_or(Failure)
    }

    fn finish_retention(&mut self, attempt: &str) -> Result<()> {
        self.session.state["retentionPending"]
            .as_object_mut()
            .ok_or(Failure)?
            .remove(attempt)
            .ok_or(Failure)?;
        self.session.save()
    }

    fn resolve_review(&mut self, attempt: &str, directory: &str) -> Result<()> {
        check(self.generation(false)? == directory)?;
        self.session.state["backupAttempts"]
            .as_object_mut()
            .ok_or(Failure)?
            .remove(attempt)
            .ok_or(Failure)?;
        self.session.save()?;
        self.session.result["unconfirmed"] = json!(0);
        Ok(())
    }

    pub(in super::super) fn review_backup(
        &mut self,
        ask: &mut dyn FnMut(&str) -> Option<String>,
    ) -> Result<()> {
        check(self.z["zoneName"] == "PrimarySync" && self.z.get("ownerRecordName").is_none())?;
        let meta = File::open(".")?.metadata()?;
        check(meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::getuid() })?;
        self.session.stage("directory");
        let directory = self.generation(true)?;
        self.session.result["completed"] = json!(0);
        let attempts = review_attempts(&self.session.state)?;
        let mut local = attempts
            .iter()
            .filter(|(_, r)| r[4] == self.key && r[5] == directory);
        if let Some((attempt, pending)) = local.next() {
            check(local.next().is_none())?;
            // Only a new tag and an explicit, independently verified trash
            // state can resolve an interrupted request. Never resend it.
            self.session.result["unconfirmed"] = json!(1);
            let a = text(&pending[0])?;
            let m = text(&pending[1])?;
            let name = text(&pending[2])?;
            let changed = self.selection(a, m, None)?;
            check(changed != text(&pending[3])?)?;
            let key = hash(json!([self.key, m, name]).to_string());
            let receipt = self.session.state["copies"][&key].clone();
            let scope =
                hash(json!([self.key, a, m, name, meta.dev(), meta.ino(), receipt]).to_string());
            check(self.session.state["attemptedDownloads"][&key] == scope && pending[6] == scope)?;
            self.safety(
                "plan-recovery-retention",
                a,
                m,
                name,
                &["1".into(), "--download-once".into()],
            )?;
            check(
                self.session.result["stage"] == "skipped" && self.selection(a, m, None)? == changed,
            )?;
            self.resolve_review(attempt, &directory)?;
            self.session.stage("reconciled");
            return Ok(());
        }
        let (listing, created) = self.discover("backup")?;
        self.session.result["total"] = json!(created.len());
        self.session.result["skipped"] = json!(listing.len() - created.len());
        if created.is_empty() {
            self.session.stage("skipped");
            return Ok(());
        }
        let day = || -> Result<u64> {
            let seconds = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Failure)?
                .as_secs();
            Ok(seconds / 86400 * DAY_MS)
        };
        let limit = day()?;
        let cutoff = limit.to_string();
        let proofs = self.reviewed_plan(&created, &cutoff)?;
        let approval = hash(json!(["review-backup-v1", directory, listing, proofs]).to_string());
        self.session.stage("approval");
        let answer=self.session.prompt(ask,&format!("Review {} new originals in the private directory. To move their cloud assets to Recently Deleted type {}",created.len(),approval))?;
        check(
            answer.as_str() == approval && day()? == limit && self.generation(false)? == directory,
        )?;
        check(self.discover("active")?.0 == listing)?;
        check(self.reviewed_plan(&created, &cutoff)? == proofs)?;
        for (i, (row, proof)) in created.iter().zip(proofs).enumerate() {
            check(day()? == limit && self.generation(false)? == directory)?;
            self.safety(
                "apply-reviewed",
                text(&row[0])?,
                text(&row[1])?,
                text(&row[2])?,
                &[cutoff.clone(), proof, "--download-once".into()],
            )?;
            self.session.result["completed"] = json!(i + 1);
        }
        self.session.stage("retained");
        Ok(())
    }
    // Traverse the whole feed without advancing the user's incremental cursor.
    // One explicit asset per approval. Refuse ambiguous, filtered or partial pages.
    fn selection(&mut self, asset: &str, master: &str, cutoff: Option<u64>) -> Result<String> {
        self.inventory(asset, master, cutoff, false, None)
    }

    fn inventory(
        &mut self,
        asset: &str,
        master: &str,
        cutoff: Option<u64>,
        missing: bool,
        mut mirror: Option<&mut Vec<String>>,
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
                if let Some(ids) = mirror.as_mut() {
                    check(
                        row["deleted"] != true
                            && field(row, "isExpunged") == 0
                            && field(row, "isDeleted") == 0
                            && matches!(field(row, "isHidden").as_i64(), Some(0 | 1)),
                    )?;
                    ids.push(id(text(&field(row, "masterRef")["recordName"])?)?.to_owned());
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

    // First shared mirror only. Never classify an unreadable or partial
    // inventory as a set of orphans. Bind names and byte identities twice.
    fn mirror_snapshot(
        &mut self,
        asset: &str,
        master: &str,
        mirror: &str,
    ) -> Result<(String, String, Vec<Component>)> {
        let mut ids = Vec::new();
        let version = self.inventory(asset, master, Some(u64::MAX), false, Some(&mut ids))?;
        ids.sort();
        check(!ids.is_empty() && !ids.windows(2).any(|p| p[0] == p[1]))?;
        let keys = ids.iter().map(String::as_str).collect::<Vec<_>>();
        let mut protected = std::collections::BTreeSet::new();
        let mut protected_files = std::collections::BTreeSet::new();
        for batch in keys.chunks(200) {
            for row in self.lookup(batch)? {
                check(row["recordType"] == "CPLMaster" && row["zoneID"] == self.z)?;
                let raw = text(field(&row, "filenameEnc"))?;
                let file = if row["fields"]["filenameEnc"]["type"] == "STRING" {
                    raw.to_owned()
                } else {
                    String::from_utf8(B64.decode(raw).map_err(|_| Failure)?).map_err(|_| Failure)?
                };
                filename(&file)?;
                // Exact relative names on a case-sensitive mirror. Resolve the
                // actual directory entries too, for case-insensitive filesystems.
                let mut names = vec![file.clone()];
                if !field(&row, "resOriginalVidComplRes").is_null() {
                    names.push(format!("{file}.mov"));
                }
                for n in names {
                    for path in [n.clone(), format!("{n}.xmp")] {
                        if !missing(&path)? {
                            let meta = fs::symlink_metadata(&path)?;
                            check(
                                meta.is_file()
                                    && meta.nlink() == 1
                                    && meta.uid() == File::open(".")?.metadata()?.uid(),
                            )?;
                            protected_files.insert((meta.dev(), meta.ino()));
                        }
                    }
                    protected.insert(format!("{n}.xmp"));
                    protected.insert(n);
                }
            }
        }
        let mut parts = Vec::new();
        let mut files = std::collections::BTreeMap::new();
        for entry in fs::read_dir(".")? {
            let path = entry?.file_name().into_string().map_err(|_| Failure)?;
            let prefix = format!(".hold-{mirror}.adopt-");
            let resumed = self.session.state["adoptedMirrors"][&mirror]["stage"] == "moving";
            let path = if resumed {
                path.strip_prefix(&prefix).unwrap_or(&path).to_owned()
            } else {
                path
            };
            let lower = path.to_ascii_lowercase();
            let media = lower.strip_suffix(".xmp").unwrap_or(&lower);
            if path.starts_with('.')
                || !matches!(
                    media.rsplit_once('.').map(|(_, e)| e),
                    Some(
                        "3g2"
                            | "3gp"
                            | "arw"
                            | "avi"
                            | "avif"
                            | "bmp"
                            | "cr2"
                            | "cr3"
                            | "crw"
                            | "dng"
                            | "gif"
                            | "heic"
                            | "heif"
                            | "jpeg"
                            | "jpg"
                            | "jxl"
                            | "m4v"
                            | "mov"
                            | "mp4"
                            | "mpeg"
                            | "mpg"
                            | "nef"
                            | "nrf"
                            | "nrw"
                            | "orf"
                            | "pef"
                            | "png"
                            | "raf"
                            | "rw2"
                            | "tif"
                            | "tiff"
                            | "webp"
                    )
                )
                || protected.contains(&path)
            {
                continue;
            }
            filename(&path)?;
            check(path.len() <= 120)?;
            // Match the entry itself. The base may be protected while a distinct
            // mixed-case sidecar is an orphan on a case-sensitive filesystem.
            if !missing(&path)? {
                let meta = fs::symlink_metadata(&path)?;
                check(meta.is_file() && meta.nlink() == 1)?;
                if protected_files.contains(&(meta.dev(), meta.ino())) {
                    continue;
                }
            } else if !resumed {
                return Err(Failure);
            }
            let mut part = Component {
                visible: path.clone(),
                held: format!(".hold-{mirror}.adopt-{path}"),
                identity: V::Null,
                digest: String::new(),
            };
            let (held, identity, digest, size) = part.observe(self.session)?;
            check(
                (!held || resumed)
                    && self.session.state["copies"]
                        .as_object()
                        .is_none_or(|copies| {
                            !copies.values().any(|c| {
                                c["ownership"]
                                    .as_array()
                                    .is_some_and(|v| v.contains(&identity))
                            })
                        }),
            )?;
            files.insert(path, json!([identity, digest, size]));
            part.identity = identity;
            part.digest = digest;
            parts.push(part);
        }
        parts.sort_by(|x, y| x.visible.cmp(&y.visible));
        Ok((
            version,
            hash(json!([mirror, ids, protected, files]).to_string()),
            parts,
        ))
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
        let restore = !planning && args.len() == 2 && args[1] == "--restore-adoption";
        check(restore || args.len() == usize::from(!planning))?;
        let key = hash(json!([self.key, master, name]).to_string());
        let dir = File::open(".")?;
        let meta = dir.metadata()?;
        let mirror = hash(json!([self.key, meta.dev(), meta.ino()]).to_string());
        let mut log = self.session.state["adoptedMirrors"][&mirror].clone();
        let resumed = log["stage"] == "moving";
        if restore {
            check(
                (resumed || log["stage"] == "adopted" || log["stage"] == "restoring")
                    && log["proof"] == args[0]
                    && log["key"] == key
                    && log["asset"] == asset,
            )?;
            let mut rollback = Vec::new();
            for entry in array(&log["entries"])? {
                let visible = text(&entry[0])?.to_owned();
                filename(&visible)?;
                let part = Component {
                    held: format!(".hold-{mirror}.adopt-{visible}"),
                    visible,
                    identity: entry[1].clone(),
                    digest: text(&entry[2])?.to_owned(),
                };
                check(part.verify(self.session)? || log["stage"] != "adopted")?;
                rollback.push(part);
            }
            log["stage"] = json!("restoring");
            self.session.state["adoptedMirrors"][&mirror] = log;
            self.session.save()?;
            for part in rollback {
                part.place(self.session, &dir, false)?;
            }
            self.session.state["adoptedMirrors"][mirror] = json!(true);
            self.session.pending = true;
            self.session.stage("restored-local");
            return Ok(());
        }
        check(
            self.session.state["copies"][&key].is_null()
                && self.session.state["heldCopies"][&key] != true
                && log["stage"] != "restoring"
                && (!resumed || !planning && log["proof"] == args[0]),
        )?;
        let bootstrap = self.z.get("ownerRecordName").is_some() && (log.is_null() || resumed);
        let (version, binding, unmatched) = if bootstrap {
            self.mirror_snapshot(asset, master, &mirror)?
        } else {
            (
                self.selection(asset, master, Some(u64::MAX))?,
                String::new(),
                Vec::new(),
            )
        };
        check(!unmatched.iter().any(|p| p.visible == name))?;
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
        if bootstrap {
            let (again, proof, _) = self.mirror_snapshot(asset, master, &mirror)?;
            check(version == again && proof == binding)?;
        } else {
            check(self.selection(asset, master, Some(u64::MAX))? == version)?;
        }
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
        let proof = hash(json!(["adopt-v2", scope, version, binding]).to_string());
        self.session.stage("approval");
        if planning {
            self.session.result["confirmation"] = json!(proof);
            self.session.stage("planned");
        } else {
            check(args[0] == proof)?;
            self.reserve_receipt(&key)?;
            if bootstrap {
                for part in &unmatched {
                    check(!part.verify(self.session)? || resumed)?;
                }
                let entries = unmatched
                    .iter()
                    .map(|p| json!([p.visible, p.identity, p.digest]))
                    .collect::<Vec<_>>();
                self.session.state["adoptedMirrors"][&mirror] = json!({"stage":"moving","proof":proof,"key":key,"asset":asset,"entries":entries});
                self.session.save()?;
                for batch in unmatched.chunks(32) {
                    for part in batch {
                        check(!part.verify(self.session)? || resumed)?;
                    }
                    for part in batch {
                        part.place(self.session, &dir, true)?;
                    }
                }
                self.session.state["adoptedMirrors"][&mirror]["stage"] = json!("adopted");
            }
            if self.z.get("ownerRecordName").is_some() {
                self.session.state["mirrorAnchors"][mirror.clone()][asset] = json!([master, name]);
            }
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
        let reconcile = op == "reconcile-retention";
        if reconcile {
            check(
                args.is_empty()
                    && meta.uid() == unsafe { libc::getuid() }
                    && self.z.get("ownerRecordName").is_none(),
            )?;
        }
        let baseline = op == "baseline";
        let planning = reconcile || baseline || op.starts_with("plan-");
        let list = op.ends_with("-list");
        let review = op == "apply-reviewed";
        let retention = !reconcile && op.ends_with("retention") || list || review;
        if op.ends_with("-adopt") {
            return self.adopt(asset, master, name, planning, args);
        }
        let n = usize::from(retention) + 2 * usize::from(list) + usize::from(!planning);
        check(args.len() >= n)?;
        let (args, extra) = args.split_at(n);
        let unlink = extra == ["--unlink-trash"];
        let once = extra == ["--download-once"];
        check(!review || once)?;
        if once {
            check(retention && !list)?;
        } else if unlink {
            check(
                self.z["zoneName"] == "PrimarySync" && matches!(op, "plan-cleanup" | "quarantine"),
            )?;
        } else if !extra.is_empty() {
            check(
                matches!(op, "plan-cleanup" | "quarantine" | "restore-local")
                    && extra[0] == "--show-quarantine"
                    && extra.len() <= 9
                    && (extra.len() == 1 || self.z.get("ownerRecordName").is_some()),
            )?;
        }
        let _guards = if (retention && !planning) || reconcile {
            Some((
                self.trash_guard("asset", asset)?,
                self.trash_guard("master", master)?,
            ))
        } else {
            None
        };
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
        if !once && !unlink && !extra.is_empty() {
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
        let recovery = !self.session.state["unlinks"][&scope].is_null();
        if recovery {
            self.session.stage("unlink-review");
            self.session.result["unconfirmed"] = json!(parts
                .len()
                .saturating_sub(number(&self.session.state["unlinks"][&scope]["next"])? as usize));
            check(
                unlink && !planning && self.session.state["unlinks"][&scope]["proof"] == args[0],
            )?;
        }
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
                recovery
                    || !part.verify(self.session)?
                    || moving && !self.session.state["holds"][&scope].is_null(),
            )?;
        }
        if reconcile {
            self.session.stage("pending-review");
            let mut found = None;
            for (key, row) in self.session.state["retentionPending"]
                .as_object()
                .ok_or(Failure)?
            {
                check(
                    row.as_array()
                        .is_some_and(|r| r.len() == 5 && r.iter().all(V::is_string))
                        && *key == hash(json!([row[0], row[1], row[3]]).to_string()),
                )?;
                if row[1] == asset || row[2] == master {
                    check(
                        found.is_none()
                            && row[0] == self.key
                            && row[1] == asset
                            && row[2] == master
                            && row[4] == scope,
                    )?;
                    found = Some((key.clone(), text(&row[3])?.to_owned()));
                }
            }
            let (attempt, prior) = found.ok_or(Failure)?;
            // Prove the desired state, not who caused it. No modify or new approval.
            let changed = self.selection(asset, master, None)?;
            check(changed != prior)?;
            self.verify_remote(
                master,
                asset,
                &parts[0].digest,
                receipt["motion"].as_str(),
                Some((text(&receipt["tag"])?, &changed, true)),
            )?;
            check(self.selection(asset, master, None)? == changed)?;
            for part in &parts {
                check(!part.verify(self.session)?)?;
            }
            self.finish_retention(&attempt)?;
            self.session.stage("reconciled");
            return Ok(());
        }
        let attempted = once && self.session.state["attemptedDownloads"][&key] == scope;
        // Internal readback only: review_backup matched the exact attempt and
        // directory. Never return an approval or modify from this path.
        let readback = op == "plan-recovery-retention";
        check(!readback || attempted)?;
        if attempted {
            if !readback {
                self.ensure_available(asset, master)?;
            }
            // An already downloaded item is ineligible for another automatic
            // write. Re-read both copies for completed or legacy attempts.
            check(planning)?;
            let current = self.lookup(&[asset])?;
            let deleted = flag(&current[0], "isDeleted")?;
            let version = self.selection(asset, master, if deleted { None } else { cutoff })?;
            self.verify_remote(
                master,
                asset,
                &parts[0].digest,
                receipt["motion"].as_str(),
                Some((text(&receipt["tag"])?, &version, deleted)),
            )?;
            for part in &parts {
                check(!part.verify(self.session)?)?;
            }
            self.session.stage("skipped");
            return Ok(());
        }
        if op == "restore-local" {
            self.session.stage("approval");
            check(self.session.state["holds"][&scope] == args[0])?;
        } else if self.z.get("ownerRecordName").is_some() && !baseline {
            // A missing shared member permits only reversible local quarantine.
            check(matches!(op, "plan-cleanup" | "quarantine"))?;
            let initial = text(&self.session.state["baselines"][&scope])?.to_owned();
            let version = self.inventory(asset, master, None, true, None)?;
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
            check(self.inventory(asset, master, None, true, None)? == version)?;
            if !binding.is_null() {
                self.session.state["holdManifest"][&scope] = binding;
            }
            self.session.state["holds"][&scope] = json!(proof);
            self.session.state["heldCopies"][&key] = json!(true);
            self.session.save()?;
        } else {
            let version = self.selection(asset, master, cutoff)?;
            let proof = if unlink {
                hash(json!(["unlink-trash-v1", scope, version]).to_string())
            } else if once {
                hash(json!(["download-once-v1", scope, version, cutoff]).to_string())
            } else if list {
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
            if retention && planning {
                self.ensure_available(asset, master)?;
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
                check(recovery || !part.verify(self.session)? || moving)?;
            }
            if planning {
                if retention || baseline {
                    self.session.state["baselines"][&scope] = json!(version);
                    self.session.pending = true;
                }
                if baseline {
                    if self.z.get("ownerRecordName").is_some() {
                        let directory = hash(json!([self.key, meta.dev(), meta.ino()]).to_string());
                        self.session.state["mirrorAnchors"][directory][asset] =
                            json!([master, name]);
                    }
                    self.session.stage("baseline");
                    return Ok(());
                }
                self.session.stage("planned");
                self.session.result["confirmation"] = json!(proof);
                return Ok(());
            }
            if retention {
                check(self.session.state["baselines"][&scope] == version)?;
                self.ensure_available(asset, master)?;
                let attempt = hash(json!([self.key, asset, version]).to_string());
                let directory = if review {
                    self.generation(false)?
                } else {
                    String::new()
                };
                if once {
                    self.session.state["attemptedDownloads"][&key] = json!(scope);
                }
                if review {
                    self.session.state["backupAttempts"][&attempt] =
                        json!([asset, master, name, version, self.key, directory, scope]);
                    self.session.result["unconfirmed"] = json!(1);
                } else {
                    // Save the once marker and the subject fence together.
                    // A marker alone cannot block a different policy or path.
                    self.session.state["retentionPending"][&attempt] =
                        json!([self.key, asset, master, version, scope]);
                }
                self.session.save()?;
                if review {
                    check(self.generation(false)? == directory)?;
                }
                let ack = self.modify(asset, &version, "CPLAsset", "isDeleted", json!(1));
                // Only an explicit refusal or retryable conflict proves that
                // no update occurred. A missing reply must leave the fence up.
                if !review && ack.is_err() && self.modification_refused() {
                    self.finish_retention(&attempt)?;
                    self.session.stage("records/modify");
                }
                let ack = ack?;
                let changed = self.selection(asset, master, None)?;
                check(changed == tag(&ack)?)?;
                self.verify_remote(
                    master,
                    asset,
                    &parts[0].digest,
                    receipt["motion"].as_str(),
                    Some((text(&receipt["tag"])?, &changed, true)),
                )?;
                if review {
                    for part in &parts {
                        check(!part.verify(self.session)?)?;
                    }
                    self.resolve_review(&attempt, &directory)?;
                } else {
                    self.finish_retention(&attempt)?;
                }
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
        if !recovery {
            for part in &parts {
                part.place(self.session, &dir, hold)?;
            }
            if unlink {
                let stamps = parts
                    .iter()
                    .map(|p| p.stamp(self.session))
                    .collect::<Result<Vec<_>>>()?;
                self.session.state["unlinks"][&scope] =
                    json!({"next":0,"armed":false,"proof":args[0],"stamps":stamps});
                self.session.save()?;
            }
        }
        if unlink {
            self.finish_unlink(&dir, &parts, &scope)?;
            self.session.state["unlinks"]
                .as_object_mut()
                .ok_or(Failure)?
                .remove(&scope);
            self.session.state["copies"]
                .as_object_mut()
                .ok_or(Failure)?
                .remove(&key);
            self.session.state["baselines"]
                .as_object_mut()
                .ok_or(Failure)?
                .remove(&scope);
        }
        if !hold || unlink {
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
        if unlink {
            self.session
                .result
                .as_object_mut()
                .ok_or(Failure)?
                .remove("unconfirmed");
        }
        self.session.stage(if unlink {
            "deleted-local"
        } else if hold {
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

#[cfg(test)]
mod review_tests {
    use super::*;
    #[test]
    fn generation_identity() {
        use std::time::Duration;
        let slot = directory_slot("library", 5, 17, Duration::new(1, 1));
        let renamed = directory_slot("library", 5, 17, Duration::new(1, 1));
        let recycled = directory_slot("library", 5, 17, Duration::new(1, 2));
        let marker = [42; 32];
        let id = marker_id(&slot, &marker);
        let sealed = json!(id);
        assert_eq!(renamed, slot);
        assert_ne!(slot, recycled);
        for create in [true, false] {
            assert_eq!(
                validate_marker(&renamed, Some(&marker), &sealed, create)
                    .ok()
                    .flatten(),
                Some(id.clone())
            );
            assert!(validate_marker(&slot, None, &sealed, create).is_err());
            assert!(validate_marker(&slot, Some(&[43; 32]), &sealed, create).is_err());
            assert!(validate_marker(&recycled, Some(&marker), &sealed, create).is_err());
            assert!(validate_marker(&recycled, Some(&marker), &V::Null, create).is_err());
        }
        assert!(matches!(
            validate_marker(&recycled, None, &V::Null, true),
            Ok(None)
        ));
        assert!(validate_marker(&recycled, None, &V::Null, false).is_err());
        assert_ne!(marker_id(&slot, &marker), marker_id(&recycled, &marker));
    }

    #[test]
    fn orphan_marker_is_never_claimed() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::DirBuilderExt;
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(crate::hex(&nonce));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = File::open(&path).unwrap();
        let mut called = false;
        assert!(bind_directory(&dir, "slot", &V::Null, true, |_| {
            called = true;
            Err(Failure)
        })
        .is_err());
        assert!(called);
        let read = || {
            let mut buffer = [0u8; 32];
            // SAFETY: directory fd and exact sized buffer remain live.
            assert_eq!(
                unsafe {
                    libc::fgetxattr(
                        dir.as_raw_fd(),
                        c"user.ferrylight.review".as_ptr(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                    )
                },
                32
            );
            buffer
        };
        let original = read();
        for create in [false, true] {
            assert!(
                bind_directory(&dir, "slot", &V::Null, create, |_| panic!("orphan adopted"))
                    .is_err()
            );
            assert_eq!(read(), original);
        }
        fs::remove_dir(path).unwrap();
    }

    #[test]
    fn trash_proof_requires_the_original_master_even_at_the_same_version() {
        let missing = json!({"fields":{"isDeleted":{"value":0}}});
        assert!(trash_master(&missing).is_err());
        assert!(update_proof("trash", "lib", "a", "v", None).is_err());
        for value in [V::Null, json!(""), json!("bad/id")] {
            assert!(
                trash_master(&json!({"fields":{"masterRef":{"value":{"recordName":value}}}}))
                    .is_err()
            );
        }
        let row = json!({"fields":{"masterRef":{"value":{"recordName":"m"}}}});
        let original =
            update_proof("trash", "lib", "a", "v", Some(trash_master(&row).unwrap())).unwrap();
        assert_eq!(
            original,
            hash(json!(["trash", "lib", "a", "v", "m"]).to_string())
        );
        assert_ne!(
            original,
            hash(json!(["trash", "lib", "a", "v"]).to_string())
        );
        for (library, asset, version, master) in [
            ("lib", "a", "v", "new"),
            ("other", "a", "v", "m"),
            ("lib", "b", "v", "m"),
            ("lib", "a", "next", "m"),
        ] {
            assert_ne!(
                original,
                update_proof("trash", library, asset, version, Some(master)).unwrap()
            );
        }
        for action in ["restore", "hide", "unhide"] {
            assert_eq!(
                update_proof(action, "lib", "a", "v", None).unwrap(),
                hash(json!([action, "lib", "a", "v"]).to_string())
            );
        }
    }

    use std::cell::RefCell;
    struct Memory {
        mode: &'static str,
        saved: RefCell<Option<String>>,
    }
    impl Host for Memory {
        fn store(&self, data: &str) -> Result<()> {
            check(self.mode != "error")?;
            check(self.mode != "fail-next" || self.saved.borrow().is_none())?;
            if self.mode != "lost" {
                *self.saved.borrow_mut() = Some(data.to_owned());
            }
            Ok(())
        }
        fn load(&self) -> Result<Option<String>> {
            Ok(self.saved.borrow().clone())
        }
        fn clear(&self) -> Result<()> {
            panic!("unexpected clear")
        }
    }

    #[test]
    fn private_baseline_survives_restart_without_publishing_a_delta() {
        for prior in [None, Some("existing")] {
            for mode in ["error", "lost", "fail-next", "ok"] {
                let host = Memory {
                    mode,
                    saved: RefCell::new(None),
                };
                let mut session = Direct::new(&host, "fixture", None).unwrap();
                session.state["cookie"] = json!("synthetic");
                if let Some(token) = prior {
                    session.state["cursors"]["library"] = json!(token);
                }
                let mut lib = Library {
                    session: &mut session,
                    z: json!({"zoneName":"PrimarySync"}),
                    key: "library".into(),
                    first_cursor: None,
                    diagnostic: None,
                    samples: BTreeMap::new(),
                };
                if prior.is_none() {
                    assert!(lib.prepare_cursor(|_| Err(Failure)).is_err());
                    assert!(lib.session.state["cursors"].get("library").is_none());
                }
                lib.prepare_cursor(|_| {
                    assert!(prior.is_none());
                    Ok(AssetDelta {
                        next: "start".into(),
                        changes: json!({"old":null}),
                        reset: true,
                    })
                })
                .unwrap();
                assert!(!lib.session.pending);
                assert!(host.load().unwrap().is_none());
                let attempt = lib.arm_trash("a", "m", "v");
                assert!(lib.session.result.get("changes").is_none());
                assert!(lib.session.result.get("reset").is_none());
                if matches!(mode, "error" | "lost") {
                    assert!(attempt.is_err());
                    assert!(host.load().unwrap().is_none());
                    continue;
                }
                let key = attempt.unwrap();
                let start = prior.unwrap_or("start");
                let stored = || serde_json::from_str::<V>(&host.load().unwrap().unwrap()).unwrap();
                assert_eq!(stored()["cursors"]["library"], start);
                assert!(stored()["trashPending"][&key].is_array());
                let delta = AssetDelta {
                    next: "end".into(),
                    changes: json!({"a":{"tag":"after","favorite":false,"trash":true,"hidden":false}}),
                    reset: false,
                };
                assert!(delta.verify("a", "wrong", "trash", true, "trash").is_err());
                assert!(delta.verify("a", "after", "trash", false, "trash").is_err());
                assert!(!lib.session.pending);
                assert_eq!(lib.session.state["cursors"]["library"], start);
                if mode == "fail-next" {
                    let row = json!({"fields":{"masterRef":{"value":{"recordName":"other"}}}});
                    assert!(lib.verify_trash_link("a", "v", "m", &row).is_err());
                    assert_eq!(lib.session.result["stage"], "save");
                    lib.session.state = stored();
                    assert!(lib.ensure_available("a", "third").is_err());
                    assert!(lib.ensure_available("alias", "m").is_err());
                    assert_eq!(stored()["trashPending"].as_object().unwrap().len(), 1);
                    assert!(lib.ensure_available("remaining", "untouched").is_ok());
                    assert_eq!(lib.session.state["cursors"]["library"], start);
                    assert!(lib.session.result.get("changes").is_none());
                    assert!(lib.session.result.get("reset").is_none());
                    continue;
                }
                delta.verify("a", "after", "trash", true, "trash").unwrap();
                lib.clear_trash(&key).unwrap();
                lib.publish_delta(delta);
                assert!(lib.session.pending);
                assert_eq!(lib.session.result["stage"], "delta");
                assert_eq!(lib.session.result["reset"], false);
                assert_eq!(lib.session.result["changes"]["a"]["tag"], "after");
                assert!(lib.session.result["changes"].get("old").is_none());
                // Before delivery the durable cursor and denial must still be replayable.
                assert_eq!(stored()["cursors"]["library"], start);
                assert!(stored()["trashPending"][&key].is_array());
                lib.session.save().unwrap();
                assert_eq!(stored()["cursors"]["library"], "end");
                assert!(stored()["trashPending"].get(key.as_str()).is_none());
            }
        }
    }

    #[test]
    fn preflight_conflict_sends_nothing_and_does_not_arm() {
        let good = json!({"recordName":"a","recordType":"CPLAsset","recordChangeTag":"v",
            "fields":{"isExpunged":{"value":0},"masterRef":{"value":{"recordName":"m"}}}});
        let mut missing = good.clone();
        missing["fields"]
            .as_object_mut()
            .unwrap()
            .remove("masterRef");
        let mut changed = good.clone();
        changed["fields"]["masterRef"]["value"]["recordName"] = json!("other");
        let mut newer = good.clone();
        newer["recordChangeTag"] = json!("next");
        let mut unrelated = missing.clone();
        unrelated["recordName"] = json!("b");
        let gone = json!({"recordName":"a","deleted":true});
        for (feed, lookup, allowed) in [
            (vec![&good], &good, true),
            (vec![&good, &good], &good, true),
            (vec![&unrelated], &unrelated, true),
            (vec![&good], &missing, false),
            (vec![&good], &changed, false),
            (vec![&good], &newer, false),
            (vec![&missing], &good, false),
            (vec![&changed, &good], &good, false),
            (vec![&good, &changed], &good, false),
            (vec![&newer, &good], &good, false),
            (vec![&gone, &good], &good, false),
        ] {
            for prior in [false, true] {
                let host = Memory {
                    mode: "ok",
                    saved: RefCell::new(None),
                };
                let mut session = Direct::new(&host, "fixture", None).unwrap();
                session.state["cookie"] = json!("synthetic");
                if prior {
                    session.state["cursors"]["library"] = json!("prior");
                }
                let mut lib = Library {
                    session: &mut session,
                    z: json!({"zoneName":"PrimarySync"}),
                    key: "library".into(),
                    first_cursor: None,
                    diagnostic: None,
                    samples: BTreeMap::new(),
                };
                lib.arm_trash("old", "held", "v0").unwrap();
                let before = lib.session.state.clone();
                let saved = host.load().unwrap();
                let mut reads = 0usize;
                let mut sends = 0usize;
                let target = TrashCheck {
                    asset: "a",
                    master: "m",
                    version: "v",
                };
                let outcome = lib.submit_update(
                    Some(target),
                    |client, phase| {
                        reads += 1;
                        let Some(DeltaCheck::Before(t)) = phase else {
                            panic!("missing preflight")
                        };
                        for row in &feed {
                            t.before(row)?;
                        }
                        client.delta_change(lookup, phase)?;
                        Ok(AssetDelta {
                            next: "start".into(),
                            changes: json!({"old": null}),
                            reset: true,
                        })
                    },
                    |_| {
                        sends += 1;
                        Ok(json!({}))
                    },
                );
                let sent = prior || allowed;
                assert_eq!(outcome.is_ok(), sent);
                assert_eq!(reads, usize::from(!prior));
                assert_eq!(sends, usize::from(sent));
                assert!(!lib.session.pending);
                assert!(lib.session.result.get("changes").is_none());
                assert!(lib.session.result.get("reset").is_none());
                if !sent {
                    assert_eq!(lib.session.state, before);
                    assert_eq!(host.load().unwrap(), saved);
                    assert!(lib.ensure_available("a", "m").is_ok());
                    assert!(lib.ensure_available("alias", "other").is_ok());
                } else {
                    assert_eq!(
                        lib.session.state["cursors"]["library"],
                        if prior { "prior" } else { "start" }
                    );
                    assert!(lib.ensure_available("alias", "m").is_err());
                }
                assert!(lib.ensure_available("old", "third").is_err());
                assert!(lib.ensure_available("alias", "held").is_err());
                assert!(lib.ensure_available("remaining", "untouched").is_ok());
            }
        }
    }

    #[test]
    fn final_delta_checks_the_link_before_releasing_any_denial() {
        for observed in [None, Some("m"), Some("replacement")] {
            let host = Memory {
                mode: "ok",
                saved: RefCell::new(None),
            };
            let mut session = Direct::new(&host, "fixture", None).unwrap();
            session.state = json!({"cookie":"synthetic", "unverified":{"proof":true}, "cursors":{"library":"prior"}});
            let mut lib = Library {
                session: &mut session,
                z: json!({"zoneName":"PrimarySync"}),
                key: "library".into(),
                first_cursor: None,
                diagnostic: None,
                samples: BTreeMap::new(),
            };
            let target = TrashCheck {
                asset: "a",
                version: "before",
                master: "m",
            };
            let key = lib.arm_trash("a", "m", "before").unwrap();
            let mut row = json!({"recordName":"a","recordType":"CPLAsset","recordChangeTag":"after",
                "fields":{"isDeleted":{"value":1},"masterRef":{"value":{"recordName":"m"}}}});
            lib.verify_trash_link("a", "before", "m", &row).unwrap();
            if let Some(value) = observed {
                row["fields"]["masterRef"]["value"]["recordName"] = json!(value);
            } else {
                row["fields"].as_object_mut().unwrap().remove("masterRef");
            }
            let public = json!({"tag":"after","favorite":false,"trash":true,"hidden":false});
            assert_eq!(lib.delta_change(&row, None).unwrap(), public);
            let mut unrelated = row.clone();
            unrelated["recordName"] = json!("unrelated");
            assert_eq!(
                lib.delta_change(&unrelated, Some(DeltaCheck::After(target)))
                    .unwrap(),
                public
            );
            let outcome = lib.delta_change(&row, Some(DeltaCheck::After(target)));
            if observed == Some("m") {
                assert_eq!(outcome.unwrap(), public);
                assert!(lib.ensure_available("a", "third").is_err());
                lib.clear_trash(&key).unwrap();
                assert!(lib.ensure_available("a", "m").is_ok());
            } else {
                assert!(outcome.is_err());
                assert_eq!(lib.session.result["stage"], "pending-review");
                assert_eq!(lib.session.result["unconfirmed"], 1);
                assert!(lib.session.result.get("changes").is_none());
                lib.session.state = serde_json::from_str(&host.load().unwrap().unwrap()).unwrap();
                assert_eq!(lib.session.state["cursors"]["library"], "prior");
                assert_eq!(lib.session.state["unverified"]["proof"], true);
                assert!(lib.ensure_available("other", "m").is_err());
                assert!(lib.ensure_available("a", "third").is_err());
                if observed.is_some() {
                    assert!(lib.ensure_available("alias", "replacement").is_err());
                }
            }
            assert!(lib.ensure_available("remaining", "untouched").is_ok());
        }
    }

    #[test]
    fn standalone_requires_a_verified_save_and_clears_one_subject() {
        for mode in ["error", "lost", "ok"] {
            let host = Memory {
                mode,
                saved: RefCell::new(None),
            };
            let mut session = Direct::new(&host, "fixture", None).unwrap();
            session.state["cookie"] = json!("synthetic");
            let mut lib = Library {
                session: &mut session,
                z: json!({"zoneName":"PrimarySync"}),
                key: "library".into(),
                first_cursor: None,
                diagnostic: None,
                samples: BTreeMap::new(),
            };
            let first = lib.arm_trash("a", "m", "v");
            if mode != "ok" {
                assert!(first.is_err());
                continue;
            }
            let first = first.unwrap();
            let saved = host.load().unwrap().unwrap();
            lib.session.state = serde_json::from_str(&saved).unwrap();
            assert!(lib.arm_trash("alias", "m", "v2").is_err());
            assert!(lib.arm_trash("a", "other", "v2").is_err());
            lib.arm_trash("b", "n", "v2").unwrap();
            lib.clear_trash(&first).unwrap();
            assert!(lib.ensure_available("a", "m").is_ok());
            assert!(lib.ensure_available("b", "n").is_err());
            let saved = host.load().unwrap().unwrap();
            for observed in [None, Some("changed")] {
                lib.session.state = serde_json::from_str(&saved).unwrap();
                let mut row = json!({"fields":{}});
                if let Some(other) = observed {
                    row["fields"]["masterRef"] = json!({"value":{"recordName":other}});
                }
                assert!(lib.verify_trash_link("a", "v", "m", &row).is_err());
                assert_eq!(lib.session.result["stage"], "pending-review");
                assert_eq!(lib.session.result["unconfirmed"], 1);
                lib.session.state = serde_json::from_str(&host.load().unwrap().unwrap()).unwrap();
                assert!(lib.ensure_available("a", "new").is_err());
                assert!(lib.ensure_available("alias", "m").is_err());
                if let Some(other) = observed {
                    assert!(lib.ensure_available("alias", other).is_err());
                }
                assert!(lib.ensure_available("b", "n").is_err());
                assert!(lib.ensure_available("remaining", "untouched").is_ok());
            }
            let matching = json!({"fields":{"masterRef":{"value":{"recordName":"m"}}}});
            assert!(lib.verify_trash_link("a", "v", "m", &matching).is_ok());
        }
    }

    #[test]
    fn standalone_intent_blocks_aliases_across_host_moves() {
        let z = json!({"zoneName":"PrimarySync"});
        let (key, row) = trash_intent(&z, "a", "m", "v");
        let mut state = json!({});
        state["trashPending"][&key] = row;
        let restored: V = serde_json::from_str(&state.to_string()).unwrap();
        assert!(available(&restored, "other-host", &z, "a", "new").is_err());
        assert!(available(&restored, "other-host", &z, "b", "m").is_err());
        assert!(available(&restored, "other-host", &z, "b", "new").is_ok());
        assert!(available(&restored, "other", &json!({"zoneName":"Other"}), "a", "m").is_ok());
        assert!(available(&json!({}), "host", &z, "a", "m").is_ok());
        state["trashPending"][&key][2] = json!("changed");
        assert!(available(&state, "host", &z, "b", "new").is_err());
    }

    #[test]
    fn unresolved_retention_follows_the_subject() {
        let z = json!({"zoneName":"PrimarySync"});
        let mut state = json!({});
        let key = hash(json!(["zone", "a", "v"]).to_string());
        state["retentionPending"][&key] = json!(["zone", "a", "m", "v", "scope"]);
        assert!(available(&state, "zone", &z, "a", "new").is_err());
        assert!(available(&state, "zone", &z, "b", "m").is_err());
        assert!(available(&state, "zone", &z, "a", "").is_err());
        assert!(available(&state, "zone", &z, "b", "new").is_ok());
        assert!(available(&state, "other", &json!({"zoneName":"Other"}), "a", "m").is_ok());
        assert!(available(&state, "new-host", &z, "a", "m").is_err());
        assert!(available(&state, "new-host", &z, "b", "m").is_err());
        assert!(available(&state, "new-host", &z, "b", "other").is_ok());
        state["retentionPending"][&key][3] = json!("changed");
        assert!(available(&state, "other", &json!({"zoneName":"Other"}), "b", "new").is_err());
    }

    #[test]
    fn legacy_review_blocks_subject_only() {
        let z = json!({"zoneName":"PrimarySync"});
        let old = json!({"backupReview":{"old":["a","m","a.jpg","v"],"cleared":null}});
        assert!(available(&old, "zone", &z, "a", "other").is_err());
        assert!(available(&old, "zone", &z, "b", "m").is_err());
        assert!(available(&old, "zone", &z, "b", "other").is_ok());
        assert!(available(&json!({"backupReview":{"x":[]}}), "zone", &z, "b", "other").is_err());
    }
}

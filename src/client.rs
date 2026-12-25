//! Read a normalized HTTP gateway using a session provisioned by a trusted host.
pub mod account;
pub mod backup;
pub mod cloud;
#[cfg(unix)]
pub mod direct;
mod http;
pub mod signin;
mod vault;
pub use vault::Vault;
impl Store for Box<dyn Store> {
    fn load(&mut self, owner: &str) -> Result<Session, Error> {
        self.as_mut().load(owner)
    }
    fn clear(&mut self, owner: &str) -> Result<(), Error> {
        self.as_mut().clear(owner)
    }
}
use crate::{
    label,
    library::{self, Catalog, Error, Resource},
    transfer::{resume, Reply},
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub owner: String,
    pub origin: String,
    pub token: String,
    pub expires: u64,
    /// Host-provisioned gateway IPv4 address. HTTPS still validates the DNS name.
    pub address: Option<Ipv4Addr>,
}

/// The host owns session provisioning and refresh. Hold an exclusive lease until drop.
pub trait Store {
    fn load(&mut self, owner: &str) -> Result<Session, Error>;
    fn clear(&mut self, owner: &str) -> Result<(), Error>;
}

#[derive(Default, Clone)]
pub struct Cancellation(Arc<AtomicBool>, Option<&'static AtomicBool>);
impl Cancellation {
    /// Observe an additional host-owned cancellation flag without installing handlers in library code.
    pub fn observing(stop: &'static AtomicBool) -> Self {
        Self(Arc::default(), Some(stop))
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release)
    }
    fn stopped(&self) -> bool {
        self.0.load(Ordering::Acquire) || self.1.is_some_and(|s| s.load(Ordering::Acquire))
    }
}

pub struct Client<S> {
    owner: String,
    store: S,
    session: Option<Session>,
    cancel: Cancellation,
    pin: Option<String>,
    gateway_ca: Option<std::path::PathBuf>,
    timeout: Duration,
    started: Instant,
    requests: usize,
}

fn endpoint(s: &Session, local: bool) -> Result<Option<String>, Error> {
    if local {
        let port = s
            .origin
            .strip_prefix("http://127.0.0.1:")
            .and_then(|x| x.parse::<u16>().ok())
            .ok_or(Error::Denied)?;
        if port < 1024 || s.origin != format!("http://127.0.0.1:{port}") || s.address.is_some() {
            return Err(Error::Denied);
        }
        return Ok(None);
    }
    Ok(Some(https_pin(&s.origin, s.address.ok_or(Error::Denied)?)?))
}

fn https_pin(origin: &str, ip: Ipv4Addr) -> Result<String, Error> {
    let host = origin.strip_prefix("https://").ok_or(Error::Denied)?;
    if host.len() > 253
        || !host.contains('.')
        || !host.ends_with(|c: char| c.is_ascii_alphabetic())
        || !host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [198, 18..=19, ..]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
        )
    {
        return Err(Error::Denied);
    }
    Ok(format!("{host}:443:{ip}"))
}

fn encoded(s: &str) -> Result<String, Error> {
    if s.len() > 256 || label(&Value::from(s)).is_none() {
        return Err(Error::Invalid);
    }
    Ok(s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect())
}

impl<S: Store> Client<S> {
    pub fn open(
        store: S,
        owner: &str,
        local: bool,
        timeout: Duration,
        cancel: Cancellation,
    ) -> Result<Self, Error> {
        Self::open_with(store, owner, timeout, cancel, |s| endpoint(s, local))
    }
    fn open_with(
        mut store: S,
        owner: &str,
        timeout: Duration,
        cancel: Cancellation,
        validate: impl FnOnce(&Session) -> Result<Option<String>, Error>,
    ) -> Result<Self, Error> {
        encoded(owner)?;
        if timeout < Duration::from_millis(50) || timeout > Duration::from_secs(30) {
            return Err(Error::Invalid);
        }
        let s = store.load(owner)?;
        if s.owner != owner {
            return Err(Error::Scope);
        }
        if s.token.len() < 16
            || s.token.len() > 2048
            || !s
                .token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~-+/=".contains(&b))
        {
            return Err(Error::Invalid);
        }
        let pin = validate(&s)?;
        let mut client = Self {
            owner: owner.into(),
            store,
            session: Some(s),
            cancel,
            pin,
            gateway_ca: None,
            timeout,
            started: Instant::now(),
            requests: 0,
        };
        client.check()?;
        Ok(client)
    }

    /// Invalidate this handle even if clearing the host store fails.
    pub fn logout(&mut self) -> Result<(), Error> {
        if self.session.take().is_some() {
            self.store.clear(&self.owner)?;
        }
        Ok(())
    }

    pub fn check(&mut self) -> Result<(), Error> {
        let s = self.session.as_ref().ok_or(Error::Expired)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Io)?
            .as_secs();
        if crate::session::must_clear(s.expires, now, 0) {
            self.logout()?;
            return Err(Error::Expired);
        }
        if self.cancel.stopped() {
            return Err(Error::Cancelled);
        }
        if self.started.elapsed() > Duration::from_secs(300) {
            return Err(Error::Limit);
        }
        Ok(())
    }

    fn get(
        &mut self,
        path: &str,
        offset: Option<usize>,
        limit: usize,
    ) -> Result<http::Response, Error> {
        self.get_bounded(path, offset, limit, false)
    }

    fn get_bounded(
        &mut self,
        path: &str,
        offset: Option<usize>,
        limit: usize,
        probe: bool,
    ) -> Result<http::Response, Error> {
        let mut path = path.to_owned();
        let mut auth = true;
        for attempt in 0..3 {
            self.requests += 1;
            if self.requests > 4096 {
                return Err(Error::Limit);
            }
            let result = if probe {
                self.first_byte(&path, auth)
            } else {
                self.exchange(&path, offset, limit, auth, None)
            };
            match result {
                Err(Error::Retry)
                | Ok(http::Response {
                    code: 429 | 500..=599,
                    ..
                }) => {
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(25 << attempt));
                    }
                }
                Err(e) => return Err(e),
                Ok(r) => match r.code {
                    code if auth && crate::session::revoked(code) => {
                        self.logout()?;
                        return Err(Error::Expired);
                    }
                    301 | 302 | 303 | 307 | 308 if auth && offset.is_some() && attempt < 2 => {
                        let key = r
                            .location
                            .as_deref()
                            .and_then(|s| s.strip_prefix("/public/"))
                            .ok_or(Error::Denied)?;
                        if key.is_empty()
                            || key.contains(&self.session.as_ref().ok_or(Error::Expired)?.token)
                            || key.len() > 256
                            || !key
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                        {
                            return Err(Error::Denied);
                        }
                        path = format!("/public/{key}");
                        auth = false;
                    }
                    206 if offset.is_some() => return Ok(r),
                    416 => return Err(Error::Range),
                    401 | 421 => return Err(Error::Denied),
                    code => {
                        library::status(code)?;
                        return Ok(r);
                    }
                },
            }
        }
        Err(Error::Retry)
    }

    fn json(&mut self, path: &str) -> Result<Value, Error> {
        let r = self.get(path, None, 1024 * 1024)?;
        let v: Value = serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?;
        // Check decoded strings as well as keys, including escaped JSON sequences.
        let token = &self.session.as_ref().ok_or(Error::Expired)?.token;
        if v.to_string().contains(token) {
            return Err(Error::Denied);
        }
        if v["owner"] != self.owner {
            return Err(Error::Scope);
        }
        Ok(v)
    }

    pub fn libraries(&mut self) -> Result<BTreeMap<String, bool>, Error> {
        self.index_states()?
            .into_iter()
            .map(|(zone, state)| Ok((zone, state.ok_or(Error::Invalid)?)))
            .collect()
    }

    /// The provider can explicitly return null while determining readiness.
    /// Missing fields, unknown types and malformed scopes remain hard errors.
    pub fn index_states(&mut self) -> Result<BTreeMap<String, Option<bool>>, Error> {
        let v = self.json("/libraries")?;
        library::libraries(&v)?
            .into_iter()
            .map(|(zone, lib)| {
                let state = match lib.get("indexed") {
                    Some(Value::Bool(value)) => Some(*value),
                    Some(Value::Null) => None,
                    _ => return Err(Error::Invalid),
                };
                Ok((zone.into(), state))
            })
            .collect()
    }

    pub fn read(&mut self, zone: &str) -> Result<Catalog, Error> {
        let mut catalog = Catalog::new(&self.owner, zone)?;
        self.refresh(&mut catalog)?;
        Ok(catalog)
    }

    pub fn refresh(&mut self, catalog: &mut Catalog) -> Result<(), Error> {
        if catalog.account != self.owner {
            return Err(Error::Scope);
        }
        let mut base = format!("/pages?zone={}", encoded(&catalog.zone)?);
        if let Some(t) = catalog.token() {
            base.push_str(&format!("&base={}", encoded(t)?))
        }
        let mut path = base.clone();
        let mut pages = Vec::new();
        let mut seen = HashSet::new();
        let mut total = 0;
        loop {
            let page = self.json(&path)?;
            total += page.to_string().len();
            if total > 8 * 1024 * 1024 || pages.len() >= 1024 {
                return Err(Error::Limit);
            }
            let next = page
                .get("next")
                .filter(|v| !v.is_null())
                .map(|v| label(v).ok_or(Error::Cursor).and_then(encoded))
                .transpose()?;
            pages.push(page);
            let Some(cursor) = next else { break };
            if !seen.insert(cursor.clone()) {
                return Err(Error::Cursor);
            }
            path = format!("{base}&cursor={cursor}");
        }
        self.check()?;
        catalog.refresh(&self.owner, &pages, || self.cancel.stopped())
    }

    /// Check that the selected object supports a one-byte read at the advertised size.
    /// This does not establish full content integrity or publish any files.
    pub fn probe_media(&mut self, catalog: &Catalog, id: &str, version: &str) -> Result<(), Error> {
        self.check()?;
        if catalog.account != self.owner {
            return Err(Error::Scope);
        }
        let expected = catalog.resource(id, version)?;
        let path = format!(
            "/media?zone={}&id={}&size={}",
            encoded(&catalog.zone)?,
            encoded(id)?,
            encoded(version)?
        );
        let reply = self.get_bounded(&path, Some(0), 1, true)?;
        if reply.code != 206
            || reply.body.len() != 1
            || reply.range != Some(format!("bytes 0-0/{}", expected.size))
        {
            return Err(Error::Range);
        }
        self.check()
    }

    pub fn fetch(
        &mut self,
        catalog: &Catalog,
        id: &str,
        version: &str,
    ) -> Result<(Resource, Vec<u8>), Error> {
        let mut bytes = Vec::new();
        let resource = self.resume(catalog, id, version, &mut bytes)?;
        Ok((resource, bytes))
    }

    /// Reject display strings containing the session credential or terminal control codes.
    pub fn check_output(&self, value: &str) -> Result<(), Error> {
        let session = self.session.as_ref().ok_or(Error::Expired)?;
        if value.contains(&session.token) || value.chars().any(char::is_control) {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Non-secret namespace for a private destination, independent of token rotation.
    pub fn destination_scope(&self, catalog: &Catalog) -> Result<Vec<u8>, Error> {
        use sha2::{Digest, Sha256};
        if catalog.account != self.owner {
            return Err(Error::Scope);
        }
        let s = self.session.as_ref().ok_or(Error::Expired)?;
        Ok(
            Sha256::digest(serde_json::json!([s.origin, self.owner, catalog.zone]).to_string())
                .to_vec(),
        )
    }

    /// Key for an untrusted, account-specific partial transfer. Never reuse it for another manifest.
    pub fn partial_key(&self, catalog: &Catalog, id: &str, version: &str) -> Result<String, Error> {
        use sha2::{Digest, Sha256};
        if catalog.account != self.owner {
            return Err(Error::Scope);
        }
        let s = self.session.as_ref().ok_or(Error::Expired)?;
        let r = catalog.resource(id, version)?;
        let key = serde_json::json!([
            s.origin,
            self.owner,
            catalog.zone,
            id,
            version,
            r.size,
            r.sha256
        ]);
        Ok(crate::hex(&Sha256::digest(key.to_string())))
    }

    /// Only a successful result authenticates the completed bytes against the gateway manifest.
    pub fn resume(
        &mut self,
        catalog: &Catalog,
        id: &str,
        version: &str,
        part: &mut Vec<u8>,
    ) -> Result<Resource, Error> {
        self.check()?;
        if catalog.account != self.owner {
            return Err(Error::Scope);
        }
        let expected = catalog.resource(id, version)?;
        let path = format!(
            "/media?zone={}&id={}&size={}",
            encoded(&catalog.zone)?,
            encoded(id)?,
            encoded(version)?
        );
        let cancel = self.cancel.clone();
        resume(
            &expected,
            part,
            |start| {
                let r = self.get(&path, Some(start), expected.size.max(16384))?;
                let offset = if r.code == 200
                    || r.range.as_ref().is_some_and(|s| s.starts_with("bytes 0-"))
                {
                    0
                } else {
                    start
                };
                if r.code == 206 {
                    if r.body.is_empty()
                        || r.range
                            != Some(format!(
                                "bytes {offset}-{}/{}",
                                offset + r.body.len() - 1,
                                expected.size
                            ))
                    {
                        return Err(Error::Range);
                    }
                } else if r.range.is_some() || r.body.len() != expected.size {
                    return Err(Error::Range);
                }
                Ok(Reply {
                    status: r.code,
                    offset,
                    total: expected.size,
                    bytes: r.body,
                })
            },
            || cancel.stopped(),
        )?;
        self.check()?;
        Ok(expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_is_pinned_before_connections() {
        let mut s = Session {
            owner: "owner".into(),
            origin: "https://gateway.invalid".into(),
            token: "test".into(),
            expires: 1,
            address: None,
        };
        for address in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "192.0.2.1",
            "172.16.0.1",
            "192.168.1.1",
        ] {
            s.address = Some(address.parse().unwrap());
            assert_eq!(endpoint(&s, false), Err(Error::Denied));
        }
        s.address = Some("1.2.3.4".parse().unwrap());
        assert_eq!(
            endpoint(&s, false),
            Ok(Some("gateway.invalid:443:1.2.3.4".into()))
        );
        for name in [
            "gateway.invalid:443",
            "user@gateway.invalid",
            "host.invalid/",
            "host.invalid\n",
            "127.0.0.1",
            "gateway.invalid?",
            "host..invalid",
        ] {
            s.origin = format!("https://{name}");
            assert_eq!(endpoint(&s, false), Err(Error::Denied));
        }
    }
}

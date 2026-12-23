//! Interactive accounts on an explicitly selected Ferrylight HTTPS gateway.
//! Never send an Apple ID or Apple verification code to a gateway.
use super::*;
use crate::upload::{self, Manifest, Slot, Transport};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use std::path::PathBuf;

pub enum Factor {
    Password,
    OneTimeCode,
}
pub enum Edit<'a> {
    Create(&'a str),
    Add(&'a str, &'a str),
}

fn pin(s: &Session, local: bool) -> Result<Option<String>, Error> {
    if !local {
        return endpoint(s, false);
    }
    let port = s
        .origin
        .strip_prefix("https://localhost:")
        .and_then(|x| x.parse::<u16>().ok())
        .ok_or(Error::Denied)?;
    if port < 1024
        || s.origin != format!("https://localhost:{port}")
        || s.address != Some(Ipv4Addr::LOCALHOST)
    {
        return Err(Error::Denied);
    }
    Ok(Some(format!("localhost:{port}:127.0.0.1")))
}

fn vault(owner: &str, local: bool) -> Result<Vault, Error> {
    if owner.is_empty()
        || owner.len() > 64
        || !owner
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
    {
        return Err(Error::Invalid);
    }
    Ok(if local {
        Vault::gateway_local()
    } else {
        Vault::gateway()
    })
}

fn now() -> Result<u64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Io)?
        .as_secs())
}

impl Client<Vault> {
    /// Start a two-step gateway login. A local CA selects a distinct, localhost-only vault.
    pub fn sign_in(
        owner: &str,
        origin: &str,
        address: Ipv4Addr,
        ca: Option<PathBuf>,
        cancel: Cancellation,
        mut prompt: impl FnMut(Factor) -> Result<String, Error>,
    ) -> Result<Self, Error> {
        let mut store = vault(owner, ca.is_some())?;
        let session = Session {
            owner: owner.into(),
            origin: origin.into(),
            address: Some(address),
            token: String::new(),
            expires: u64::MAX,
        };
        let pin = pin(&session, ca.is_some())?;
        store.claim(owner)?;
        let mut client = Self {
            owner: owner.into(),
            store,
            session: Some(session),
            cancel,
            pin,
            gateway_ca: ca,
            timeout: Duration::from_secs(8),
            started: Instant::now(),
            requests: 0,
        };
        client.check()?;
        let password = prompt(Factor::Password)?;
        if password.is_empty() || password.len() > 1024 || password.chars().any(char::is_control) {
            return Err(Error::Invalid);
        }
        let start = client.gateway_post("/session/start", json!({"password":password}), false)?;
        let challenge = label(&start["challenge"]).ok_or(Error::Invalid)?;
        let code = prompt(Factor::OneTimeCode)?;
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Invalid);
        }
        let reply = client.gateway_post(
            "/session/verify",
            json!({"challenge":challenge,"code":code}),
            false,
        )?;
        let token = reply["token"].as_str().ok_or(Error::Invalid)?;
        if token == password || token == challenge {
            return Err(Error::Denied);
        }
        client.accept_token(&reply)?;
        Ok(client)
    }

    fn accept_token(&mut self, reply: &Value) -> Result<(), Error> {
        let token = reply["token"].as_str().ok_or(Error::Invalid)?;
        let expires = reply["expires"].as_u64().ok_or(Error::Invalid)?;
        let at = now()?;
        if !(16..=2048).contains(&token.len())
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._~-+/=".contains(&c))
            || expires <= at
            || expires - at > 86400
        {
            return Err(Error::Denied);
        }
        self.check()?;
        let s = self.session.as_mut().ok_or(Error::Expired)?;
        s.token = token.into();
        s.expires = expires;
        if let Err(e) = self.store.save_gateway(s) {
            let _ = self.gateway_post("/session/logout", json!({}), true);
            return Err(e);
        }
        Ok(())
    }

    /// Request explicit rotation. An ambiguous failure is never replayed automatically.
    pub fn renew(&mut self) -> Result<(), Error> {
        let reply = self.gateway_post("/session/renew", json!({}), true)?;
        self.accept_token(&reply)
    }

    /// Restore the exclusive Secret Service lease. Validate the server via libraries before use.
    pub fn restore(owner: &str, ca: Option<PathBuf>, cancel: Cancellation) -> Result<Self, Error> {
        let local = ca.is_some();
        let mut client = Self::open_with(
            vault(owner, local)?,
            owner,
            Duration::from_secs(8),
            cancel,
            |s| pin(s, local),
        )?;
        client.gateway_ca = ca;
        Ok(client)
    }
}

impl<S: Store> Client<S> {
    fn gateway_post(&mut self, path: &str, mut fields: Value, auth: bool) -> Result<Value, Error> {
        if self.pin.is_none() {
            return Err(Error::Denied);
        }
        fields["owner"] = json!(self.owner);
        let body = fields.to_string();
        self.requests += 1;
        if body.len() > 98304 || self.requests > 4096 {
            return Err(Error::Limit);
        }
        let r = self.exchange(path, None, 65536, auth, Some((&body, None)))?;
        if crate::session::revoked(r.code) && auth {
            self.logout()?;
            return Err(Error::Expired);
        }
        if r.code == 409 {
            return Err(Error::Conflict);
        }
        library::status(r.code)?;
        let v: Value = serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?;
        if v["owner"] != self.owner {
            return Err(Error::Scope);
        }
        if auth {
            self.check_output(&v.to_string())?
        }
        self.check()?;
        Ok(v)
    }

    /// Always attempt local invalidation, even when the provider cannot confirm revocation.
    pub fn revoke(&mut self) -> Result<(), Error> {
        let result = self.gateway_post("/session/logout", json!({}), true);
        self.logout()?;
        if result?["revoked"] != true {
            return Err(Error::Denied);
        }
        Ok(())
    }

    /// Verified account quota and participant IDs from the active provider.
    pub fn quota(&mut self) -> Result<Value, Error> {
        let input = self.json("/account")?;
        let account = library::Account::read(&self.owner, &input)?;
        Ok(
            json!({"capacity":account.capacity(),"used":account.used(),"available":account.available(),
                  "participants":account.participants().collect::<Vec<_>>()}),
        )
    }

    /// Visible, already classified person groups. Does not perform face recognition.
    pub fn people(&mut self, zone: &str) -> Result<Value, Error> {
        let catalog = self.read(zone)?;
        Ok(json!(catalog
            .groups()?
            .into_iter()
            .filter(|group| group.kind == "person")
            .collect::<Vec<_>>()))
    }

    /// Upload original and optional companion using the existing resumable transaction.
    pub fn upload(&mut self, zone: &str, parts: &[&[u8]]) -> Result<upload::Receipt, Error> {
        let cancel = self.cancel.clone();
        let owner = self.owner.clone();
        upload::send(
            &mut Sender {
                client: self,
                manifest: None,
            },
            &owner,
            zone,
            parts,
            || cancel.stopped(),
        )
    }

    /// Change a favorite flag once. Verify the effect against a fresh token-bound delta.
    pub fn favorite(
        &mut self,
        zone: &str,
        base: &str,
        asset: &str,
        value: bool,
    ) -> Result<String, Error> {
        encoded(asset)?;
        let mut before = self.read(zone)?;
        if before.token() != Some(base) {
            return Err(Error::Stale);
        }
        if !before.ids().any(|id| id == asset) {
            return Err(Error::Missing);
        }
        let response = self.gateway_post(
            "/assets/modify",
            json!({"zone":zone,"base":base,"asset":asset,"favorite":value}),
            true,
        )?;
        let token = label(&response["token"]).ok_or(Error::Invalid)?;
        if response["zone"] != zone || token == base {
            return Err(Error::Scope);
        }
        self.refresh(&mut before)?;
        if before.token() != Some(token) || before.favorite_flag(asset) != Some(value) {
            return Err(Error::Integrity);
        }
        Ok(token.into())
    }

    /// Mutate only against a known catalog token, then confirm by reading the catalog.
    pub fn edit_album(&mut self, zone: &str, base: &str, edit: Edit<'_>) -> Result<String, Error> {
        encoded(zone)?;
        encoded(base)?;
        let mut body = json!({"zone":zone,"base":base});
        match edit {
            Edit::Create(name) => {
                encoded(name)?;
                body["create"] = json!(name);
            }
            Edit::Add(album, asset) => {
                encoded(album)?;
                encoded(asset)?;
                body["album"] = json!(album);
                body["add"] = json!(asset);
            }
        }
        let v = self.gateway_post("/albums/modify", body, true)?;
        let id = label(&v["album"]).ok_or(Error::Invalid)?;
        let token = label(&v["token"]).ok_or(Error::Invalid)?;
        if v["zone"] != zone || token == base {
            return Err(Error::Scope);
        }
        let catalog = self.read(zone)?;
        if catalog.token() != Some(token) {
            return Err(Error::Conflict);
        }
        let album = catalog
            .albums()
            .find(|row| row.id == id)
            .ok_or(Error::Missing)?;
        let members = album.members.as_ref().ok_or(Error::Integrity)?;
        let valid = match edit {
            Edit::Create(title) => album.name == title && members.is_empty(),
            Edit::Add(expected, item) => id == expected && members.iter().any(|m| m == item),
        };
        if !valid {
            return Err(Error::Integrity);
        }
        Ok(id.into())
    }
}

struct Sender<'a, S> {
    client: &'a mut Client<S>,
    manifest: Option<Manifest>,
}
fn complete(v: &Value) -> Result<Manifest, Error> {
    serde_json::from_value(v["complete"].clone()).map_err(|_| Error::Integrity)
}
impl<S: Store> Transport for Sender<'_, S> {
    fn reserve(&mut self, m: &Manifest) -> Result<Slot, Error> {
        let v = self
            .client
            .gateway_post("/uploads/reserve", json!({"manifest":m}), true)?;
        match (v.get("complete"), v.get("offsets")) {
            (Some(_), None) => Ok(Slot::Complete(complete(&v)?)),
            (None, Some(offsets)) => {
                self.manifest = Some(m.clone());
                Ok(Slot::Pending(
                    serde_json::from_value(offsets.clone()).map_err(|_| Error::Range)?,
                ))
            }
            _ => Err(Error::Invalid),
        }
    }
    fn append(&mut self, index: usize, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        let v=self.client.gateway_post("/uploads/append",json!({"manifest":self.manifest,"part":index,"offset":offset,"data":STANDARD.encode(bytes)}),true)?;
        if v["offset"] != offset + bytes.len() {
            return Err(Error::Range);
        }
        Ok(())
    }
    fn commit(&mut self, m: &Manifest) -> Result<Manifest, Error> {
        complete(
            &self
                .client
                .gateway_post("/uploads/commit", json!({"manifest":m}), true)?,
        )
    }
    fn lookup(&mut self, m: &Manifest) -> Result<Option<Manifest>, Error> {
        complete(
            &self
                .client
                .gateway_post("/uploads/lookup", json!({"manifest":m}), true)?,
        )
        .map(Some)
    }
}

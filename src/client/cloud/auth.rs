//! Loopback authentication transcript driver. No provider credentials or production sign-in.
use super::super::Session;
use super::*;
use crate::session::{Channel, Flow, Request};
use std::time::{SystemTime, UNIX_EPOCH};

const OWNER: &str = "fixture-login";
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    port: u16,
    region: String,
    proof: String,
    channel: String,
    code: String,
    approve: bool,
    trust: bool,
    resend: bool,
}

fn now() -> Result<u64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Io)?
        .as_secs())
}

struct Bootstrap(u16);
impl Store for Bootstrap {
    fn load(&mut self, _: &str) -> Result<Session, Error> {
        Ok(Session {
            owner: OWNER.into(),
            origin: format!("https://localhost:{}", self.0),
            address: None,
            expires: now()? + 120,
            token: "fixture-no-cookie".into(),
        })
    }
    fn clear(&mut self, _: &str) -> Result<(), Error> {
        Ok(())
    }
}
fn persist(vault: &Vault, origin: &str, data: &Value) -> Result<(), Error> {
    let token = data["token"].as_str().ok_or(Error::Invalid)?;
    let expires = data["expires"].as_u64().ok_or(Error::Invalid)?;
    let at = now()?;
    if data["owner"] != OWNER
        || !(16..=256).contains(&token.len())
        || !token.bytes().all(|c| c.is_ascii_hexdigit())
        || expires <= at
        || expires > at + 3600
    {
        return Err(Error::Scope);
    }
    vault.save_fixture(&Session {
        owner: OWNER.into(),
        origin: origin.into(),
        token: token.into(),
        expires,
        address: None,
    })
}

impl Cloud<Bootstrap> {
    fn step(
        &mut self,
        op: &str,
        frame: Option<&str>,
        mut fields: Value,
    ) -> Result<(u16, Value), Error> {
        fields["owner"] = json!(OWNER);
        fields["frame"] = json!(frame);
        let r = self.client.exchange(
            &format!("/fixture/{op}"),
            None,
            8192,
            false,
            Some((&fields.to_string(), self.ca.as_deref())),
        )?;
        let body: Value = serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?;
        if body["owner"] != OWNER || frame.is_some_and(|id| body["frame"] != id) {
            return Err(Error::Scope);
        }
        Ok((r.code.try_into().map_err(|_| Error::Invalid)?, body))
    }
}
impl Cloud<Vault> {
    /// Only a dedicated disposable profile and a localhost CA are accepted.
    pub fn test_sign_in(ca: PathBuf, raw: &[u8]) -> Result<(), Error> {
        if raw.len() > 4096 {
            return Err(Error::Limit);
        }
        let input: Input = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        if input.port < 1024
            || !matches!(input.region.as_str(), "cn" | "com")
            || input.code != "fixture-code"
            || input.proof.len() != 40
            || !input.proof.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Invalid);
        }
        let channel = match input.channel.as_str() {
            "device" => Channel::Device,
            "sms" => Channel::Sms,
            _ => return Err(Error::Invalid),
        };
        let mut vault = Vault::cloud(true);
        vault.claim(OWNER)?;
        let mut api = Cloud::open(
            Bootstrap(input.port),
            OWNER,
            Some(ca),
            Cancellation::default(),
        )?;
        let mut flow = Flow::new(OWNER)?;
        let (status, start) = api.step("frame", None, json!({"region":input.region}))?;
        library::status(status.into())?;
        let frame = Some(text(&start["frame"])?);
        let (status, data) = api.step("signin", frame, json!({"proof":input.proof}))?;
        flow.accept(OWNER, Request::SignIn, status, "")?;
        if data["adp"].as_bool().ok_or(Error::Invalid)? {
            if !input.approve {
                return Err(Error::Denied);
            }
            let (status, data) = api.step("web", frame, json!({"approved":true}))?;
            if status != 200 || data["approved"] != true {
                return Err(Error::Denied);
            }
        }
        if flow.stage() == crate::session::Stage::Challenge {
            for attempt in 0..=u8::from(input.resend) {
                let (status, reply) = api.step("send", frame, json!({"channel":input.channel}))?;
                flow.accept(OWNER, Request::Send(channel), status, "")?;
                if input.resend && attempt == 0 {
                    let seconds = reply["cooldown"]
                        .as_u64()
                        .filter(|v| (1..=5).contains(v))
                        .ok_or(Error::Limit)?;
                    std::thread::sleep(Duration::from_secs(seconds))
                }
            }
            let (status, data) = api.step(
                "verify",
                frame,
                json!({"channel":input.channel,"code":input.code}),
            )?;
            flow.accept(OWNER, Request::Verify, status, &data.to_string())?;
            if !input.trust {
                return Err(Error::Denied);
            }
            let (status, _) = api.step("trust", frame, json!({}))?;
            flow.accept(OWNER, Request::Trust, status, "")?;
        }
        let (status, done) = api.step("finish", frame, json!({}))?;
        flow.accept(OWNER, Request::Finish, status, "")?;
        persist(&vault, &format!("https://localhost:{}", input.port), &done)
    }

    /// Exchange an existing fixture session for a one-use trusted login challenge.
    /// No access cookie is sent to the new sign-in endpoint.
    pub fn test_relogin(&mut self, proof: &[u8]) -> Result<(), Error> {
        if self.ca.is_none() || self.client.owner != OWNER {
            return Err(Error::Denied);
        }
        if proof.len() != 40 || !proof.iter().all(u8::is_ascii_hexdigit) {
            return Err(Error::Invalid);
        }
        let step = self.post("private", "account/relogin", json!({}))?;
        let prior = self.client.session.as_ref().ok_or(Error::Expired)?;
        let port = prior
            .origin
            .strip_prefix("https://localhost:")
            .ok_or(Error::Scope)?
            .parse::<u16>()
            .map_err(|_| Error::Invalid)?;
        if step["owner"] != OWNER || port < 1024 {
            return Err(Error::Scope);
        }
        let frame = text(&step["frame"])?;
        let mut api = Cloud::open(
            Bootstrap(port),
            OWNER,
            self.ca.clone(),
            Cancellation::default(),
        )?;
        let (code, data) = api.step(
            "reauthenticate",
            Some(frame),
            json!({"proof":std::str::from_utf8(proof).map_err(|_|Error::Invalid)?}),
        )?;
        library::status(code.into())?;
        if code != 200 || data["token"] == prior.token || data["trusted"] != true {
            return Err(Error::Denied);
        }
        persist(&self.client.store, &prior.origin, &data)?;
        self.client.session = None;
        Ok(())
    }

    /// Discard local credentials when a rotation cannot be verified.
    pub fn test_refresh(&mut self) -> Result<(), Error> {
        if self.ca.is_none() || self.client.owner != OWNER {
            return Err(Error::Denied);
        }
        let rotated = self
            .post("private", "account/refresh", json!({}))
            .and_then(|data| {
                let previous = self.client.session.as_ref().ok_or(Error::Expired)?;
                persist(&self.client.store, &previous.origin, &data)
            });
        if rotated.is_err() {
            self.logout()?
        } else {
            self.client.session = None
        }
        rotated
    }
}

//! Direct web sessions. Hosts serialize access per profile and protect stored
//! state. A delivery acknowledgement precedes each durable cursor advance.
mod media;
#[cfg(target_os = "linux")]
pub mod secret;
use super::signin::SignIn;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
use std::{io::Read, sync::Arc, time::Duration};
use zeroize::Zeroizing;
const AUTH: &str = "idmsa.apple.com";
const SETUP: &str = "setup.icloud.com";
const HOME: &str = "https://www.icloud.com";
const WIDGET: &str = "d39ba9916b7251055b22c7f910e2ea796ee65e98b2ddecea8f5dde8d9d1a815d";
const LIMIT: usize = 1048576;
#[derive(Debug)]
pub struct Failure;
pub type Result<T> = std::result::Result<T, Failure>;
impl From<std::io::Error> for Failure {
    fn from(_: std::io::Error) -> Self {
        Self
    }
}
fn check(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Failure)
}
fn text(v: &V) -> Result<&str> {
    v.as_str()
        .filter(|s| !s.is_empty() && s.len() <= 16384 && !s.chars().any(char::is_control))
        .ok_or(Failure)
}
fn number(v: &V) -> Result<u64> {
    v.as_u64().ok_or(Failure)
}
fn hash(data: impl AsRef<[u8]>) -> String {
    crate::hex(&Sha256::digest(data))
}
fn id(s: &str) -> Result<&str> {
    check(
        (1..=128).contains(&s.len())
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
    )?;
    Ok(s)
}
fn service(url: &str, names: &[&str]) -> Result<String> {
    let host = url
        .strip_prefix("https://")
        .ok_or(Failure)?
        .trim_end_matches('/');
    let sub = host.strip_suffix(".icloud.com").ok_or(Failure)?;
    let name = if let Some((prefix, service)) = sub.split_once('-') {
        check(
            prefix.starts_with('p')
                && (3..=4).contains(&prefix.len())
                && prefix[1..].bytes().all(|c| c.is_ascii_digit()),
        )?;
        service
    } else {
        sub
    };
    check(names.contains(&name))?;
    Ok(host.into())
}
pub trait Host {
    /// Absolute sandbox for host-managed single-component upload names.
    fn upload_root(&self) -> Option<std::path::PathBuf> {
        None
    }
    /// Receive a verified small original. Hosts without a destination fail closed.
    fn receive_media(&self, _bytes: Vec<u8>) -> bool {
        false
    }
    fn load(&self) -> Result<Option<String>>;
    fn store(&self, data: &str) -> Result<()>;
    fn clear(&self) -> Result<()>;
    fn cancelled(&self) -> bool {
        false
    }
}
/// Domain separation for independent test roots, ports and production.
pub fn scope(local: Option<(u16, &[u8])>) -> String {
    local.map_or_else(
        || "icloud".into(),
        |(port, ca)| format!("{}-{port}", hash(ca)),
    )
}
type Response = ureq::http::Response<ureq::Body>;
pub struct Direct<'a> {
    #[cfg(all(test, target_os = "linux"))]
    peer: Option<&'a restart::Peer>,
    host: &'a dyn Host,
    agent: ureq::Agent,
    port: Option<u16>,
    frame: String,
    binding: String,
    state: V,
    result: V,
    cloud: String,
    upload: String,
    owner: String,
    pending: bool,
    cancelled: bool,
    trace: Option<Vec<String>>,
    last_status: Option<u16>,
    china: bool,
    truncated: bool,
    fields: Vec<String>,
}
impl<'a> Direct<'a> {
    pub fn new(host: &'a dyn Host, profile: &str, local: Option<(u16, &[u8])>) -> Result<Self> {
        use ureq::tls::{Certificate, RootCerts, TlsConfig};
        check(id(profile)?.len() <= 48)?;
        // Android NDK and Linux use the same explicitly selected provider.
        #[expect(deprecated, reason = "ring currently lacks hybrid PQ key exchange")]
        let mut tls = TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
        if let Some((port, ca)) = local {
            check(port >= 1024 && ca.len() <= 65536)?;
            tls = tls.root_certs(RootCerts::Specific(Arc::new(vec![Certificate::from_pem(
                ca,
            )
            .map_err(|_| Failure)?])));
        }
        let agent = ureq::Agent::config_builder()
            .tls_config(tls.build())
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(12)))
            .build()
            .new_agent();
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| Failure)?;
        Ok(Self {
            #[cfg(all(test, target_os = "linux"))]
            peer: None,
            host,
            agent,
            port: local.map(|v| v.0),
            frame: format!("auth-{}", crate::hex(&nonce)),
            binding: hash(format!("{}:{profile}", scope(local))),
            state: json!({}),
            result: json!({"stage":"vault","codeAccepted":false,"authenticated":false}),
            cloud: String::new(),
            upload: String::new(),
            owner: String::new(),
            pending: false,
            cancelled: false,
            trace: None,
            last_status: None,
            china: false,
            truncated: false,
            fields: Vec::new(),
        })
    }
    /// Separate authentication realm. Use a distinct host vault per realm.
    pub fn china_auth(mut self) -> Self {
        self.china = true;
        self.binding = hash(format!("cn:{}", self.binding));
        self
    }
    fn stage(&mut self, s: &str) {
        self.result["stage"] = json!(s)
    }
    fn active(&mut self) -> Result<()> {
        self.cancelled |= self.host.cancelled();
        check(!self.cancelled)
    }
    fn prompt(
        &mut self,
        ask: &mut dyn FnMut(&str) -> Option<String>,
        name: &str,
    ) -> Result<Zeroizing<String>> {
        self.active()?;
        let s = ask(name).ok_or_else(|| {
            self.cancelled = true;
            Failure
        })?;
        check(!s.is_empty() && s.len() <= 16384 && !s.chars().any(char::is_control))?;
        Ok(Zeroizing::new(s))
    }
    fn save(&mut self) -> Result<()> {
        self.active()?;
        self.stage("save");
        text(&self.state["cookie"])?;
        self.state["binding"] = json!(self.binding);
        let data = Zeroizing::new(self.state.to_string());
        check(data.len() <= 65536)?;
        self.host.store(&data)?;
        check(self.host.load()?.as_deref() == Some(&*data))
    }
    fn request(&self, method: &str, host: &str, path: &str) -> ureq::http::request::Builder {
        let host = match (self.china, host) {
            (true, AUTH) => "idmsa.apple.com.cn",
            (true, SETUP) => "setup.icloud.com.cn",
            _ => host,
        };
        let origin = self
            .port
            .map_or_else(|| host.into(), |port| format!("127.0.0.1:{port}"));
        ureq::http::Request::builder()
            .method(method)
            .uri(format!("https://{origin}{path}"))
            .header("host", host)
    }
    fn send(&mut self, b: ureq::http::request::Builder, body: &[u8]) -> Result<Response> {
        self.active()?;
        self.truncated = false;
        self.last_status = None;
        let response = self
            .agent
            .run(b.body(body).map_err(|_| Failure)?)
            .map_err(|_| Failure)?;
        self.active()?;
        self.observe(&response)?;
        Ok(response)
    }
    fn observe(&mut self, response: &Response) -> Result<()> {
        let status = response.status().as_u16();
        self.last_status = Some(status);
        if let Some(trace) = &mut self.trace {
            // Stages are program constants. Never report signed URLs or headers.
            trace.push(format!(
                "{} HTTP {status}",
                self.result["stage"].as_str().ok_or(Failure)?
            ));
        }
        Ok(())
    }
    fn parse(&mut self, r: Response) -> Result<V> {
        self.parse_body(r, true)
    }
    fn parse_body(&mut self, mut r: Response, allow_empty: bool) -> Result<V> {
        let mut bytes = Zeroizing::new(Vec::new());
        let declared = r
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        r.body_mut()
            .as_reader()
            .take(LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| {
                self.truncated = declared.is_some_and(|n| (bytes.len() as u64) < n)
                    && !matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    );
                // Preserve the observed HTTP trace, but a truncated body
                // is a transport failure even after a successful status.
                self.last_status = None;
                Failure
            })?;
        check(bytes.len() <= LIMIT)?;
        if declared.is_some_and(|n| n > bytes.len() as u64) {
            self.last_status = None;
            self.truncated = true;
            return Err(Failure);
        }
        if bytes.is_empty() {
            check(allow_empty)?;
            Ok(json!({}))
        } else {
            serde_json::from_slice(&bytes).map_err(|_| Failure)
        }
    }
    fn call(
        &mut self,
        stage: &str,
        host: &str,
        path: &str,
        method: &str,
        data: V,
        allowed: &[u16],
    ) -> Result<(u16, V)> {
        self.stage(stage);
        #[cfg(all(test, target_os = "linux"))]
        if let Some(peer) = self.peer {
            return peer.reply(stage, data);
        }
        let home = if self.china {
            "https://www.icloud.com.cn"
        } else {
            HOME
        };
        let prefix = match host {
            AUTH => "/appleauth/auth",
            SETUP | "p00-setup.icloud.com" => "/setup/ws/1",
            _ => "",
        };
        let mut b = self
            .request(method, host, &format!("{prefix}{path}"))
            .header(
                "Content-Type",
                if stage == "revocation-uncertain" {
                    "text/plain;charset=UTF-8"
                } else {
                    "application/json"
                },
            )
            .header("Accept", "application/json")
            .header("Origin", home)
            .header("Referer", format!("{home}/"))
            .header("User-Agent", "Mozilla/5.0 Ferrylight");
        if host == AUTH {
            for (key, value) in [
                ("X-Apple-OAuth-Client-Id", WIDGET),
                ("X-Apple-Widget-Key", WIDGET),
                ("X-Apple-OAuth-State", &self.frame),
                ("X-Apple-Frame-Id", &self.frame),
                ("X-Apple-OAuth-Response-Mode", "web_message"),
                ("X-Apple-OAuth-Response-Type", "code"),
                ("X-Apple-OAuth-Redirect-URI", home),
                ("X-Apple-OAuth-Client-Type", "firstPartyAuth"),
                ("X-Apple-OAuth-Require-Grant-Code", "true"),
            ] {
                b = b.header(key, value)
            }
            for key in ["scnt", "X-Apple-ID-Session-Id"] {
                if let Some(s) = self.state[key].as_str() {
                    b = b.header(key, s)
                }
            }
        } else if let Some(c) = self.state["cookie"].as_str() {
            b = b.header("Cookie", format!("X-APPLE-WEBAUTH-TOKEN={c}"))
        }
        let bytes = Zeroizing::new(if data.is_null() {
            Vec::new()
        } else {
            data.to_string().into_bytes()
        });
        let r = self.send(b, &bytes)?;
        let status = r.status().as_u16();
        if host == SETUP && stage == "validate" && status == 401 {
            self.result["reauthRequired"] = json!(true);
        }
        if status == 409
            && stage == "records/modify"
            && data["operations"][0]["record"]["fields"]["isDeleted"]["value"] == 1
        {
            self.result["deleteFailure"] = match self.parse_body(r, false) {
                Ok(V::Object(fields)) if fields.is_empty() => json!("unconfirmed"),
                Ok(V::Null) => json!("null"),
                Ok(value) => match value["serverErrorCode"].as_str() {
                    Some("TRY_AGAIN_LATER") => json!("retry"),
                    Some(code) if !code.is_empty() => json!("rejected"),
                    _ => json!("unknown"),
                },
                Err(_) if self.truncated => json!("truncated"),
                Err(_) => json!("invalid"),
            };
            return Err(Failure);
        }
        check(allowed.contains(&status))?;
        if matches!(host, AUTH | SETUP) {
            for key in [
                "scnt",
                "X-Apple-ID-Session-Id",
                "X-Apple-ID-Account-Country",
                "X-Apple-Session-Token",
                "X-Apple-TwoSV-Trust-Token",
            ] {
                if let Some(h) = r.headers().get(key) {
                    self.state[key] = json!(h.to_str().map_err(|_| Failure)?)
                }
            }
        }
        if host == SETUP {
            for raw in r.headers().get_all("set-cookie") {
                let mut parts = raw.to_str().map_err(|_| Failure)?.split(';').map(str::trim);
                if let Some(value) = parts
                    .next()
                    .and_then(|s| s.strip_prefix("X-APPLE-WEBAUTH-TOKEN="))
                {
                    let attrs: Vec<_> = parts.map(str::to_ascii_lowercase).collect();
                    check(
                        !value.is_empty()
                            && attrs.iter().any(|a| a == "secure")
                            && attrs.iter().any(|a| {
                                if self.china {
                                    a == "domain=.icloud.com.cn" || a == "domain=icloud.com.cn"
                                } else {
                                    a == "domain=.icloud.com" || a == "domain=icloud.com"
                                }
                            })
                            && attrs.iter().any(|a| a == "path=/")
                            && !attrs.iter().any(|a| a == "max-age=0"),
                    )?;
                    self.state["cookie"] = json!(value);
                }
            }
        }
        let v = self.parse(r)?;
        fn kind(v: &V) -> &'static str {
            match v {
                V::Null => "null",
                V::String(_) => "string",
                V::Bool(_) => "boolean",
                V::Number(_) => "number",
                V::Array(_) => "array",
                V::Object(_) => "object",
            }
        }
        if self.trace.is_some() && stage == "validate" {
            self.fields.push(format!("validate HTTP {status}"));
            for (name, node) in [
                ("dsInfo.dsid", &v["dsInfo"]["dsid"]),
                (
                    "webservices.ckdatabasews.url",
                    &v["webservices"]["ckdatabasews"]["url"],
                ),
                (
                    "webservices.photosupload.url",
                    &v["webservices"]["photosupload"]["url"],
                ),
            ] {
                self.fields.push(format!("validate {name}: {}", kind(node)));
            }
        }
        if self.trace.is_some() && stage == "records/query" && self.result.get("schema").is_none() {
            // Only fixed field names and JSON types cross the diagnostic boundary.
            self.fields
                .push(format!("records/query records: {}", kind(&v["records"])));
            let mut types = std::collections::BTreeSet::new();
            for record in v["records"].as_array().into_iter().flatten() {
                let name = match record["recordType"].as_str() {
                    Some("CPLAsset") => "asset",
                    Some("CPLMaster") => "master",
                    _ => "other",
                };
                for key in ["assetDate", "masterRef", "filenameEnc", "resOriginalRes"] {
                    if let Some(value) = record["fields"].get(key) {
                        types.insert(format!("{name}.{key}.{}", kind(&value["value"])));
                    }
                }
            }
            self.result["schema"] =
                json!({"records":kind(&v["records"]),"token":kind(&v["syncToken"]),"fields":types});
        }
        if stage == "commit" {
            check(v.as_array().is_some_and(|a| a.len() == 1))?
        } else {
            check(
                v.is_object()
                    && v["errorCode"].is_null()
                    && (v["serviceErrors"].is_null() || v["serviceErrors"] == json!([])),
            )?
        }
        Ok((status, v))
    }
    fn signin(&mut self, ask: &mut dyn FnMut(&str) -> Option<String>) -> Result<bool> {
        let user = self.prompt(ask, "Apple ID")?;
        check(self.port.is_none() || user.ends_with("@example.invalid"))?;
        let binding = hash(format!("{}:{}", self.binding, &*user));
        if let Some(previous) = self.state.get("accountBinding") {
            check(previous == &binding)?;
        }
        self.state["accountBinding"] = json!(binding);
        let tokens: Vec<_> = self.state["X-Apple-TwoSV-Trust-Token"]
            .as_str()
            .map(str::to_owned)
            .into_iter()
            .collect();
        let s = SignIn::begin(&user).map_err(|_| Failure)?;
        let (_,r)=self.call("init",AUTH,"/signin/init","POST",json!({"accountName":&*user,"a":B64.encode(s.public_value()),"protocols":["s2k","s2k_fo"]}),&[200])?;
        let decode = |key: &str| B64.decode(text(&r[key])?).map_err(|_| Failure);
        self.stage("credentials");
        let pw = self.prompt(ask, "Password")?;
        let p = s
            .complete(
                text(&r["protocol"])?,
                &decode("salt")?,
                number(&r["iteration"])?.try_into().map_err(|_| Failure)?,
                &decode("b")?,
                pw.as_bytes(),
            )
            .map_err(|_| Failure)?;
        drop(pw);
        Ok(self.call("complete",AUTH,"/signin/complete?isRememberMeEnabled=true","POST",json!({"accountName":&*user,"m1":B64.encode(&p.m1[..]),"m2":B64.encode(&p.m2[..]),"c":text(&r["c"])?,"rememberMe":true,"trustTokens":tokens}),&[200,409])?.0==409)
    }
    fn challenge(
        &mut self,
        opts: &[String],
        ask: &mut dyn FnMut(&str) -> Option<String>,
    ) -> Result<()> {
        let sms = opts.len() == 2;
        let mut data = json!({});
        let path = if sms {
            let n = opts[1].parse::<u16>().map_err(|_| Failure)?;
            check((1..1000).contains(&n))?;
            data = json!({"phoneNumber":{"id":n},"mode":"sms"});
            "/verify/phone"
        } else {
            "/verify/trusteddevice/securitycode"
        };
        if !opts.is_empty() {
            self.call("send", AUTH, path, "PUT", data.clone(), &[200, 204])?;
        }
        self.stage("code");
        let code = self.prompt(ask, "Verification code")?;
        check(code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit()))?;
        data["securityCode"] = json!({"code":&*code});
        let path = format!("{path}{}", if sms { "/securitycode" } else { "" });
        let (status, v) = self.call("verify", AUTH, &path, "POST", data, &[200, 204, 409])?;
        let s = &v["securityCode"];
        check(
            ["tooManyCodesValidated", "securityCodeLocked"]
                .iter()
                .all(|k| s[*k].is_null() || s[*k] == false)
                && (s["valid"] == true || s.get("valid").is_none())
                && (status != 409 || sms && s["valid"] == true),
        )?;
        self.result["codeAccepted"] = json!(true);
        self.call("trust", AUTH, "/2sv/trust", "GET", V::Null, &[200, 204])?;
        Ok(())
    }
    // A restore must never trigger consent on its own. Only an explicit
    // request can send a consent prompt, and the same workflow follows it.
    fn web_access(&mut self) -> Result<()> {
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes).map_err(|_| Failure)?;
        bytes[6] = (bytes[6] & 15) | 64;
        bytes[8] = (bytes[8] & 63) | 128;
        let h = crate::hex(&bytes).to_uppercase();
        let uuid = format!(
            "{}-{}-{}-{}-{}",
            &h[..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..]
        );
        let query = format!("?dsid={}&clientId={}", self.owner, self.frame);
        let workflow = json!({"workflowUuid":uuid});
        for attempt in 0..=40 {
            self.active()?;
            let (_, state) = self.call(
                "consent",
                SETUP,
                &format!("/requestWebAccessState{query}"),
                "POST",
                workflow.clone(),
                &[200],
            )?;
            check(state["isWebAccessAllowed"] == true)?;
            if state["isDeviceConsentedForPCS"] == true {
                break;
            }
            check(state["isDeviceConsentedForPCS"] == false && attempt < 40)?;
            if attempt == 0 {
                self.call(
                    "consent",
                    SETUP,
                    &format!("/enableDeviceConsentForPCS{query}"),
                    "POST",
                    workflow.clone(),
                    &[200, 204],
                )?;
            }
            std::thread::sleep(Duration::from_secs(3));
        }
        self.call(
            "consent",
            SETUP,
            &format!("/generateSessionIdToken{query}"),
            "GET",
            V::Null,
            &[200, 204],
        )?;
        for attempt in 0..=10 {
            self.active()?;
            let body = json!({"appName":"photos","workflowUuid":uuid,"isFinalAttempt":false,"derivedFromUserAction":attempt==0});
            let (_, reply) = self.call(
                "consent",
                SETUP,
                &format!("/requestPCS{query}"),
                "POST",
                body,
                &[200],
            )?;
            if reply["status"] == "success" {
                self.save()?;
                self.stage("web-access");
                return Ok(());
            }
            check(reply["status"] == "pending" && attempt < 10)?;
            std::thread::sleep(Duration::from_secs(3));
        }
        Err(Failure)
    }
    fn account(&mut self, renew: bool, consent: bool) -> Result<bool> {
        let (_, v) = if renew {
            self.call("account",SETUP,"/accountLogin","POST",json!({"accountCountryCode":text(&self.state["X-Apple-ID-Account-Country"])?,"dsWebAuthToken":text(&self.state["X-Apple-Session-Token"])?,"extended_login":true,"trustToken":self.state["X-Apple-TwoSV-Trust-Token"].as_str().unwrap_or("")}),&[200])?
        } else {
            self.call("validate", SETUP, "/validate", "POST", V::Null, &[200])?
        };
        let ds = &v["dsInfo"]["dsid"];
        let owner = ds
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| ds.to_string());
        check(
            (1..=24).contains(&owner.len())
                && owner.bytes().all(|c| c.is_ascii_digit())
                && (self.owner.is_empty() || self.owner == owner),
        )?;
        self.owner = owner;
        self.state["owner"] = json!(self.owner);
        check(v["isWebAccessBlocked"] != true && (consent || v["isADPEnabled"] != true))?;
        if v["hsaChallengeRequired"] == true || v["hsaTrustedBrowser"] != true {
            if !renew && v["hsaChallengeRequired"] == true {
                self.result["reauthRequired"] = json!(true);
            }
            return Ok(false);
        }
        let url = text(&v["webservices"]["ckdatabasews"]["url"])?;
        self.cloud = service(
            if self.china {
                url.strip_suffix(".cn").ok_or(Failure)?
            } else {
                url
            },
            &["ckdatabasews"],
        )?;
        self.upload = v["webservices"]["photosupload"]["url"]
            .as_str()
            .unwrap_or("")
            .into();
        Ok(true)
    }
    fn run(&mut self, args: &[String], ask: &mut dyn FnMut(&str) -> Option<String>) -> Result<()> {
        self.active()?;
        let (op, opts) = args.split_first().ok_or(Failure)?;
        if self.china {
            check(matches!(
                op.as_str(),
                "login" | "relogin" | "restore" | "renew" | "local-logout"
            ))?;
        }
        let saved = self.host.load()?;
        if matches!(op.as_str(), "login" | "relogin") {
            if op == "relogin" {
                let raw = saved.as_deref().ok_or(Failure)?;
                check(raw.len() <= 65536)?;
                let mut previous: V = serde_json::from_str(raw).map_err(|_| Failure)?;
                check(previous["binding"] == self.binding)?;
                self.owner = text(&previous["owner"])?.to_owned();
                // Do not mix authentication cookies or challenge tokens. Keep
                // owner-bound data only if the new login authenticates that DSID.
                if previous["accountBinding"].is_string() {
                    self.state["accountBinding"] = previous["accountBinding"].take();
                    self.state["X-Apple-TwoSV-Trust-Token"] =
                        previous["X-Apple-TwoSV-Trust-Token"].take();
                }
                for k in [
                    "imports",
                    "audits",
                    "unverified",
                    "copies",
                    "copyOrder",
                    "heldCopies",
                    "baselines",
                    "mirrorAnchors",
                    "holds",
                    "holdManifest",
                    "adoptedMirrors",
                    "unlinks",
                    "attemptedDownloads",
                    "backupReview",
                    "backupAttempts",
                    "backupDirectories",
                    "retentionPending",
                    "trashPending",
                    "cursors",
                    "albumCursors",
                    "creates",
                ] {
                    if let Some(value) = previous.get_mut(k) {
                        self.state[k] = value.take();
                    }
                }
            }
            let literal = opts.first().is_some_and(|s| s == "--literal-dash");
            let opts = &opts[usize::from(literal)..];
            check(
                (op == "relogin" || saved.is_none())
                    && (opts.is_empty()
                        || opts == ["--resend"]
                        || opts.len() == 2
                            && opts[0] == "--sms"
                            && opts[1].parse::<u16>().is_ok_and(|n| (1..1000).contains(&n))),
            )?;
            let pending = self.signin(&mut |prompt| {
                if literal && prompt == "Password" {
                    Some("-".into())
                } else {
                    ask(prompt)
                }
            })?;
            let trusted = self.account(true, false)?;
            if pending || !trusted {
                self.challenge(opts, ask)?;
                check(self.account(true, false)?)?
            }
        } else {
            let raw = saved.ok_or(Failure)?;
            check(raw.len() <= 65536)?;
            self.state = serde_json::from_str(&raw).map_err(|_| Failure)?;
            check(self.state["binding"] == self.binding)?;
            self.owner = text(&self.state["owner"])?.into();
            if matches!(op.as_str(), "logout" | "local-logout") {
                check(opts.is_empty())?;
                self.host.clear()?;
                check(self.host.load()?.is_none())?;
                self.result["localCleared"] = json!(true);
                self.result["remote"] = json!("not-requested");
                if op == "logout" {
                    self.result["remote"] = json!("unknown");
                    let previous = text(&self.state["cookie"])?.to_owned();
                    let (_, v) = self.call(
                        "revocation-uncertain",
                        SETUP,
                        &format!("/logout?dsid={}", self.owner),
                        "POST",
                        json!({"trustBrowser":false,"allBrowsers":false}),
                        &[200, 204],
                    )?;
                    check(v["success"] == true)?;
                    // Test the *original* credential independently, even if logout rotated it.
                    let req = self
                        .request("POST", SETUP, "/setup/ws/1/validate")
                        .header("Cookie", format!("X-APPLE-WEBAUTH-TOKEN={previous}"))
                        .header("Origin", HOME);
                    check(self.send(req, &[])?.status().as_u16() == 401)?;
                    self.result["remote"] = json!("previous-cookie-rejected");
                }
                self.stage(op);
                return Ok(());
            }
            text(&self.state["cookie"])?;
            match self.account(op == "renew", op == "web-access" && opts.is_empty()) {
                Err(_)
                    if op == "contract"
                        && matches!(self.last_status, Some(401 | 421))
                        && self.result["stage"] == "validate" =>
                {
                    self.state["cookie"] = V::Null;
                    check(self.account(true, false)?)?;
                    self.result
                        .as_object_mut()
                        .ok_or(Failure)?
                        .remove("reauthRequired");
                }
                valid => check(valid?)?,
            }
        }
        self.save()?;
        self.result["authenticated"] = json!(true);
        self.stage(op);
        match op.as_str() {
            "login" | "relogin" => Ok(()),
            "renew" | "restore" => check(opts.is_empty()),
            "web-access" if opts.is_empty() => self.web_access(),
            "account" => self.quota(opts),
            "storage-check" if opts.is_empty() => {
                self.quota(opts)?;
                let first = self.result.clone();
                self.read_quota("p00-setup.icloud.com", opts)?;
                check(self.result == first)?;
                self.result["verifiedEndpoints"] = json!(2);
                Ok(())
            }
            "libraries" if opts.is_empty() => self.libraries(),
            _ => self.media(op, opts, ask),
        }
    }
    /// Consume one operation. Return 130 on cancellation and 1 on ordinary errors. Contract checks distinguish schema (3), session (4) and network (5) failures.
    /// A failed delivery leaves the original sync token available for replay.
    pub fn execute(
        mut self,
        args: &[String],
        ask: &mut dyn FnMut(&str) -> Option<String>,
        deliver: &mut dyn FnMut(&str) -> bool,
    ) -> u8 {
        if args.first().is_some_and(|s| s == "contract") {
            self.trace = Some(Vec::new());
        }
        let success = self.run(args, ask).and_then(|_| self.active()).is_ok();
        self.result["ok"] = json!(success);
        let mut failure = 1;
        if let Some(trace) = self.trace.take() {
            let (code, status, reason) = match (success, self.cancelled, self.last_status) {
                (_, true, _) => (130, "cancelled", "interrupted"),
                (true, _, _) => (0, "ok", ""),
                (_, _, _) if self.result["stage"] == "vault" => {
                    (4, "reauth_required", "session unavailable")
                }
                (_, _, Some(401 | 421)) if self.result["stage"] != "thumbnail" => {
                    (4, "reauth_required", "session rejected")
                }
                (_, _, None | Some(429 | 500..=599)) => (5, "network", "transport unavailable"),
                _ => (3, "contract_broken", "response failed validation"),
            };
            failure = code;
            self.result["status"] = json!(status);
            self.result["exitCode"] = json!(code);
            let index = self.result["stage"] == "records/query";
            self.result["step"] = if success {
                json!("done")
            } else if index {
                json!("index")
            } else {
                self.result["stage"].clone()
            };
            self.result["reason"] = match (index, code, self.last_status) {
                (true, 5, None) if self.truncated => json!("network: EOFException"),
                (true, 5, Some(http)) => json!(format!("CloudKit (HTTP {http})")),
                (true, 3, _)
                    if self.result["schema"]
                        .get("records")
                        .is_some_and(|k| k != "array") =>
                {
                    json!("CloudKit records are missing")
                }
                _ => json!(reason),
            };
            if index && !success {
                self.fields.sort();
                self.result["httpTrace"] = json!(trace);
                self.result["shape"] = json!(self.fields);
            } else {
                self.result["shape"] = json!(trace);
            }
        }
        if !deliver(&self.result.to_string()) {
            return 1;
        }
        if self.cancelled {
            130
        } else if !success {
            failure
        } else if self.pending && self.save().is_err() {
            1
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Locked {
        clears: Cell<u8>,
        cancel: bool,
    }

    impl Host for Locked {
        fn load(&self) -> Result<Option<String>> {
            Ok(Some(
                json!({"owner":"42","binding":hash("icloud:probe")}).to_string(),
            ))
        }
        fn store(&self, _: &str) -> Result<()> {
            panic!("no session write expected")
        }
        fn clear(&self) -> Result<()> {
            self.clears.set(self.clears.get() + 1);
            // Simulate a backend that reports success without deleting.
            Ok(())
        }
        fn cancelled(&self) -> bool {
            self.cancel
        }
    }

    #[test]
    fn cancellation_and_failed_erasure_never_confirm_logout() {
        for cancel in [true, false] {
            let host = Locked {
                clears: Cell::new(0),
                cancel,
            };
            let mut outcome = V::Null;
            let status = Direct::new(&host, "probe", None).unwrap().execute(
                &["local-logout".into()],
                &mut |_| panic!("unexpected prompt"),
                &mut |raw| {
                    outcome = serde_json::from_str(raw).unwrap();
                    true
                },
            );
            assert_eq!(status, if cancel { 130 } else { 1 });
            assert_eq!(host.clears.get(), u8::from(!cancel));
            assert_eq!(outcome["ok"], false);
            assert!(outcome.get("localCleared").is_none());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod restart {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Fault {
        Clean,
        AuthLoad,
        IntentLoad,
        LostBefore,
        LostAfter,
        AckStore,
        AckLoadOld,
        AckLoadNew,
        Reject,
        Store,
        LoadOld,
        LoadNew,
    }

    pub(super) struct Peer {
        scenario: Fault,
        prior: bool,
        phase: Cell<&'static str>,
        owner: &'static str,
        durable: RefCell<String>,
        fault: Cell<Fault>,
        stores: Cell<usize>,
        loads: Cell<usize>,
        attempts: RefCell<Vec<String>>,
        applied: RefCell<Vec<String>>,
        relink: Cell<bool>,
        restored: Cell<bool>,
        want_preflight: Cell<bool>,
        tokens: RefCell<Vec<V>>,
    }

    impl Host for Peer {
        fn clear(&self) -> Result<()> {
            panic!("unexpected clear")
        }
        fn load(&self) -> Result<Option<String>> {
            self.loads.set(self.loads.get() + 1);
            match (self.fault.get(), self.stores.get()) {
                (Fault::AuthLoad, 1)
                | (Fault::IntentLoad, 2)
                | (Fault::AckLoadOld | Fault::AckLoadNew, 3)
                | (Fault::LoadOld | Fault::LoadNew, 4) => Err(Failure),
                _ => Ok(Some(self.durable.borrow().clone())),
            }
        }
        fn store(&self, data: &str) -> Result<()> {
            let num = self.stores.get() + 1;
            if num == 3
                && matches!(
                    self.fault.get(),
                    Fault::AckStore | Fault::AckLoadOld | Fault::AckLoadNew
                )
            {
                assert_eq!(self.applied.borrow().as_slice(), &["a"]);
                let next: V = serde_json::from_str(data).unwrap();
                let previous = self.state();
                assert_eq!(next["cursors"], previous["cursors"]);
                assert_eq!(next["trashPending"], previous["trashPending"]);
                assert!(next["unverified"]
                    .as_object()
                    .unwrap()
                    .values()
                    .any(|v| v.as_bool() == Some(true)));
            }
            self.stores.set(num);
            match (self.fault.get(), num) {
                (Fault::AckStore, 3) | (Fault::Store, 4) => return Err(Failure),
                (Fault::AckLoadOld, 3) | (Fault::LoadOld, 4) => (), // accepted, but prior image survives
                _ => *self.durable.borrow_mut() = data.to_owned(),
            }
            Ok(())
        }
    }

    impl Peer {
        pub(super) fn guard_failure(&self, kind: &str, error: &std::io::Error) {
            eprintln!(
                "trash guard kind={kind} errno={:?} error={:?} scenario={:?} prior={} phase={}",
                error.raw_os_error(),
                error.kind(),
                self.scenario,
                self.prior,
                self.phase.get(),
            );
        }

        fn state(&self) -> V {
            serde_json::from_str(&self.durable.borrow()).unwrap()
        }

        fn row(&self, name: &str) -> V {
            let changed = self.applied.borrow().iter().any(|a| a == name);
            let master = match name {
                "b" => "n",
                "a" if self.relink.get() => "third",
                "a" | "alias" => "m",
                _ => panic!("unexpected asset"),
            };
            json!({"recordName":name,"recordType":"CPLAsset","zoneID":zone(),
                "recordChangeTag":if changed {"new"} else {"old"},
                "fields":{"isDeleted":{"value":i32::from(changed && !self.restored.get())},
                    "masterRef":{"value":{"recordName":master}},
                    "isExpunged":{"value":0},"isHidden":{"value":0}}})
        }

        pub(super) fn reply(&self, stage: &str, data: V) -> Result<(u16, V)> {
            if matches!(
                self.fault.get(),
                Fault::AckStore | Fault::AckLoadOld | Fault::AckLoadNew
            ) {
                assert!(
                    self.applied.borrow().is_empty(),
                    "unexpected read after failed save"
                );
            }
            let value = match stage {
                "validate" => json!({"dsInfo":{"dsid":self.owner},"hsaTrustedBrowser":true,
                    "webservices":{"ckdatabasews":{"url":"https://ckdatabasews.icloud.com"}}}),
                "records/lookup" => {
                    assert_eq!(data["zoneID"], zone());
                    let rows: Vec<_> = data["records"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| self.row(r["recordName"].as_str().unwrap()))
                        .collect();
                    json!({"records":rows})
                }
                "records/modify" => {
                    let r = &data["operations"][0]["record"];
                    let name = r["recordName"].as_str().unwrap();
                    self.attempts.borrow_mut().push(name.to_owned());
                    assert_eq!(
                        data,
                        json!({"zoneID":zone(),"atomic":true,"operations":[{"operationType":"update",
                        "record":{"recordName":name,"recordType":"CPLAsset","recordChangeTag":"old",
                        "fields":{"isDeleted":{"value":1}}}}]})
                    );
                    let state = self.state();
                    assert!(state["trashPending"]
                        .as_object()
                        .unwrap()
                        .values()
                        .any(|p| p[1] == name));
                    if self.fault.get() == Fault::LostBefore {
                        return Err(Failure);
                    }
                    assert_eq!(self.row(name)["recordChangeTag"], "old");
                    self.applied.borrow_mut().push(name.to_owned());
                    if self.fault.get() == Fault::LostAfter {
                        return Err(Failure);
                    }
                    json!({"records":[self.row(name)]})
                }
                "changes/zone" => {
                    let q = &data["zones"][0];
                    assert_eq!(q["zoneID"], zone());
                    let token = &q["syncToken"];
                    self.tokens.borrow_mut().push(token.clone());
                    let mut rows = Vec::new();
                    let next = if token.is_null() {
                        if self.want_preflight.get() {
                            assert_eq!(q["desiredKeys"], json!(["isExpunged", "masterRef"]));
                            rows.push(self.row("a"));
                            "start"
                        } else {
                            assert_eq!(q["desiredKeys"], json!(["isExpunged"]));
                            "prior"
                        }
                    } else {
                        assert_eq!(q["desiredKeys"], json!(["isExpunged"]));
                        assert!(token == "start" || token == "prior" || token == "end");
                        let skip = usize::from(token == "end");
                        for name in self.applied.borrow().iter().skip(skip) {
                            rows.push(self.row(name));
                        }
                        if self.applied.borrow().iter().any(|a| a == "b") {
                            "rest"
                        } else {
                            "end"
                        }
                    };
                    json!({"zones":[{"zoneID":zone(),"records":rows,"syncToken":next,"moreComing":false}]})
                }
                _ => panic!("unexpected stage {stage}"),
            };
            Ok((200, value))
        }

        #[track_caller]
        fn run(
            &self,
            args: &[&str],
            fault: Fault,
            status: u8,
            ok: bool,
            authenticated: bool,
            stage: &str,
        ) -> V {
            self.fault.set(fault);
            self.want_preflight.set(args[0] == "trash-asset");
            self.stores.set(0);
            self.loads.set(0);
            let mut client = Direct::new(self, "fixture", None).unwrap();
            client.peer = Some(self);
            let mut result = None;
            let cmd: Vec<_> = args.iter().copied().map(String::from).collect();
            let rc = client.execute(&cmd, &mut |_| panic!("unexpected prompt"), &mut |raw| {
                assert!(result.is_none());
                if args[0] == "trash-asset" && stage == "delta" {
                    assert_eq!(self.stores.get(), 3);
                    let snapshot = self.state();
                    assert!(snapshot["trashPending"]
                        .as_object()
                        .unwrap()
                        .values()
                        .any(|r| r[1] == args[2]));
                    assert!(snapshot["unverified"]
                        .as_object()
                        .unwrap()
                        .values()
                        .any(|v| v.as_bool() == Some(true)));
                    assert_eq!(
                        snapshot["cursors"]
                            .as_object()
                            .unwrap()
                            .values()
                            .next()
                            .unwrap(),
                        self.tokens.borrow().last().unwrap()
                    );
                }
                result = Some(serde_json::from_str::<V>(raw).unwrap());
                fault != Fault::Reject
            });
            let reply = result.unwrap();
            assert_eq!(rc, status, "{fault:?}");
            assert_eq!(reply["ok"], ok);
            assert_eq!(reply["authenticated"], authenticated);
            assert_eq!(reply["codeAccepted"], false);
            assert_eq!(reply["stage"], stage);
            reply
        }
    }

    // A concurrent crash test can fork while our abstract socket is live.
    // CLOEXEC only releases the child's copy at exec. Run the entire scenario
    // once in a process with no sibling tests, keeping all real locks intact.
    fn isolated(case: &str) -> bool {
        if std::env::var("FL_RESTART_CASE").ok().as_deref() == Some(case) {
            // Do not forward assertion operands or fixture contents to CI.
            std::panic::set_hook(Box::new(|info| {
                if let Some(at) = info.location() {
                    eprintln!("restart assertion at line {}", at.line());
                }
            }));
            return false;
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", case, "--nocapture", "--color", "never"])
            .env("FL_RESTART_CASE", case)
            .stderr(std::process::Stdio::inherit())
            .output()
            .unwrap();
        // Keep nested libtest output out of rust.log. Zero matches also exit 0.
        assert!(
            child.status.success(),
            "isolated restart failed: {}",
            child.status
        );
        assert!(String::from_utf8_lossy(&child.stdout)
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed;")));
        true
    }

    fn zone() -> V {
        json!({"zoneName":"RestartFixture","zoneType":"REGULAR_CUSTOM_ZONE"})
    }

    #[test]
    fn execute_trash_reopens_after_delivery_and_storage_faults() {
        use Fault::*;
        if isolated(
            "client::direct::restart::execute_trash_reopens_after_delivery_and_storage_faults",
        ) {
            return;
        }
        exercise(
            "713",
            &[
                (IntentLoad, 1, false, "save", 2, 3, 0, 0, false),
                (LostBefore, 1, false, "records/modify", 2, 3, 1, 0, false),
                (LostAfter, 1, false, "records/modify", 2, 3, 1, 1, false),
                (Reject, 1, true, "delta", 3, 4, 1, 1, false),
                (Store, 1, true, "delta", 4, 4, 1, 1, false),
                (LoadOld, 1, true, "delta", 4, 5, 1, 1, false),
                (LoadNew, 1, true, "delta", 4, 5, 1, 1, true),
                (Clean, 0, true, "delta", 4, 5, 1, 1, true),
            ],
        );
    }

    #[test]
    fn execute_trash_reopens_after_post_apply_save_faults() {
        use Fault::*;
        if isolated("client::direct::restart::execute_trash_reopens_after_post_apply_save_faults") {
            return;
        }
        // A separate synthetic owner keeps the real Linux guards independent.
        exercise(
            "714",
            &[
                (AckStore, 1, false, "save", 3, 3, 1, 1, false),
                (AckLoadOld, 1, false, "save", 3, 4, 1, 1, false),
                (AckLoadNew, 1, false, "save", 3, 4, 1, 1, false),
            ],
        );
    }

    // Fault, exit, ok, stage, stores, loads, attempts, applications, cursor advanced.
    type Scenario = (
        Fault,
        u8,
        bool,
        &'static str,
        usize,
        usize,
        usize,
        usize,
        bool,
    );

    fn exercise(owner: &'static str, scenarios: &[Scenario]) {
        use Fault::*;
        for prior in [false, true] {
            for &(fault, rc, ok, stage, stores, loads, sent, written, advanced) in scenarios {
                let peer = Peer {
                    scenario: fault,
                    prior,
                    phase: Cell::new("initial"),
                    owner,
                    durable: RefCell::new(
                        json!({"binding":hash("icloud:fixture"),"owner":owner,"cookie":"fixture"})
                            .to_string(),
                    ),
                    fault: Cell::new(Clean),
                    stores: Cell::new(0),
                    loads: Cell::new(0),
                    attempts: RefCell::default(),
                    applied: RefCell::default(),
                    tokens: RefCell::default(),
                    relink: Cell::new(false),
                    restored: Cell::new(false),
                    want_preflight: Cell::new(false),
                };
                let z = "RestartFixture";
                let start = if prior { "prior" } else { "start" };
                peer.run(&["plan-trash", z, "a"], AuthLoad, 1, false, false, "save");
                if prior {
                    peer.run(&["delta", z], Clean, 0, true, true, "delta");
                }
                peer.tokens.borrow_mut().clear();
                let plan = peer.run(&["plan-trash", z, "a"], Clean, 0, true, true, "plan");
                let cmd = [
                    "trash-asset",
                    z,
                    "a",
                    plan["confirmation"].as_str().unwrap(),
                ];
                let out = peer.run(&cmd, fault, rc, ok, true, stage);
                assert_eq!((peer.stores.get(), peer.loads.get()), (stores, loads));
                assert_eq!(peer.attempts.borrow().len(), sent);
                assert_eq!(peer.applied.borrow().len(), written);
                let mut expected = Vec::new();
                if !prior {
                    expected.push(V::Null);
                }
                if ok {
                    expected.push(json!(start));
                    assert_eq!(out["changes"]["a"]["trash"], true);
                    assert_eq!(out["reset"], false);
                } else {
                    assert!(out.get("changes").is_none() && out.get("reset").is_none());
                }
                assert_eq!(*peer.tokens.borrow(), expected);
                let state = peer.state();
                let cursors = state["cursors"].as_object().unwrap();
                assert_eq!(cursors.len(), 1);
                assert_eq!(
                    cursors.values().next().unwrap(),
                    if advanced { "end" } else { start }
                );
                let pending = &state["trashPending"];
                assert_eq!(pending.as_object().unwrap().len(), usize::from(!advanced));
                if !advanced {
                    assert_eq!(
                        pending.as_object().unwrap().values().next().unwrap(),
                        &json!([hash(zone().to_string()), "a", "m", "old"])
                    );
                }
                // Only a persisted third write adds the proof-specific marker.
                // The independent asset/master intent survives all three faults.
                let uncertain = matches!(fault, AckLoadNew | Reject | Store | LoadOld);
                assert_eq!(
                    state["unverified"].as_object().map_or(0, |m| m.len()),
                    usize::from(uncertain)
                );
                let stale = if advanced {
                    "records/lookup"
                } else if uncertain {
                    "write-uncertain"
                } else {
                    "pending-review"
                };
                peer.phase.set("stale");
                peer.run(&cmd, Clean, 1, false, true, stale);
                // Even an active target with the same link must reject the old proof.
                peer.restored.set(true);
                if advanced {
                    peer.phase.set("restored");
                    peer.run(&cmd, Clean, 1, false, true, "records/lookup");
                }
                peer.relink.set(true);
                for name in ["alias", "a"] {
                    let result = peer.run(
                        &["plan-trash", z, name],
                        Clean,
                        u8::from(!advanced),
                        advanced,
                        true,
                        if advanced { "plan" } else { "pending-review" },
                    );
                    assert_eq!(result.get("confirmation").is_some(), advanced);
                }
                peer.relink.set(false);
                peer.restored.set(false);
                assert_eq!(peer.state(), state);
                peer.phase.set("remainder");
                let rest = peer.run(&["plan-trash", z, "b"], Clean, 0, true, true, "plan");
                let delta = peer.run(
                    &[
                        "trash-asset",
                        z,
                        "b",
                        rest["confirmation"].as_str().unwrap(),
                    ],
                    Clean,
                    0,
                    true,
                    true,
                    "delta",
                );
                assert_eq!(delta["changes"]["b"]["trash"], true);
                assert_eq!(
                    delta["changes"].get("a").is_some(),
                    written == 1 && !advanced
                );
                assert_eq!(
                    peer.tokens.borrow().last().unwrap(),
                    if advanced { "end" } else { start }
                );
                assert_eq!(peer.state()["trashPending"], *pending);
                let after = peer.state();
                let markers = after["unverified"].as_object().unwrap();
                assert_eq!(markers.len(), usize::from(uncertain));
                if uncertain {
                    assert_eq!(after["unverified"], state["unverified"]);
                }
                assert_eq!(
                    after["cursors"][cursors.keys().next().unwrap().as_str()],
                    "rest"
                );
                assert_eq!(peer.attempts.borrow().as_slice(), &["a", "b"][1 - sent..]);
                assert_eq!(peer.applied.borrow().as_slice(), &["a", "b"][1 - written..]);
            }
        }
    }
}

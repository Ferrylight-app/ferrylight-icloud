//! One isolated curl process per GET. Do not inherit cookies, proxy settings or curlrc.
use super::{Client, Error, Store};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use std::sync::Mutex;

const RESPONSE_BYTES: usize = 34 * 1024 * 1024;
static ACTIVE: Mutex<(usize, usize)> = Mutex::new((0, 0));
struct RequestBudget(usize);
impl RequestBudget {
    fn take(bytes: usize) -> Result<Self, Error> {
        let mut state = ACTIVE.lock().map_err(|_| Error::Limit)?;
        if state.0 >= 8 || bytes > RESPONSE_BYTES - state.1 {
            return Err(Error::Limit);
        }
        state.0 += 1;
        state.1 += bytes;
        Ok(Self(bytes))
    }
}
impl Drop for RequestBudget {
    fn drop(&mut self) {
        if let Ok(mut state) = ACTIVE.lock() {
            state.0 -= 1;
            state.1 -= self.0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aggregate_body_reservations_release_on_failure() {
        let one = RequestBudget::take(16 * 1024 * 1024).unwrap();
        let two = RequestBudget::take(16 * 1024 * 1024).unwrap();
        assert!(matches!(
            RequestBudget::take(3 * 1024 * 1024),
            Err(Error::Limit)
        ));
        drop((one, two));
        assert!(RequestBudget::take(RESPONSE_BYTES).is_ok());
    }
}

pub(super) struct Response {
    pub code: u64,
    pub location: Option<String>,
    pub range: Option<String>,
    pub body: Vec<u8>,
}

fn parse(mut raw: Vec<u8>, limit: usize) -> Result<Response, Error> {
    let n = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Error::Invalid)?;
    if n > 16384 || raw.len() - n - 4 > limit {
        return Err(Error::Limit);
    }
    let mut lines = std::str::from_utf8(&raw[..n])
        .map_err(|_| Error::Invalid)?
        .split("\r\n");
    let mut status = lines.next().ok_or(Error::Invalid)?.split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(Error::Invalid);
    }
    let code = status
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Invalid)?;
    let mut location = None;
    let mut range = None;
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(Error::Invalid)?;
        let slot = match key.to_ascii_lowercase().as_str() {
            "content-range" => &mut range,
            "location" => &mut location,
            "content-encoding" if value.trim() != "identity" => return Err(Error::Invalid),
            _ => continue,
        };
        if slot.replace(value.trim().to_owned()).is_some() {
            return Err(Error::Invalid);
        }
    }
    raw.drain(..n + 4);
    Ok(Response {
        code,
        location,
        range,
        body: raw,
    })
}

pub(super) struct MediaHost {
    pub origin: String,
    pub pin: String,
}

#[derive(Clone, Copy)]
struct Range<'a> {
    end: usize,
    ca: Option<&'a std::path::Path>,
    host: Option<&'a MediaHost>,
}

impl<S: Store> Client<S> {
    pub(super) fn exchange(
        &mut self,
        path: &str,
        offset: Option<usize>,
        limit: usize,
        auth: bool,
        post: Option<(&str, Option<&std::path::Path>)>,
    ) -> Result<Response, Error> {
        self.request(path, offset, limit, auth, post, None)
    }

    pub(super) fn first_byte(&mut self, path: &str, auth: bool) -> Result<Response, Error> {
        self.request(
            path,
            Some(0),
            1,
            auth,
            None,
            Some(Range {
                end: 1,
                host: None,
                ca: None,
            }),
        )
    }

    pub(super) fn range_request(
        &mut self,
        path: &str,
        start: usize,
        end: usize,
        ca: Option<&std::path::Path>,
        host: Option<&MediaHost>,
    ) -> Result<Response, Error> {
        self.request(
            path,
            Some(start),
            end - start,
            false,
            None,
            Some(Range { end, ca, host }),
        )
    }

    fn request(
        &mut self,
        path: &str,
        offset: Option<usize>,
        limit: usize,
        auth: bool,
        post: Option<(&str, Option<&std::path::Path>)>,
        range: Option<Range<'_>>,
    ) -> Result<Response, Error> {
        self.check()?;
        let _budget = RequestBudget::take(limit.checked_add(16389).ok_or(Error::Limit)?)?;
        let mut cmd = Command::new("/usr/bin/curl");
        cmd.env_clear()
            .args([
                "-q",
                "--silent",
                "--include",
                "--http1.1",
                "--globoff",
                "--proto",
                "=https,http",
                "--noproxy",
                "*",
                "--max-filesize",
            ])
            .arg(limit.to_string())
            .arg("--max-time")
            .arg(self.timeout.as_secs_f64().to_string());
        if let Some(ca) = post
            .and_then(|p| p.1)
            .or_else(|| range.and_then(|r| r.ca))
            .or(self.gateway_ca.as_deref())
        {
            cmd.arg("--cacert").arg(ca);
        }
        if let Some(i) = offset {
            cmd.arg("--range")
                .arg(if let Some(Range { end, .. }) = range {
                    format!("{i}-{}", end - 1)
                } else {
                    format!("{i}-")
                });
        }
        let media = range.and_then(|r| r.host);
        if media.is_some() && (auth || post.is_some()) {
            return Err(Error::Denied);
        }
        if let Some(pin) = media.map(|m| &m.pin).or(self.pin.as_ref()) {
            cmd.arg("--resolve").arg(pin);
        }
        let mut child = cmd
            .args(["--config", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Io)?;
        let mut input = child.stdin.take().ok_or(Error::Io)?;
        let session = self.session.as_ref().ok_or(Error::Expired)?;
        // Origin and token are strictly validated, all query components are escaped.
        let write = if let Some((body,_))=post {
            // JSON escapes control characters. Quote the resulting bytes for curl config syntax.
            let escaped=body.replace('\\',"\\\\").replace('"',"\\\"");
            if path.starts_with("/session/") || path.starts_with("/uploads/") || matches!(path,"/albums/modify" | "/assets/modify" | "/assets/trash") {
                if auth {
                    writeln!(input,"header = \"Authorization: Bearer {}\"",session.token)
                } else {Ok(())}.and_then(|_|writeln!(input,"header = \"Content-Type: application/json\"\ndata-binary = \"{}\"",escaped))
            } else if path.starts_with("/fixture/") {
                writeln!(input,"header = \"Content-Type: text/plain\"\ndata-binary = \"{}\"",escaped)
            } else {
                writeln!(input,"header = \"Content-Type: text/plain\"\nheader = \"Cookie: X-APPLE-WEBAUTH-TOKEN={}\"\ndata-binary = \"{}\"",session.token,escaped)
            }
        } else if auth {
            writeln!(
                input,
                "header = \"Authorization: Bearer {}\"",
                session.token
            )
        } else {
            Ok(())
        }
        .and_then(|_| writeln!(input, "url = \"{}{path}\"", media.map(|m|&m.origin).unwrap_or(&session.origin)));
        drop(input);
        let stdout = child.stdout.take().ok_or(Error::Io)?;
        let cap = limit + 16388;
        thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let mut raw = Vec::new();
                stdout
                    .take(cap as u64 + 1)
                    .read_to_end(&mut raw)
                    .map_err(|_| Error::Io)?;
                Ok::<_, Error>(raw)
            });
            let start = Instant::now();
            let status = (|| {
                write.map_err(|_| Error::Io)?;
                loop {
                    self.check()?;
                    if let Some(status) = child.try_wait().map_err(|_| Error::Io)? {
                        return Ok(status);
                    }
                    if start.elapsed() > self.timeout {
                        return Err(Error::Retry);
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            })();
            if status.is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let raw = reader.join().map_err(|_| Error::Io)??;
            let result = status?;
            if raw.len() > cap || result.code() == Some(63) {
                return Err(Error::Limit);
            }
            if path == "/assets/trash" && result.code() == Some(18) {
                return Err(if parse(raw, limit)?.code == 409 {
                    Error::Conflict
                } else {
                    Error::Retry
                });
            }
            if !result.success() {
                return Err(match result.code() {
                    Some(6 | 7 | 18 | 28 | 52 | 55 | 56) => Error::Retry,
                    _ => Error::Denied,
                });
            }
            parse(raw, limit)
        })
    }
}

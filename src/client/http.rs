//! One isolated curl process per GET. Do not inherit cookies, proxy settings or curlrc.
use super::{Client, Error, Store};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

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

impl<S: Store> Client<S> {
    pub(super) fn exchange(
        &mut self,
        path: &str,
        offset: Option<usize>,
        limit: usize,
        auth: bool,
        post: Option<(&str, Option<&std::path::Path>)>,
    ) -> Result<Response, Error> {
        self.check()?;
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
        if let Some((_, Some(ca))) = post {
            cmd.arg("--cacert").arg(ca);
        }
        if let Some(i) = offset {
            cmd.arg("--range").arg(format!("{i}-"));
        }
        if let Some(pin) = &self.pin {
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
            writeln!(input,"header = \"Content-Type: text/plain\"\nheader = \"Cookie: X-APPLE-WEBAUTH-TOKEN={}\"\ndata-binary = \"{}\"",session.token,escaped)
        } else if auth {
            writeln!(
                input,
                "header = \"Authorization: Bearer {}\"",
                session.token
            )
        } else {
            Ok(())
        }
        .and_then(|_| writeln!(input, "url = \"{}{path}\"", session.origin));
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

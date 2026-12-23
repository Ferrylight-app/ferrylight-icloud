//! Photo projection, offline replay and optional host-authorized gateway access.
pub mod albums;
pub mod cleanup;
pub mod client;
pub mod library;
pub mod session;
pub use library::mutation;
mod metadata;
pub mod scan;
pub mod transfer;
pub mod upload;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;

/// Maximum UTF-8 bytes accepted per page.
pub const MAX_PAGE: usize = 65536;

fn label(v: &Value) -> Option<&str> {
    v.as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
}

#[derive(Serialize)]
struct Item<'a> {
    id: &'a str,
    live: bool,
    zone: &'a str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Projection<'a> {
    Page {
        items: Vec<Item<'a>>,
        next: Option<String>,
    },
    Failure {
        error: &'static str,
    },
}

/// Project one normalized photo page. Failures contain only a fixed error label.
///
/// ```
/// assert_eq!(ferrylight_icloud::read_page("{}".into()), r#"{"error":"invalid"}"#);
/// ```
pub fn read_page(input: String) -> String {
    if input.len() > MAX_PAGE {
        return r#"{"error":"invalid"}"#.into();
    }
    serde_json::from_str::<Value>(&input)
        .ok()
        .and_then(|v| serde_json::to_string(&project(&v)?).ok())
        .unwrap_or_else(|| r#"{"error":"invalid"}"#.into())
}

fn project(v: &Value) -> Option<Projection<'_>> {
    let status = v["status"].as_u64()?;
    if !(100..=599).contains(&status) {
        return None;
    }
    if status != 200 {
        let error = match status {
            401 | 421 => "expired",
            429 | 500..=599 => "retry",
            _ => "denied",
        };
        return Some(Projection::Failure { error });
    }
    let zone = label(&v["zone"])?;
    let rank = match &v["cursor"] {
        Value::Null => 0,
        Value::String(s) => {
            let number = s.strip_prefix("r:").or_else(|| {
                let (rank, token) = s.strip_prefix("c:")?.split_once(':')?;
                (!token.trim().is_empty()).then_some(rank)
            })?;
            if !number.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            number.parse::<u32>().ok()?
        }
        _ => return None,
    };
    let records = v["records"].as_array()?;
    let mut masters = HashMap::new();
    for row in records {
        let id = label(&row["recordName"])?;
        match row["recordType"].as_str()? {
            "CPLMaster" => {
                let fields = row["fields"].as_object()?;
                let live = match fields.get("resOriginalVidComplFileType") {
                    None => false,
                    Some(info) => match info.get("value")? {
                        Value::Null => false,
                        value => {
                            label(value)?;
                            true
                        }
                    },
                };
                if masters.insert(id, live).is_some() {
                    return None;
                }
            }
            "CPLAsset" => {
                if let Some(flag) = row.get("deleted") {
                    flag.as_bool()?;
                }
            }
            _ => return None,
        }
    }
    let mut count = 0u32;
    let mut items = Vec::new();
    for row in records.iter().filter(|r| r["recordType"] == "CPLAsset") {
        count = count.checked_add(1)?;
        if row["deleted"] == true {
            continue;
        }
        let id = row["recordName"].as_str()?;
        let key = row["fields"]["masterRef"]["value"]["recordName"].as_str()?;
        let live = masters.get(key)?;
        items.push(Item {
            id,
            zone,
            live: *live,
        });
    }
    let end = rank.checked_add(count).filter(|n| *n <= i32::MAX as u32)?;
    let next = match &v["continuationMarker"] {
        Value::String(m) if !m.trim().is_empty() => Some(format!("c:{end}:{m}")),
        Value::Null | Value::String(_) => (count > 0).then(|| format!("r:{end}")),
        _ => return None,
    };
    if next.is_some() && next.as_deref() == v["cursor"].as_str() {
        return None;
    }
    Some(Projection::Page { items, next })
}

/// Lowercase hexadecimal representation of a digest.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(result, "{b:02x}").expect("writing to a String");
    }
    result
}

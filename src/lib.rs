//! Offline MAIN-phase page projection. No client, cookie jar, filesystem or runtime.
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn read_page(input: String) -> String {
    serde_json::from_str::<Value>(&input)
        .ok()
        .and_then(|v| project(&v))
        .unwrap_or_else(|| json!({"error":"invalid"}))
        .to_string()
}

fn project(v: &Value) -> Option<Value> {
    let status = v["status"].as_u64()?;
    if status != 200 {
        let error = match status {
            401 | 421 => "expired",
            429 | 500..=599 => "retry",
            _ => "denied",
        };
        return Some(json!({"error":error}));
    }
    let zone = v["zone"].as_str().filter(|z| !z.is_empty())?;
    let rank = match &v["cursor"] {
        Value::Null => 0,
        Value::String(s) => {
            let number = s.strip_prefix("r:").or_else(|| {
                let (rank, token) = s.strip_prefix("c:")?.split_once(':')?;
                (!token.is_empty()).then_some(rank)
            })?;
            number.parse::<u32>().ok()?
        }
        _ => return None,
    };
    let records = v["records"].as_array()?;
    let mut masters = HashMap::new();
    for row in records {
        if row["recordType"].as_str()? == "CPLMaster" {
            masters.insert(row["recordName"].as_str()?, row);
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
        let master = masters.get(key)?;
        let live = !master["fields"]["resOriginalVidComplFileType"]["value"].is_null();
        items.push(json!({"id":id,"zone":zone,"live":live}));
    }
    let end = rank.checked_add(count).filter(|n| *n <= i32::MAX as u32)?;
    let next = match &v["continuationMarker"] {
        Value::String(m) if !m.trim().is_empty() => Some(format!("c:{end}:{m}")),
        Value::Null | Value::String(_) => (count > 0).then(|| format!("r:{end}")),
        _ => return None,
    };
    Some(json!({"items":items, "next":next}))
}

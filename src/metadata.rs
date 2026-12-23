//! Selected normalized metadata. Location is only emitted on explicit request.
use crate::library::Error;
use serde_json::{json, Value};

fn value<'a>(fields: &'a Value, name: &str) -> Result<Option<&'a Value>, Error> {
    fields
        .get(name)
        .map(|field| field.get("value").ok_or(Error::Invalid))
        .transpose()
}

fn flag(fields: &Value, name: &str) -> Result<bool, Error> {
    match value(fields, name)? {
        None => Ok(false),
        Some(v) => match v.as_u64() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(Error::Invalid),
        },
    }
}

pub(crate) fn matches(fields: &Value, collection: &str) -> Result<bool, Error> {
    let hidden = flag(fields, "isHidden")?;
    let deleted = flag(fields, "isDeleted")?;
    let favorite = flag(fields, "isFavorite")?;
    match collection {
        "visible" => Ok(!hidden && !deleted),
        "favorites" => Ok(favorite && !hidden && !deleted),
        "hidden" => Ok(hidden && !deleted),
        "recently-deleted" => Ok(deleted),
        _ => Err(Error::Invalid),
    }
}

pub(crate) fn extract(fields: &Value) -> Result<Value, Error> {
    let rating = if !matches(fields, "visible")? {
        Some(-1)
    } else if matches(fields, "favorites")? {
        Some(5)
    } else {
        None
    };
    let date = value(fields, "assetDate")?
        .map(|v| v.as_i64().ok_or(Error::Invalid))
        .transpose()?;
    let offset = value(fields, "timeZoneOffset")?
        .map(|v| v.as_i64().ok_or(Error::Invalid))
        .transpose()?
        .unwrap_or(0);
    if !(-86399..=86399).contains(&offset) {
        return Err(Error::Invalid);
    }
    let local = date
        .map(|t| {
            t.checked_add(1000 * offset)
                .filter(|millis| (-62135596800000..=253402300799999).contains(millis))
                .ok_or(Error::Invalid)
        })
        .transpose()?;
    let mut out =
        json!({"rating":rating,"utcMillis":date,"localMillis":local,"offsetSeconds":offset});
    if let Some(location) = value(fields, "location")? {
        for (src, key, max) in [("lat", "latitude", 90.0), ("lon", "longitude", 180.0)] {
            let n = location[src]
                .as_f64()
                .filter(|x| x.abs() <= max)
                .ok_or(Error::Invalid)?;
            out[key] = json!(n);
        }
    }
    Ok(out)
}

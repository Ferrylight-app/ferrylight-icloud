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

struct LocalTime {
    calendar: String,
    clock: String,
    offset: String,
    millis: i64,
}

pub(crate) fn calendar(fields: &Value) -> Result<String, Error> {
    Ok(local_time(&extract(fields)?)?
        .ok_or(Error::Missing)?
        .calendar)
}

fn local_time(data: &Value) -> Result<Option<LocalTime>, Error> {
    let Some(ms) = data["localMillis"].as_i64() else {
        return Ok(None);
    };
    let offset = data["offsetSeconds"].as_i64().ok_or(Error::Invalid)?;
    if offset % 60 != 0 {
        return Err(Error::Invalid);
    }
    let mut days = ms.div_euclid(86400000) + 719162;
    let seconds = ms.rem_euclid(86400000) / 1000;
    let mut year = 1;
    let leap = |y: i64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    loop {
        let length = if leap(year) { 366 } else { 365 };
        if days < length {
            break;
        }
        days -= length;
        year += 1;
    }
    for (m, length) in [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
    .iter()
    .enumerate()
    {
        if days < *length {
            return Ok(Some(LocalTime {
                calendar: format!("{year:04}-{:02}-{:02}", m + 1, days + 1),
                clock: format!(
                    "{:02}:{:02}:{:02}",
                    seconds / 3600,
                    seconds % 3600 / 60,
                    seconds % 60
                ),
                offset: format!(
                    "{}{:02}{:02}",
                    if offset < 0 { "-" } else { "+" },
                    offset.abs() / 3600,
                    offset.abs() % 3600 / 60
                ),
                millis: ms.rem_euclid(1000),
            }));
        }
        days -= length;
    }
    Err(Error::Invalid)
}

/// Standalone Exif APP1 payload, containing a little-endian TIFF and one Exif sub-IFD.
fn exif(date: LocalTime) -> Vec<u8> {
    let stamp = format!("{} {}\0", date.calendar.replace('-', ":"), date.clock);
    let zone = format!("{}:{}\0", &date.offset[..3], &date.offset[3..]);
    let sub = format!("{:03}\0", date.millis);
    let mut out = b"Exif\0\0II".to_vec();
    let short = |v: &mut Vec<u8>, n: u16| v.extend_from_slice(&n.to_le_bytes());
    let long = |v: &mut Vec<u8>, n: u32| v.extend_from_slice(&n.to_le_bytes());
    short(&mut out, 42);
    long(&mut out, 8);
    short(&mut out, 2);
    short(&mut out, 306);
    short(&mut out, 2);
    long(&mut out, 20);
    long(&mut out, 92);
    short(&mut out, 0x8769);
    short(&mut out, 4);
    long(&mut out, 1);
    long(&mut out, 38);
    long(&mut out, 0);
    short(&mut out, 4);
    // The primary and two Exif date tags reference the same timestamp.
    for (tag, n, pointer) in [
        (0x9003, 20, 92),
        (0x9004, 20, 92),
        (0x9011, 7, 112),
        (0x9291, 4, 0),
    ] {
        short(&mut out, tag);
        short(&mut out, 2);
        long(&mut out, n);
        if n == 4 {
            out.extend_from_slice(sub.as_bytes())
        } else {
            long(&mut out, pointer)
        }
    }
    long(&mut out, 0);
    out.extend_from_slice(stamp.as_bytes());
    out.extend_from_slice(zone.as_bytes());
    out
}

// The downloader uses a second-resolution UTC clock. Keep the high-precision
// metadata companion API separate from the JPEG interchange representation.
fn jpeg_time(ms: i64) -> Result<Vec<u8>, Error> {
    if !(-62135596800000..=253402300799999).contains(&ms) {
        return Err(Error::Invalid);
    }
    let date = local_time(&json!({"localMillis":ms,"offsetSeconds":0}))?.ok_or(Error::Invalid)?;
    let stamp = format!("{} {}\0", date.calendar.replace('-', ":"), date.clock);
    if stamp.len() != 20 {
        return Err(Error::Invalid);
    }
    let mut bytes = b"Exif\0\0MM\x00*\x00\x00\x00\x08".to_vec();
    let entry = |v: &mut Vec<u8>, tag: u16, kind: u16, count: u32, at: u32| {
        v.extend_from_slice(&tag.to_be_bytes());
        v.extend_from_slice(&kind.to_be_bytes());
        v.extend_from_slice(&count.to_be_bytes());
        v.extend_from_slice(&at.to_be_bytes());
    };
    // Two IFD0 entries and the next-IFD pointer occupy 30 bytes after TIFF.
    let first = 8 + 30;
    let sub = first + 20;
    let second = sub + 2 + 2 * 12;
    bytes.extend_from_slice(&2u16.to_be_bytes());
    entry(&mut bytes, 306, 2, 20, first);
    entry(&mut bytes, 0x8769, 4, 1, sub);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(stamp.as_bytes());
    bytes.extend_from_slice(&2u16.to_be_bytes());
    entry(&mut bytes, 0x9003, 2, 20, second);
    entry(&mut bytes, 0x9004, 2, 20, second + 20);
    bytes.extend_from_slice(stamp.as_bytes());
    bytes.extend_from_slice(stamp.as_bytes());
    Ok(bytes)
}

pub(crate) fn sidecar(fields: &Value, format: &str) -> Result<Vec<u8>, Error> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let data = extract(fields)?;
    let local = local_time(&data)?;
    match format {
        "exif" => return Ok(exif(local.ok_or(Error::Missing)?)),
        "jpeg-time" => return jpeg_time(data["utcMillis"].as_i64().ok_or(Error::Missing)?),
        "xmp" | "xmp-download" => (),
        _ => return Err(Error::Invalid),
    }
    let mut text = String::from(
        r#"<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:exif="http://ns.adobe.com/exif/1.0/" xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/">"#,
    );
    let mut elements = Vec::new();
    let mut emit = |tag: &'static str, v: &str| elements.push((tag, format!("<{tag}>{v}</{tag}>")));
    for (src, tag) in [
        ("captionEnc", "dc:title"),
        ("extendedDescEnc", "dc:description"),
    ] {
        if let Some(raw) = value(fields, src)? {
            let decoded = STANDARD
                .decode(raw.as_str().ok_or(Error::Invalid)?)
                .map_err(|_| Error::Invalid)?;
            let mut s = String::from_utf8(decoded).map_err(|_| Error::Invalid)?;
            s.retain(|c| {
                matches!(c, '\t' | '\r' | '\n') || c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}')
            });
            if !s.is_empty() {
                emit(
                    tag,
                    &s.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                        .replace('\r', "&#13;"),
                )
            }
        }
    }
    for (key, tag) in [
        ("latitude", "exif:GPSLatitude"),
        ("longitude", "exif:GPSLongitude"),
        ("rating", "xmp:Rating"),
    ] {
        if !data[key].is_null() {
            emit(tag, &data[key].to_string())
        }
    }
    if let Some(date) = local {
        let stamp = format!("{}T{}{}", date.calendar, date.clock, date.offset);
        emit("xmp:CreateDate", &stamp);
        emit("photoshop:DateCreated", &stamp);
    }
    if format == "xmp-download" {
        // xmptk identifies the actual writer. Another writer's identifier
        // could cause that program to overwrite our companion on a later run.
        text = format!(
            r#"<?xml version='1.0' encoding='utf-8'?>
<x:xml_doc xmlns:x="adobe:ns:meta/" x:xmptk="{} {}"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">"#,
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        );
        for (prefix, uri) in [
            ("dc", "http://purl.org/dc/elements/1.1/"),
            ("exif", "http://ns.adobe.com/exif/1.0/"),
            ("photoshop", "http://ns.adobe.com/photoshop/1.0/"),
            ("xmp", "http://ns.adobe.com/xap/1.0/"),
        ] {
            let mut tags = elements
                .iter()
                .filter(|(k, _)| k.split_once(':').map(|x| x.0) == Some(prefix))
                .collect::<Vec<_>>();
            if tags.is_empty() {
                continue;
            }
            tags.sort_by_key(|(k, _)| *k == "xmp:Rating");
            text.push_str(&format!(
                r#"<rdf:Description rdf:about="" xmlns:{prefix}="{uri}">"#
            ));
            for (_, v) in tags {
                text.push_str(v);
            }
            text.push_str("</rdf:Description>");
        }
        text.push_str("</rdf:RDF></x:xml_doc>");
    } else {
        for (_, v) in elements {
            text.push_str(&v);
        }
        text.push_str("</rdf:Description></rdf:RDF></x:xmpmeta>");
    }
    Ok(text.into_bytes())
}

/// Build a color baseline JPEG with 4:2:0 sampling. Independent random
/// DC coefficients give the fixture distinct color and luminance tiles.
pub(crate) fn fixture(now: i64) -> Result<(String, Vec<u8>, String), Error> {
    let capture = now.checked_sub(86400).ok_or(Error::Invalid)?;
    let timestamp = |epoch: i64, offset: i64| -> Result<LocalTime, Error> {
        let ms = epoch.checked_mul(1000).ok_or(Error::Invalid)?;
        local_time(&extract(
            &json!({"assetDate":{"value":ms},"timeZoneOffset":{"value":offset}}),
        )?)?
        .ok_or(Error::Invalid)
    };
    let date = timestamp(now, 0)?;
    let name = format!(
        "ferrylight-live-{}-{}.jpg",
        date.calendar.replace('-', ""),
        date.clock.replace(':', "")
    );
    let mut image = vec![255, 216];
    let mut segment = |marker: u8, payload: &[u8]| {
        image.extend([255, marker]);
        image.extend(((payload.len() + 2) as u16).to_be_bytes());
        image.extend(payload);
    };
    segment(225, &exif(timestamp(capture, 5 * 3600)?));
    let mut quant = [1; 65];
    quant[0] = 0;
    segment(219, &quant);
    quant[0] = 1;
    segment(219, &quant);
    segment(
        192,
        &[8, 0, 240, 1, 64, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1],
    );
    // Give each upload a distinct image even when generated in the same
    // second. Each 8x8 tile has a DC value of +256 or -256 and no AC terms.
    use std::hash::{BuildHasher, RandomState};
    let tiles = RandomState::new();
    let mut dc = [0; 20];
    dc[2] = 3; // Two-bit Huffman codes for categories 0, 9 and 10.
    dc[17..].copy_from_slice(&[0, 9, 10]);
    segment(196, &dc);
    let mut ac = [0; 18];
    ac[0] = 16;
    ac[1] = 1; // End of block.
    segment(196, &ac);
    segment(218, &[3, 1, 0, 2, 0, 3, 0, 0, 63, 0]);
    let mut previous = [0i32; 3];
    let mut bits = 0_u32;
    let mut used = 0;
    // Each 16x16 unit contains four Y blocks and one each for Cb and Cr.
    // DC prediction is per component, including across unit boundaries.
    for tile in 0..20 * 15 * 6 {
        let channel = [0, 0, 0, 0, 1, 2][tile % 6];
        let current = if tiles.hash_one(tile) & 1 == 0 {
            256
        } else {
            -256
        };
        let delta = current - previous[channel];
        previous[channel] = current;
        let (prefix, len) = match delta.abs() {
            0 => (0, 0),
            256 => (1, 9),
            _ => (2, 10),
        };
        let magnitude = if delta < 0 {
            (1 << len) - 1 + delta
        } else {
            delta
        };
        bits = (bits << (len + 3)) | (prefix << (len + 1)) | ((magnitude as u32) << 1);
        used += len + 3;
        while used >= 8 {
            used -= 8;
            let byte = (bits >> used) as u8;
            image.push(byte);
            if byte == 255 {
                image.push(0)
            }
        }
    }
    if used > 0 {
        let pad = 8 - used;
        let byte = ((bits << pad) | ((1 << pad) - 1)) as u8;
        image.push(byte);
        if byte == 255 {
            image.push(0)
        }
    }
    image.extend([255, 217]);
    Ok((name, image, format!("{capture}\n")))
}

/// Check bounded little-endian fixture EXIF against the separate UTC marker.
/// Reject absent, ambiguous and unsupported timestamps before starting an audit.
#[cfg(unix)]
pub(crate) fn fixture_date(bytes: &[u8], epoch: u64) -> Option<()> {
    fn u16_at(b: &[u8], p: usize) -> Option<usize> {
        Some(u16::from_le_bytes(b.get(p..p.checked_add(2)?)?.try_into().ok()?) as usize)
    }
    fn u32_at(b: &[u8], p: usize) -> Option<usize> {
        Some(u32::from_le_bytes(b.get(p..p.checked_add(4)?)?.try_into().ok()?) as usize)
    }
    fn tag(b: &[u8], dir: usize, key: usize, kind: usize, len: usize) -> Option<usize> {
        let n = u16_at(b, dir)?;
        let mut value = None;
        for i in 0..n.min(65) {
            let p = dir.checked_add(2 + 12 * i)?;
            let entry = b.get(p..p.checked_add(12)?)?;
            if u16_at(entry, 0)? == key {
                if value.is_some() || u16_at(entry, 2)? != kind || u32_at(entry, 4)? != len {
                    return None;
                }
                value = Some(u32_at(entry, 8)?);
            }
        }
        (n <= 64).then_some(value)?
    }
    let mut image = bytes.strip_prefix(&[255, 216])?;
    let mut found = false;
    while let [255, marker, rest @ ..] = image {
        if *marker == 218 {
            return found.then_some(());
        }
        let len = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?) as usize;
        let payload = rest.get(2..len)?;
        image = rest.get(len..)?;
        if *marker != 225 || !payload.starts_with(b"Exif\0\0") {
            continue;
        }
        if found || !(86400..=253402214399).contains(&epoch) {
            return None;
        }
        let b = payload.get(6..)?;
        b.strip_prefix(b"II*\0")?;
        let dir = tag(b, u32_at(b, 4)?, 0x8769, 4, 1)?;
        let date = b.get(tag(b, dir, 0x9003, 2, 20)?..)?.get(..20)?;
        let zone = b.get(tag(b, dir, 0x9011, 2, 7)?..)?.get(..7)?;
        let digit = |x: u8| x.checked_sub(b'0').filter(|v| *v <= 9).map(i64::from);
        let h = digit(zone[1])? * 10 + digit(zone[2])?;
        let m = digit(zone[4])? * 10 + digit(zone[5])?;
        if h > 14 || m >= 60 || zone[3] != b':' || zone[6] != 0 {
            return None;
        }
        let offset = (h * 3600 + m * 60)
            * match zone[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
        let t =
            local_time(&json!({"localMillis":(epoch as i64+offset)*1000,"offsetSeconds":offset}))
                .ok()??;
        if date != format!("{} {}\0", t.calendar.replace('-', ":"), t.clock).as_bytes() {
            return None;
        }
        found = true;
    }
    None
}

#[cfg(all(test, unix))]
mod capture_check {
    #[test]
    fn read_fixture_exif() {
        let (.., jpeg, _) = super::fixture(1700086400).unwrap();
        assert_eq!(super::fixture_date(&jpeg, 1700000000), Some(()));
        assert_eq!(super::fixture_date(&jpeg, 1700000001), None);
        for n in 0..150 {
            assert_eq!(super::fixture_date(&jpeg[..n], 1700000000), None);
        }
    }
}

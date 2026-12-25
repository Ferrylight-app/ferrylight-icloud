use ferrylight_icloud::library::Error;
pub(super) fn midnight(s: &str) -> Result<i64, ()> {
    if s.len() != 10
        || !s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return Err(());
    }
    let year = s[..4].parse::<i64>().map_err(|_| ())?;
    let month = s[5..7].parse::<usize>().map_err(|_| ())?;
    let day = s[8..].parse::<i64>().map_err(|_| ())?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        if leap { 29 } else { 28 },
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
    ];
    if year < 1 || !(1..=12).contains(&month) || !(1..=lengths[month - 1]).contains(&day) {
        return Err(());
    }
    let past = year - 1;
    let days = past * 365 + past / 4 - past / 100
        + past / 400
        + lengths[..month - 1].iter().sum::<i64>()
        + day
        - 1;
    Ok((days - 719162) * 86400000)
}

/// ISO dates use UTC midnight. Timestamps require an explicit zone to avoid host-local ambiguity.
pub(super) fn timestamp(value: &str) -> Result<i64, ()> {
    if !value.is_ascii() || value.len() < 10 {
        return Err(());
    }
    let base = midnight(&value[..10])?;
    if value.len() == 10 {
        return Ok(base);
    }
    let digits = |s: &str, max: i64| {
        if s.len() != 2 || !s.bytes().all(|v| v.is_ascii_digit()) {
            return Err(());
        }
        let number = s.parse::<i64>().map_err(|_| ())?;
        (number <= max).then_some(number).ok_or(())
    };
    let time = value[10..].strip_prefix('T').ok_or(())?;
    let (clock, offset) = if let Some(clock) = time.strip_suffix('Z') {
        (clock, 0)
    } else {
        let (clock, zone) = time.split_at(time.len().checked_sub(6).ok_or(())?);
        let sign = match zone.as_bytes()[0] {
            b'+' => 1,
            b'-' => -1,
            _ => return Err(()),
        };
        if &zone[3..4] != ":" {
            return Err(());
        }
        (
            clock,
            sign * (digits(&zone[1..3], 23)? * 60 + digits(&zone[4..], 59)?),
        )
    };
    let (h, rest) = clock.split_once(':').ok_or(())?;
    let (m, sec) = rest.split_once(':').ok_or(())?;
    let (s, millis) = if let Some((s, fraction)) = sec.split_once('.') {
        if fraction.is_empty()
            || fraction.len() > 3
            || !fraction.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(());
        }
        (
            s,
            fraction.parse::<i64>().map_err(|_| ())? * 10_i64.pow(3 - fraction.len() as u32),
        )
    } else {
        (sec, 0)
    };
    let minutes = digits(h, 23)? * 60 + digits(m, 59)? - offset;
    Ok(base + (minutes * 60 + digits(s, 59)?) * 1000 + millis)
}

// Bound both pattern count and the total amount of wildcard matching work.
pub(super) fn matches_name(pattern: &str, name: &str, budget: &mut usize) -> Result<bool, Error> {
    let p = pattern.as_bytes();
    let n = name.as_bytes();
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < n.len() {
        *budget = budget.checked_sub(1).ok_or(Error::Limit)?;
        if p.get(i) == Some(&b'*') {
            star = Some((i, j));
            i += 1;
        } else if p
            .get(i)
            .is_some_and(|c| *c == b'?' || c.eq_ignore_ascii_case(&n[j]))
        {
            i += 1;
            j += 1;
        } else if let Some((at, pos)) = star {
            i = at + 1;
            j = pos + 1;
            star = Some((at, j));
        } else {
            return Ok(false);
        }
    }
    Ok(p[i..].iter().all(|c| *c == b'*'))
}

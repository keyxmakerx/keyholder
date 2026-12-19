//! Durations as agents write them: `90s`, `15m`, `2h`, `1d`, `1h30m`.

use crate::Error;

/// Parses a duration into seconds. Every number needs a unit.
///
/// # Errors
/// [`Error::Usage`] when the text is not a duration or is out of range.
pub fn parse_secs(text: &str) -> Result<u32, Error> {
    let bad = || {
        Error::Usage(format!(
            "'{}' is not a duration; write it like 90s, 15m, 2h, 1d or 1h30m",
            crate::output::clean(text, 40)
        ))
    };
    let mut total: u64 = 0;
    let mut num: Option<u64> = None;
    for c in text.chars() {
        if let Some(d) = c.to_digit(10) {
            let n = num.unwrap_or(0).checked_mul(10).ok_or_else(bad)? + u64::from(d);
            num = Some(n);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(bad()),
        };
        let n = num.take().ok_or_else(bad)?;
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(bad)?;
    }
    if num.is_some() || total == 0 {
        return Err(bad());
    }
    u32::try_from(total).map_err(|_| bad())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_units_and_sums() {
        assert_eq!(parse_secs("90s").unwrap(), 90);
        assert_eq!(parse_secs("15m").unwrap(), 900);
        assert_eq!(parse_secs("2h").unwrap(), 7200);
        assert_eq!(parse_secs("1d").unwrap(), 86_400);
        assert_eq!(parse_secs("1h30m").unwrap(), 5400);
    }

    #[test]
    fn refuses_bare_numbers_zero_and_junk() {
        for t in ["", "10", "0s", "h", "1x", "1h 30m", "-1h", "99999999999d"] {
            assert!(parse_secs(t).is_err(), "{t}");
        }
    }
}

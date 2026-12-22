//! Plain-language formatting for the screens: durations, relative and local times, kinds.

use kh_core::model::KeyKind;

/// Milliseconds since the Unix epoch, now.
#[must_use]
pub fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0),
    )
    .unwrap_or(i64::MAX)
}

/// "2 h", "1 h 30 min", "45 min", "40 s".
#[must_use]
pub fn duration(secs: i64) -> String {
    let secs = secs.max(0);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    match (h, m) {
        (0, 0) => format!("{s} s"),
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// A short countdown for a key tag's ring: "14m", "1h 10", "40s".
#[must_use]
pub fn countdown(secs: i64) -> String {
    let secs = secs.max(0);
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    if h > 0 {
        format!("{h}h {m:02}")
    } else if m > 0 {
        format!("{m}m")
    } else {
        format!("{secs}s")
    }
}

/// "just now", "4 min ago", "3 h ago", "2 days ago".
#[must_use]
pub fn ago(then_ms: i64, now_ms: i64) -> String {
    let s = (now_ms - then_ms).max(0) / 1000;
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86_400 => format!("{} h ago", s / 3600),
        86_400..172_800 => "yesterday".into(),
        _ => format!("{} days ago", s / 86_400),
    }
}

/// "in 40 min", "in 5 h", "in 12 days".
#[must_use]
pub fn ahead(then_ms: i64, now_ms: i64) -> String {
    let s = (then_ms - now_ms).max(0) / 1000;
    match s {
        0..60 => "in under a minute".into(),
        60..3600 => format!("in {} min", s / 60),
        3600..172_800 => format!("in {} h", s / 3600),
        _ => format!("in {} days", s / 86_400),
    }
}

/// "2026-12-21" for a timestamp, in the owner's time zone.
#[must_use]
pub fn date(ms: i64, utc_offset_minutes: i32) -> String {
    time::OffsetDateTime::from_unix_timestamp(
        ms.div_euclid(1000) + i64::from(utc_offset_minutes) * 60,
    )
    .map_or_else(|_| "unknown".into(), |t| t.date().to_string())
}

/// The local minute of the day for a timestamp, in the owner's time zone.
#[must_use]
pub fn local_minute(ms: i64, utc_offset_minutes: i32) -> u16 {
    let m = (ms.div_euclid(60_000) + i64::from(utc_offset_minutes)).rem_euclid(1440);
    u16::try_from(m).unwrap_or(0)
}

/// "02:14" for a local minute of the day.
#[must_use]
pub fn hhmm(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

/// "02:14" for a timestamp, in the owner's time zone.
#[must_use]
pub fn clock(ms: i64, utc_offset_minutes: i32) -> String {
    hhmm(local_minute(ms, utc_offset_minutes))
}

/// The kind of key in words.
#[must_use]
pub fn kind(k: KeyKind) -> &'static str {
    match k {
        KeyKind::Password => "Password",
        KeyKind::Login => "Username and password",
        KeyKind::ApiKey => "API key",
        KeyKind::Token => "Token",
        KeyKind::SshKey => "SSH key",
        KeyKind::Certificate => "Certificate",
        KeyKind::Env => ".env file",
        KeyKind::Text => "Text",
    }
}

/// "1 use" or "3 uses". One use is one request through the broker.
#[must_use]
pub fn uses(n: i64) -> String {
    if n == 1 {
        "1 use".into()
    } else {
        format!("{n} uses")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_plainly() {
        assert_eq!(duration(7200), "2 h");
        assert_eq!(duration(5400), "1 h 30 min");
        assert_eq!(duration(2700), "45 min");
        assert_eq!(duration(40), "40 s");
        assert_eq!(countdown(4200), "1h 10");
        assert_eq!(countdown(840), "14m");
    }

    #[test]
    fn local_time_wraps_the_day() {
        // 00:30 UTC is 23:30 the day before at UTC-1.
        assert_eq!(clock(30 * 60_000, -60), "23:30");
        assert_eq!(clock(30 * 60_000, 120), "02:30");
    }

    #[test]
    fn dates_and_times_ahead() {
        // 23:30 UTC on 1 January is already 2 January at UTC+1.
        assert_eq!(date(84_600_000, 0), "1970-01-01");
        assert_eq!(date(84_600_000, 60), "1970-01-02");
        assert_eq!(ahead(30 * 86_400_000, 0), "in 30 days");
        assert_eq!(ahead(59 * 60_000, 0), "in 59 min");
        assert_eq!(ahead(0, 5), "in under a minute");
    }

    #[test]
    fn ago_is_rounded_down() {
        assert_eq!(ago(0, 59_000), "just now");
        assert_eq!(ago(0, 4 * 60_000 + 5), "4 min ago");
        assert_eq!(ago(0, 3 * 3_600_000), "3 h ago");
    }
}

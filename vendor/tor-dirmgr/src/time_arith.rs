//! tor-socks5 local patch: checked reset deadlines.
use std::time::{Duration, SystemTime};

/// Ignore unrepresentable tolerance.
pub(crate) fn reset_at(end: SystemTime, tolerance: Duration) -> SystemTime {
    end.checked_add(tolerance).unwrap_or(end)
}

/// Return None outside the calendar range supported by time.
pub(crate) fn checked_datetime(t: SystemTime) -> Option<time::OffsetDateTime> {
    let nanos = match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    };
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}

#[test]
fn reset_overflow() {
    let end = SystemTime::UNIX_EPOCH;
    assert_eq!(reset_at(end, Duration::MAX), end);
    assert_eq!(
        reset_at(end, Duration::from_secs(60)),
        end + Duration::from_secs(60)
    );
}

#[test]
fn checked_datetime_extremes() {
    let t = SystemTime::UNIX_EPOCH
        .checked_sub(Duration::from_millis(1500))
        .expect("representable time");
    let dt = checked_datetime(t).expect("pre-epoch time");
    assert_eq!(dt.unix_timestamp_nanos(), -1_500_000_000);

    let last_day = SystemTime::from(time::Date::MAX.midnight().assume_utc());
    assert!(checked_datetime(last_day + Duration::from_secs(86_400)).is_none());
}

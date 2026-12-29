//! Suspend detection: `CLOCK_BOOTTIME` advances while the device sleeps,
//! the monotonic clock does not.

use std::time::Duration;

/// Shorter suspends are routine and leave channels alone.
const MIN_SLEEP: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct SleepDetector {
    offset: Option<Duration>,
}

impl SleepDetector {
    /// Time asleep since the previous observation, when it counts.
    fn observe(&mut self, boottime: Duration, monotonic: Duration) -> Option<Duration> {
        let offset = boottime.saturating_sub(monotonic);
        let slept = offset.saturating_sub(self.offset.replace(offset)?);
        (slept >= MIN_SLEEP).then_some(slept)
    }

    pub(super) fn poll(&mut self) -> Option<Duration> {
        self.poll_sample(clocks())
    }

    pub(super) fn poll_sample(&mut self, sample: Option<(Duration, Duration)>) -> Option<Duration> {
        let (boottime, monotonic) = sample?;
        self.observe(boottime, monotonic)
    }
}

#[cfg(target_os = "android")]
pub(super) fn clocks() -> Option<(Duration, Duration)> {
    fn read(clock: libc::clockid_t) -> Option<Duration> {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `time` is a valid, writable timespec for the whole call.
        let status = unsafe { libc::clock_gettime(clock, &mut time) };
        (status == 0).then(|| {
            Duration::new(
                u64::try_from(time.tv_sec).unwrap_or(0),
                u32::try_from(time.tv_nsec).unwrap_or(0),
            )
        })
    }
    Some((read(libc::CLOCK_BOOTTIME)?, read(libc::CLOCK_MONOTONIC)?))
}

#[cfg(not(target_os = "android"))]
pub(super) fn clocks() -> Option<(Duration, Duration)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_only_long_suspends_once() {
        let secs = Duration::from_secs;
        let mut detector = SleepDetector::default();
        assert_eq!(detector.observe(secs(100), secs(100)), None);
        assert_eq!(detector.observe(secs(135), secs(105)), None);
        assert_eq!(detector.observe(secs(3740), secs(110)), Some(secs(3600)));
        assert_eq!(detector.observe(secs(3745), secs(115)), None);
    }
}

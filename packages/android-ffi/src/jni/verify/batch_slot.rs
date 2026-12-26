//! Single-slot admission for QR verification batches.

use std::sync::Mutex;
use tokio::sync::watch;

static ACTIVE_BATCH: Mutex<Option<watch::Sender<bool>>> = Mutex::new(None);

pub(super) struct Batch {
    pub(super) stop: watch::Receiver<bool>,
}

impl Batch {
    /// Admit a batch only when the slot is empty. A cancelled batch stays
    /// admitted until its guard is dropped.
    pub(super) fn begin() -> Option<Self> {
        let (sender, stop) = watch::channel(false);
        let mut active = ACTIVE_BATCH.lock().unwrap_or_else(|p| p.into_inner());
        if active.is_some() {
            return None;
        }
        *active = Some(sender);
        Some(Self { stop })
    }
}

/// Signal cancellation without releasing admission; the batch guard owns slot
/// lifetime and clears it only when dropped.
pub(super) fn cancel() {
    if let Some(sender) = ACTIVE_BATCH
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
    {
        let _ = sender.send(true);
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        ACTIVE_BATCH
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;

    fn serial() -> MutexGuard<'static, ()> {
        static TEST_LOCK: Mutex<()> = Mutex::new(());
        TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[test]
    fn rejects_overlap_and_cancel_does_not_release_slot() {
        let _serial = serial();
        let batch = Batch::begin().expect("first batch admitted");
        assert!(Batch::begin().is_none());
        cancel();
        assert!(*batch.stop.borrow());
        assert!(Batch::begin().is_none());
        drop(batch);
        let next = Batch::begin();
        assert!(next.is_some());
    }
}

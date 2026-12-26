use std::sync::Arc;

pub(super) trait Done: Send + Sync {
    fn emit_done(&self);
}

impl Done for crate::callback::JavaBridgeCheckCallback {
    fn emit_done(&self) {
        crate::callback::JavaBridgeCheckCallback::emit_done(self);
    }
}

pub(super) struct Completion<T: Done>(pub(super) Arc<T>);

impl<T: Done> Drop for Completion<T> {
    fn drop(&mut self) {
        self.0.emit_done();
    }
}

#[cfg(test)]
mod tests {
    use super::{Completion, Done};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct Fake(AtomicUsize);

    impl Done for Fake {
        fn emit_done(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn emits_once_on_normal_drop() {
        let fake = Arc::new(Fake(AtomicUsize::new(0)));
        drop(Completion(Arc::clone(&fake)));
        assert_eq!(fake.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn emits_once_on_unwind() {
        let fake = Arc::new(Fake(AtomicUsize::new(0)));
        let result = std::panic::catch_unwind({
            let fake = Arc::clone(&fake);
            move || {
                let _completion = Completion(fake);
                panic!("test unwind");
            }
        });
        assert!(result.is_err());
        assert_eq!(fake.0.load(Ordering::SeqCst), 1);
    }
}

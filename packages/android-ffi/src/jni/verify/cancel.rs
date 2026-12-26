pub(super) async fn stop_wait(mut stop: tokio::sync::watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    // `changed()` returns an error when the sender closes; closure is a stop.
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// Run a check until it completes or the stop channel requests cancellation.
pub(crate) async fn cancellable<T>(
    stop: tokio::sync::watch::Receiver<bool>,
    check: impl std::future::Future<Output = T>,
) -> Result<T, ()> {
    tokio::select! {
        biased;
        _ = stop_wait(stop) => Err(()),
        result = check => Ok(result),
    }
}

#[cfg(test)]
mod tests {
    use super::cancellable;
    use std::{
        cell::Cell,
        future::{poll_fn, Future},
        pin::{pin, Pin},
        task::{Context, Poll, Waker},
    };
    use tokio::sync::watch;

    fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
        let waker = Waker::noop();
        Pin::new(future).poll(&mut Context::from_waker(waker))
    }

    #[test]
    fn pending_check_polled_before_cancel_then_cancelled() {
        let (tx, rx) = watch::channel(false);
        let check = Cell::new(false);
        let check_future = poll_fn(|_| {
            check.set(true);
            Poll::<()>::Pending
        });
        let mut future = pin!(cancellable(rx, check_future));
        assert!(poll_once(&mut future).is_pending());
        assert!(check.get());
        tx.send(true).expect("receiver remains open");
        assert_eq!(poll_once(&mut future), Poll::Ready(Err(())));
    }

    #[test]
    fn pre_cancelled_returns_without_polling_check() {
        let (_tx, rx) = watch::channel(true);
        let check = Cell::new(false);
        let check_future = poll_fn(|_| {
            check.set(true);
            Poll::<()>::Pending
        });
        let mut future = pin!(cancellable(rx, check_future));
        assert_eq!(poll_once(&mut future), Poll::Ready(Err(())));
        assert!(!check.get());
    }

    #[test]
    fn sender_closure_cancels() {
        let (tx, rx) = watch::channel(false);
        let mut future = pin!(cancellable(rx, std::future::pending::<()>()));
        assert!(poll_once(&mut future).is_pending());
        drop(tx);
        assert_eq!(poll_once(&mut future), Poll::Ready(Err(())));
    }

    #[test]
    fn normal_completion_returns_value() {
        let (_tx, rx) = watch::channel(false);
        let mut future = pin!(cancellable(rx, std::future::ready(42)));
        assert_eq!(poll_once(&mut future), Poll::Ready(Ok(42)));
    }
}

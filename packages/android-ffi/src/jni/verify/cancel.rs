pub(super) async fn stop_wait(mut stop: tokio::sync::watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    // `changed()` returns an error when the sender closes; closure is a stop.
    let _ = stop.wait_for(|stopped| *stopped).await;
}

#[cfg(test)]
mod tests {
    use super::stop_wait;
    use tokio::sync::watch;

    #[tokio::test]
    async fn pre_cancelled_returns_immediately() {
        let (_tx, rx) = watch::channel(true);
        tokio::time::timeout(std::time::Duration::from_millis(50), stop_wait(rx))
            .await
            .expect("pre-cancelled receiver must resolve");
    }

    #[tokio::test]
    async fn pending_check_is_cancelled() {
        let (tx, rx) = watch::channel(false);
        let check = std::future::pending::<()>();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stop_wait(rx) => true,
                _ = check => false,
            }
        });
        tx.send(true).expect("receiver remains open");
        assert!(task.await.expect("task must complete"));
    }
}

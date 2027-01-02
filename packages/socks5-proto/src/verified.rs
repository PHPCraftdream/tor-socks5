//! Адаптер подтверждений для входящих запросов SDK.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use resocks5_net::server::{IncomingRequest, ServerError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

/// Boxed future returned by [`ProofVerifier::admit`].
pub type AdmitFuture<'a> = Pin<Box<dyn Future<Output = Option<Box<dyn ProofPermit>>> + Send + 'a>>;

/// Проверка учётных данных и получение непрозрачного подтверждения.
pub trait ProofVerifier: Send + Sync {
    /// Подтверждение должно быть пригодно для передачи между потоками.
    type Proof: Send + 'static;

    /// Выполняется в блокирующем пуле; отмена не останавливает проверку.
    fn verify_proof(&self, username: &str, password: &str) -> Option<Self::Proof>;

    /// Имя, привязанное к подтверждению.
    fn username<'a>(&self, proof: &'a Self::Proof) -> &'a str;

    /// Wait until this attempt may verify credentials; `None` refuses it as an
    /// authentication failure. Awaited in the handshake future before any
    /// blocking verification slot is taken, and cancelled with the handshake
    /// deadline or the connection. The default admits at once.
    fn admit<'a>(&'a self, username: &'a str) -> AdmitFuture<'a> {
        let _ = username;
        Box::pin(std::future::ready(Some(
            Box::new(ImmediatePermit) as Box<dyn ProofPermit>
        )))
    }
}

/// Admission of one credential verification attempt.
///
/// [`accept_verified`] awaits [`ProofVerifier::admit`] in the handshake future
/// and moves the returned permit into the blocking verification, so a verifier
/// that serializes or throttles attempts per client waits without holding a
/// blocking thread or a global verification slot. [`ProofPermit::finish`] runs
/// on the blocking worker with the outcome, so a cancelled or timed-out
/// handshake cannot skip failure accounting; dropping the permit without
/// `finish` only releases what admission reserved.
pub trait ProofPermit: Send + 'static {
    /// Report whether the credentials verified and release the admission.
    fn finish(self: Box<Self>, verified: bool);
}

struct ImmediatePermit;

impl ProofPermit for ImmediatePermit {
    fn finish(self: Box<Self>, _verified: bool) {}
}

/// Результат успешного рукопожатия; создать его извне нельзя.
pub struct VerifiedRequest<P> {
    request: IncomingRequest,
    proof: Option<P>,
}

impl<P> VerifiedRequest<P> {
    /// Запрос SDK.
    pub fn request(&self) -> &IncomingRequest {
        &self.request
    }

    /// Извлекает запрос и подтверждение, полученные в одном рукопожатии.
    pub fn into_parts(self) -> (IncomingRequest, Option<P>) {
        (self.request, self.proof)
    }
}

/// Ошибка SDK или нарушение соответствия подтверждения запросу.
#[derive(Debug)]
pub enum VerifiedError {
    /// Ошибка рукопожатия SDK.
    Handshake(ServerError),
    /// SDK вернул запрос без соответствующего подтверждения.
    IdentityMismatch,
}

impl std::fmt::Display for VerifiedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Handshake(error) => write!(f, "handshake error: {error}"),
            Self::IdentityMismatch => f.write_str("confirmation does not match the request"),
        }
    }
}

impl std::error::Error for VerifiedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Handshake(error) => Some(error),
            Self::IdentityMismatch => None,
        }
    }
}

/// Принимает запрос и возвращает подтверждение только после успеха SDK.
///
/// cancel-safe: NO — чтение и запись SDK могут завершиться частично; после
/// ошибки, истечения срока или отмены поток и его буфер следует отбросить.
/// Уже запущенная или ожидающая блокирующая проверка продолжится после отмены,
/// удерживая слот до выхода; её результат будет отброшен.
pub async fn accept_verified<S, V>(
    stream: &mut S,
    deadline: Instant,
    auth: Option<Arc<V>>,
) -> Result<VerifiedRequest<V::Proof>, VerifiedError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    V: ProofVerifier + ?Sized + 'static,
{
    let Some(auth) = auth else {
        // Анонимный путь: без Arc<Mutex>, слотов и capture — отклоняем любой
        // неожиданный запрос учётных данных, подтверждение не создаётся.
        let request =
            super::backend::accept_checked(stream, deadline, false, |_, _| async { false })
                .await
                .map_err(VerifiedError::Handshake)?;
        if request.username().is_some() {
            return Err(VerifiedError::IdentityMismatch);
        }
        return Ok(VerifiedRequest {
            request,
            proof: None,
        });
    };
    #[cfg(test)]
    note_capture_construction();
    let capture = Arc::new(Mutex::new(None));
    let callback_capture = Arc::clone(&capture);
    let slots = super::verification_slots();
    let admission = super::verification_admission();
    let request =
        super::backend::accept_checked(stream, deadline, true, move |username, password| {
            let verifier = Arc::clone(&auth);
            let slots = Arc::clone(&slots);
            let admission = Arc::clone(&admission);
            let callback_capture = Arc::clone(&callback_capture);
            async move {
                // Host-side admission (per-source turn and failure cooldown)
                // waits here, in the handshake future: no blocking thread and
                // no verification slot is held while queued.
                let Some(turn) = verifier.admit(&username).await else {
                    return false;
                };
                // Bounded wait list: running plus waiting attempts are capped
                // process-wide; beyond it the attempt fails closed.
                let Ok(waiting) = admission.try_acquire_owned() else {
                    return false;
                };
                // Wait for a blocking slot without holding a thread; the
                // handshake deadline cancels this await.
                let Ok(slot) = slots.clone().acquire_owned().await else {
                    return false;
                };
                // fire-and-forget: detached by design only on cancellation;
                // the blocking verifier retains its permits until it finishes.
                let result = tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    let _waiting = waiting;
                    let proof = verifier.verify_proof(&username, &password);
                    turn.finish(proof.is_some());
                    let proof = proof?;
                    if verifier.username(&proof) != username {
                        return None;
                    }
                    Some((username, proof))
                })
                .await;
                let Ok(Some(value)) = result else {
                    return false;
                };
                let Ok(mut slot) = callback_capture.lock() else {
                    return false;
                };
                if slot.is_some() {
                    return false;
                }
                *slot = Some(value);
                true
            }
        })
        .await
        .map_err(VerifiedError::Handshake)?;
    let captured = capture
        .lock()
        .map_err(|_| VerifiedError::IdentityMismatch)?
        .take();
    let proof = match (request.username(), captured) {
        (Some(username), Some((verified, proof))) if username == verified => Some(proof),
        _ => return Err(VerifiedError::IdentityMismatch),
    };
    Ok(VerifiedRequest { request, proof })
}

#[cfg(test)]
thread_local! {
    /// Test-only deterministic counter: how many capture Arc<Mutex<..>>
    /// constructors the auth branch of `accept_verified` has run.
    static CAPTURE_CONSTRUCTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_capture_construction() {
    CAPTURE_CONSTRUCTIONS.with(|counter| counter.set(counter.get() + 1));
}

#[cfg(test)]
fn capture_constructions() -> usize {
    CAPTURE_CONSTRUCTIONS.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    struct YesVerifier;

    impl ProofVerifier for YesVerifier {
        type Proof = String;

        fn verify_proof(&self, username: &str, _: &str) -> Option<Self::Proof> {
            Some(username.to_owned())
        }

        fn username<'a>(&self, proof: &'a Self::Proof) -> &'a str {
            proof
        }
    }

    #[tokio::test]
    async fn anonymous_path_allocates_no_capture_or_slots() {
        let (mut server, mut client) = duplex(256);
        // SOCKS5 anonymous handshake + CONNECT.
        client.write_all(&[5, 1, 0]).await.unwrap();
        client
            .write_all(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        let before = capture_constructions();
        let verified = accept_verified(
            &mut server,
            Instant::now() + Duration::from_secs(30),
            None::<Arc<YesVerifier>>,
        )
        .await
        .unwrap();
        let after = capture_constructions();
        assert_eq!(after, before);
        let (request, proof) = verified.into_parts();
        assert!(proof.is_none());
        assert_eq!(request.username(), None);
        drop(server);
        let mut replies = Vec::new();
        client.read_to_end(&mut replies).await.unwrap();
        // No premature tunnel success beyond the method + request replies.
        assert_eq!(&replies[..2], &[5, 0]);
    }

    #[tokio::test]
    async fn anonymous_rejects_credentials_with_no_capture_allocation() {
        let (mut server, mut client) = duplex(256);
        // Client offers the username/password method; server must refuse it.
        client.write_all(&[5, 1, 2]).await.unwrap();
        let before = capture_constructions();
        let result = accept_verified(
            &mut server,
            Instant::now() + Duration::from_secs(30),
            None::<Arc<YesVerifier>>,
        )
        .await;
        let after = capture_constructions();
        assert!(matches!(result, Err(VerifiedError::Handshake(_))));
        assert_eq!(after, before);
        drop(server);
        let mut replies = Vec::new();
        client.read_to_end(&mut replies).await.unwrap();
        assert_eq!(replies, [5, 255]);
    }

    #[tokio::test]
    async fn auth_path_still_constructs_capture_once_per_handshake() {
        let (mut server, mut client) = duplex(1024);
        client.write_all(&[5, 1, 2]).await.unwrap();
        // username "alice", password "public".
        client
            .write_all(&[
                1, 5, b'a', b'l', b'i', b'c', b'e', 6, b'p', b'u', b'b', b'l', b'i', b'c',
            ])
            .await
            .unwrap();
        client
            .write_all(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        let before = capture_constructions();
        let verified = accept_verified(
            &mut server,
            Instant::now() + Duration::from_secs(30),
            Some(Arc::new(YesVerifier)),
        )
        .await
        .unwrap();
        let after = capture_constructions();
        assert!(after > before);
        let (request, proof) = verified.into_parts();
        assert_eq!(request.username(), Some("alice"));
        assert_eq!(proof.as_deref(), Some("alice"));
    }
}

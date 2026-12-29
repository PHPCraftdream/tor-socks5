use super::*;

/// JNI entry point: `nativeNotifyNetworkEvent(int event)`.
///
/// `0` = device woke up, `1` = the default network changed or came back.
/// Returns at once; ignored unless the engine is `On`.
#[no_mangle]
pub extern "system" fn Java_org_torproject_android_service_TorSocks5Bridge_nativeNotifyNetworkEvent(
    _env: JNIEnv,
    _class: JClass,
    event: jint,
) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| engine::watchdog::notify(event)));
}

/// JNI entry point: `nativeGetHealth()`.
///
/// `"ok"`, `"checking"`, `"recovering"` or `"failed"`; `null` when the engine
/// is not running. `"failed"` asks for `nativeStop` and `nativeStart`.
#[no_mangle]
pub extern "system" fn Java_org_torproject_android_service_TorSocks5Bridge_nativeGetHealth(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        let status = get_status()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        health_for_status(&status, engine::watchdog::health)
            .and_then(|text| env.new_string(text).ok())
            .map_or(std::ptr::null_mut(), |text| text.into_raw())
    })) {
        Ok(value) => value,
        Err(_) => std::ptr::null_mut(),
    }
}

/// Production mapping shared by the JNI boundary and offline readiness tests.
pub(crate) fn health_for_status(
    status: &EngineStatus,
    running_health: impl FnOnce() -> Option<&'static str>,
) -> Option<&'static str> {
    match status {
        EngineStatus::Starting(_) => Some("checking"),
        EngineStatus::On(_) => running_health(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::health_for_status;
    use crate::EngineStatus;

    #[test]
    fn health_mapping_matches_jni_contract() {
        let on = EngineStatus::On("127.0.0.1:9050".parse().unwrap());
        assert_eq!(
            health_for_status(&EngineStatus::Starting(0), || None),
            Some("checking")
        );
        assert_eq!(health_for_status(&on, || Some("ok")), Some("ok"));
        assert_eq!(
            health_for_status(&on, || Some("recovering")),
            Some("recovering")
        );
        assert_eq!(health_for_status(&on, || Some("failed")), Some("failed"));
        assert_eq!(health_for_status(&EngineStatus::Off, || Some("ok")), None);
        assert_eq!(
            health_for_status(&EngineStatus::Stopping, || Some("ok")),
            None
        );
        assert_eq!(
            health_for_status(&EngineStatus::Error("x".to_owned()), || Some("ok")),
            None
        );
    }
}

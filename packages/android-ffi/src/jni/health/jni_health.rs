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
        let health = match status {
            EngineStatus::Starting(_) => Some("checking"),
            EngineStatus::On(_) => engine::watchdog::health(),
            _ => None,
        };
        health
            .and_then(|text| env.new_string(text).ok())
            .map_or(std::ptr::null_mut(), |text| text.into_raw())
    })) {
        Ok(value) => value,
        Err(_) => std::ptr::null_mut(),
    }
}

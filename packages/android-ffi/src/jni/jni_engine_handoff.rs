use super::*;

// Durable handoff drains for callers that need to recover queues after process restart.
#[no_mangle]
pub extern "system" fn Java_org_torproject_android_service_TorSocks5Bridge_nativeTakePrunedBridgesForPath(
    mut env: JNIEnv,
    _class: JClass,
    config_path: JString,
) -> jstring {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        let path = env
            .get_string(&config_path)
            .map(String::from)
            .inspect_err(|e| {
                error!("invalid handoff config path: {e}");
            })?;
        let bridges = engine::take_pruned_bridges_for_path(std::path::Path::new(&path));
        env.new_string(
            bridges
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .map(|s| s.into_raw())
    })) {
        Ok(Ok(value)) => value,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_torproject_android_service_TorSocks5Bridge_nativeTakeAutoFetchedBridgesForPath(
    mut env: JNIEnv,
    _class: JClass,
    config_path: JString,
) -> jstring {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        let path = env
            .get_string(&config_path)
            .map(String::from)
            .inspect_err(|e| {
                error!("invalid handoff config path: {e}");
            })?;
        let bridges = engine::take_auto_fetched_bridges_for_path(std::path::Path::new(&path));
        env.new_string(
            bridges
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .map(|s| s.into_raw())
    })) {
        Ok(Ok(value)) => value,
        Ok(Err(_)) | Err(_) => std::ptr::null_mut(),
    }
}

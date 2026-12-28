use super::*;

/// JNI entry point: `nativeManage(String request)`.
///
/// One call to a management server: JSON in, JSON out, see
/// `docs/android/embedding.md`. Blocks; `null` only after a panic or when the
/// request is not readable.
#[no_mangle]
pub extern "system" fn Java_org_torproject_android_service_TorSocks5Bridge_nativeManage(
    mut env: JNIEnv,
    _class: JClass,
    request: JString,
) -> jstring {
    panic::catch_unwind(AssertUnwindSafe(|| {
        let request: String = env.get_string(&request).ok()?.into();
        env.new_string(manage::handle(&request)).ok()
    }))
    .ok()
    .flatten()
    .map_or(std::ptr::null_mut(), |text| text.into_raw())
}

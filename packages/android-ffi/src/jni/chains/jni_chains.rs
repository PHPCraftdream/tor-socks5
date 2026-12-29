use super::*;

/// JNI entry point: `nativeChains(String request)`.
///
/// Sets, checks or stops the proxy chains of this process: JSON in, JSON out,
/// see `docs/android/embedding.md`. Needs no running engine. `null` only after
/// a panic or when the request is not readable.
#[no_mangle]
pub extern "system" fn Java_org_torproject_android_service_TorSocks5Bridge_nativeChains(
    mut env: JNIEnv,
    _class: JClass,
    request: JString,
) -> jstring {
    panic::catch_unwind(AssertUnwindSafe(|| {
        let request: String = env.get_string(&request).ok()?.into();
        env.new_string(chains::handle(&request)).ok()
    }))
    .ok()
    .flatten()
    .map_or(std::ptr::null_mut(), |text| text.into_raw())
}

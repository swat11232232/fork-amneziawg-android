use crate::{engine, key};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::os::fd::OwnedFd;
use std::os::unix::io::FromRawFd;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use zeroize::Zeroize;

// Every export runs inside `catch_unwind`: a Rust panic unwinding across
// the JNI frame would abort the host JVM process instead of returning an
// error the Java caller can handle. The caught value is always the
// export's existing failure result (`null`, `-1`, `false`), so a panic
// degrades to the same outcome as the ordinary error paths below. This
// is the same hardening upstream awgtun 0.12 applied to its JNI layer.

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_generatePrivateKey<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        match key::generate_private_key() {
            Ok(mut private_key) => {
                let result = env.byte_array_from_slice(&private_key);
                private_key.zeroize();
                result.map(JByteArray::into_raw).unwrap_or(ptr::null_mut())
            }
            Err(_) => {
                let _ = env.throw_new(
                    "java/lang/SecurityException",
                    "system random source is unavailable",
                );
                ptr::null_mut()
            }
        }
    })) {
        Ok(result) => result,
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_derivePublicKey<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    private_key: JByteArray<'local>,
) -> jbyteArray {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        match env.convert_byte_array(&private_key) {
            Err(_) => ptr::null_mut(),
            Ok(mut key_bytes) => {
                if key_bytes.len() != 32 {
                    key_bytes.zeroize();
                    ptr::null_mut()
                } else {
                    let mut private_key = [0; 32];
                    private_key.copy_from_slice(&key_bytes);
                    key_bytes.zeroize();
                    let public_key = key::derive_public_key(private_key);
                    private_key.zeroize();
                    env.byte_array_from_slice(&public_key)
                        .map(JByteArray::into_raw)
                        .unwrap_or(ptr::null_mut())
                }
            }
        }
    })) {
        Ok(result) => result,
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgTurnOn<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    _interface_name: JString<'local>,
    tun_fd: jint,
    settings: JString<'local>,
) -> jint {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if tun_fd < 0 {
            -1
        } else {
            // The Android VPN service detached this descriptor and transfers
            // ownership to Rust. Take ownership before touching other JNI
            // arguments so every error path, including a pending Java
            // exception, closes the descriptor.
            let tun_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
            match env.get_string(&settings) {
                Err(_) => -1,
                Ok(settings) => {
                    let mut settings: String = settings.into();
                    let result = engine::register(tun_fd, &settings);
                    settings.zeroize();
                    result.unwrap_or(-1)
                }
            }
        }
    })) {
        Ok(result) => result,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgStart(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jboolean {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if engine::start(handle) {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })) {
        Ok(result) => result,
        Err(_) => JNI_FALSE,
    }
}

/// Report whether the Android UI considers the tunnel launched
/// (`Tunnel.State.UP`). HYDRA enables only while this is true; returns
/// false when the handle is unknown (already stopped).
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgSetTunnelLaunched(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
    launched: jboolean,
) -> jboolean {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        if engine::set_tunnel_launched(handle, launched == JNI_TRUE) {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    })) {
        Ok(result) => result,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgTurnOff(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| engine::stop(handle)));
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSocketV4(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jint {
    match panic::catch_unwind(AssertUnwindSafe(|| engine::socket_v4_fd(handle))) {
        Ok(result) => result,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSocketV6(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jint {
    match panic::catch_unwind(AssertUnwindSafe(|| engine::socket_v6_fd(handle))) {
        Ok(result) => result,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetConfig<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jint,
) -> jstring {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        match engine::stats_as_uapi(handle) {
            Some(config) => env
                .new_string(config)
                .map(JString::into_raw)
                .unwrap_or(ptr::null_mut()),
            None => ptr::null_mut(),
        }
    })) {
        Ok(result) => result,
        Err(_) => ptr::null_mut(),
    }
}

/// Return the port of the active session's loopback-only ConnectRPC server, or -1 when inactive.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSessionRpcPort(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jint {
    match panic::catch_unwind(AssertUnwindSafe(|| engine::session_rpc_port(handle))) {
        Ok(result) => result,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgVersion<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        env.new_string(concat!("awg-rust ", env!("CARGO_PKG_VERSION"), " / awgtun 0.12.0"))
            .map(JString::into_raw)
            .unwrap_or(ptr::null_mut())
    })) {
        Ok(result) => result,
        Err(_) => ptr::null_mut(),
    }
}

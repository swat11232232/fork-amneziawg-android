use crate::{engine, key};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::os::fd::OwnedFd;
use std::os::unix::io::FromRawFd;
use std::ptr;
use zeroize::Zeroize;

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_generatePrivateKey<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    let Ok(mut private_key) = key::generate_private_key() else {
        let _ = env.throw_new(
            "java/lang/SecurityException",
            "system random source is unavailable",
        );
        return ptr::null_mut();
    };
    let result = env.byte_array_from_slice(&private_key);
    private_key.zeroize();
    result
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_derivePublicKey<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    private_key: JByteArray<'local>,
) -> jbyteArray {
    let Ok(mut key_bytes) = env.convert_byte_array(&private_key) else {
        return ptr::null_mut();
    };
    if key_bytes.len() != 32 {
        key_bytes.zeroize();
        return ptr::null_mut();
    }
    let mut private_key = [0; 32];
    private_key.copy_from_slice(&key_bytes);
    key_bytes.zeroize();
    let public_key = key::derive_public_key(private_key);
    private_key.zeroize();
    env.byte_array_from_slice(&public_key)
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgTurnOn<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    _interface_name: JString<'local>,
    tun_fd: jint,
    settings: JString<'local>,
) -> jint {
    if tun_fd < 0 {
        return -1;
    }

    // The Android VPN service detached this descriptor and transfers ownership
    // to Rust. Take ownership before touching other JNI arguments so every error
    // path, including a pending Java exception, closes the descriptor.
    let tun_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    let Ok(settings) = env.get_string(&settings) else {
        return -1;
    };
    let mut settings: String = settings.into();
    let result = engine::register(tun_fd, &settings);
    settings.zeroize();

    result.unwrap_or(-1)
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgStart(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jboolean {
    if engine::start(handle) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgTurnOff(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) {
    engine::stop(handle);
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSocketV4(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jint {
    engine::socket_v4_fd(handle)
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSocketV6(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jint {
    engine::socket_v6_fd(handle)
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetConfig<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jint,
) -> jstring {
    let Some(config) = engine::stats_as_uapi(handle) else {
        return ptr::null_mut();
    };
    env.new_string(config)
        .map(JString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// SHA3-256 digest (32 bytes) of the exact UTF-8 bytes of a configuration
/// string, or null when the string cannot be read.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgConfigSha3_256<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config: JString<'local>,
) -> jbyteArray {
    let Ok(config) = env.get_string(&config) else {
        return ptr::null_mut();
    };
    let config: String = config.into();
    let hash = crate::config::hash_config_sha3_256(&config);
    env.byte_array_from_slice(&hash)
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Return the port of the active session's loopback-only ConnectRPC server, or -1 when inactive.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSessionRpcPort(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jint {
    engine::session_rpc_port(handle)
}

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgVersion<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    env.new_string(concat!("awg-rust ", env!("CARGO_PKG_VERSION"), " / awgtun 0.12.0"))
        .map(JString::into_raw)
        .unwrap_or(ptr::null_mut())
}


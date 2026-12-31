use crate::{engine, key, ml_kem};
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

/// ML-KEM-768 seed (`d || z`), 64 random bytes. This is the private key of the
/// interface's post-quantum preshared-key establishment.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_generateMlKemSeed<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    let Ok(seed) = ml_kem::generate_seed() else {
        let _ = env.throw_new(
            "java/lang/SecurityException",
            "system random source is unavailable",
        );
        return ptr::null_mut();
    };
    env.byte_array_from_slice(&seed)
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// ML-KEM-768 encapsulation key (1184 bytes) for an interface seed.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_deriveMlKemPublicKey<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    seed: JByteArray<'local>,
) -> jbyteArray {
    let Ok(seed) = env.convert_byte_array(&seed) else {
        return ptr::null_mut();
    };
    let Ok(seed) = <[u8; ml_kem::SEED_SIZE]>::try_from(seed.as_slice()) else {
        return ptr::null_mut();
    };
    let Ok(public_key) = ml_kem::encapsulation_key(&seed) else {
        return ptr::null_mut();
    };
    env.byte_array_from_slice(&public_key)
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Encapsulate to an ML-KEM-768 encapsulation key. Returns
/// `ciphertext (1088) || shared secret (32)`, so the caller can store the
/// ciphertext in the decapsulator's config and the secret in its own.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_mlKemEncapsulate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    encapsulation_key: JByteArray<'local>,
) -> jbyteArray {
    let Ok(key) = env.convert_byte_array(&encapsulation_key) else {
        return ptr::null_mut();
    };
    let Ok(key) = <[u8; ml_kem::ENCAPSULATION_KEY_SIZE]>::try_from(key.as_slice()) else {
        return ptr::null_mut();
    };
    let Ok((ciphertext, shared_secret)) = ml_kem::encapsulate(&key) else {
        return ptr::null_mut();
    };
    let mut combined = [0u8; ml_kem::CIPHERTEXT_SIZE + ml_kem::SHARED_SECRET_SIZE];
    combined[..ml_kem::CIPHERTEXT_SIZE].copy_from_slice(&ciphertext);
    combined[ml_kem::CIPHERTEXT_SIZE..].copy_from_slice(&shared_secret);
    env.byte_array_from_slice(&combined)
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Recover the ML-KEM-768 shared secret from a ciphertext and an interface
/// seed. Exposed so the configuration UI can verify a derived peer secret.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_mlKemDecapsulate<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    seed: JByteArray<'local>,
    ciphertext: JByteArray<'local>,
) -> jbyteArray {
    let Ok(seed) = env.convert_byte_array(&seed) else {
        return ptr::null_mut();
    };
    let Ok(seed) = <[u8; ml_kem::SEED_SIZE]>::try_from(seed.as_slice()) else {
        return ptr::null_mut();
    };
    let Ok(ciphertext) = env.convert_byte_array(&ciphertext) else {
        return ptr::null_mut();
    };
    let Ok(ciphertext) = <[u8; ml_kem::CIPHERTEXT_SIZE]>::try_from(ciphertext.as_slice()) else {
        return ptr::null_mut();
    };
    let Ok(shared_secret) = ml_kem::decapsulate(&seed, &ciphertext) else {
        return ptr::null_mut();
    };
    env.byte_array_from_slice(&shared_secret)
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


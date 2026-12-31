use crate::{engine, key, pq};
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

/// Read a fixed-length key from Java, raising an exception instead of returning
/// `null` so a wrong-length argument cannot look like a silent failure.
fn read_fixed_key<'local>(
    env: &mut JNIEnv<'local>,
    array: &JByteArray<'local>,
    length: usize,
    what: &str,
) -> Option<Vec<u8>> {
    let Ok(bytes) = env.convert_byte_array(array) else {
        let _ = env.throw_new(
            "java/lang/IllegalArgumentException",
            format!("missing {what}"),
        );
        return None;
    };
    if bytes.len() != length {
        let _ = env.throw_new(
            "java/lang/IllegalArgumentException",
            format!("{what} must be exactly {length} bytes, got {}", bytes.len()),
        );
        return None;
    }
    Some(bytes)
}

/// ML-KEM-768 key generation for the peer that will *receive* the pre-shared key.
/// Returns the 64-byte seed (`d || z`), which is secret key material: store it as
/// such, and hand the derived encapsulation key to the provisioning peer.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_pqGenerateSeed<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    match pq::PqDecapsulationKey::generate() {
        Ok(key_pair) => env
            .byte_array_from_slice(key_pair.seed())
            .map(JByteArray::into_raw)
            .unwrap_or(ptr::null_mut()),
        Err(error) => {
            let _ = env.throw_new("java/lang/SecurityException", error.message());
            ptr::null_mut()
        }
    }
}

/// The 1184-byte ML-KEM-768 encapsulation key belonging to a 64-byte seed.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_pqEncapsulationKey<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    seed: JByteArray<'local>,
) -> jbyteArray {
    let Some(mut seed) = read_fixed_key(
        &mut env,
        &seed,
        pq::MLKEM768_SEED_LEN,
        "ML-KEM-768 seed",
    ) else {
        return ptr::null_mut();
    };
    let result = pq::PqDecapsulationKey::from_seed(&seed)
        .map(|key_pair| key_pair.encapsulation_key_bytes());
    seed.zeroize();
    match result {
        Ok(encapsulation_key) => env
            .byte_array_from_slice(&encapsulation_key)
            .map(JByteArray::into_raw)
            .unwrap_or(ptr::null_mut()),
        Err(error) => {
            let _ = env.throw_new(
                "java/lang/IllegalArgumentException",
                error.message(),
            );
            ptr::null_mut()
        }
    }
}

/// Encapsulator half of a hybrid ML-KEM-768 + X25519 exchange.
///
/// Returns the 1088-byte ciphertext followed by the 32-byte pre-shared key
/// (`[ct || psk]`); the ciphertext is what has to reach the peer that owns the
/// matching decapsulation key, and the tail is the value to write into the
/// configuration as `PresharedKey`.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_pqProvisionPsk<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    encapsulation_key: JByteArray<'local>,
    local_private_key: JByteArray<'local>,
    peer_public_key: JByteArray<'local>,
    context: JString<'local>,
) -> jbyteArray {
    let Some(mut encapsulation_key) = read_fixed_key(
        &mut env,
        &encapsulation_key,
        pq::MLKEM768_ENCAPSULATION_KEY_LEN,
        "ML-KEM-768 encapsulation key",
    ) else {
        return ptr::null_mut();
    };
    let Some(local_private) = read_static_key(&mut env, &local_private_key) else {
        return ptr::null_mut();
    };
    let Some(peer_public) = read_static_key(&mut env, &peer_public_key) else {
        return ptr::null_mut();
    };
    let Ok(context) = env.get_string(&context) else {
        return ptr::null_mut();
    };
    let context: String = context.into();

    let result = pq::provision_psk(&encapsulation_key, &local_private, &peer_public, &context);
    encapsulation_key.zeroize();
    match result {
        Ok(provisioned) => {
            let mut output = Vec::with_capacity(provisioned.ciphertext.len() + pq::PQ_PSK_LEN);
            output.extend_from_slice(&provisioned.ciphertext);
            output.extend_from_slice(&provisioned.preshared_key[..]);
            let array = env
                .byte_array_from_slice(&output)
                .map(JByteArray::into_raw)
                .unwrap_or(ptr::null_mut());
            output.zeroize();
            array
        }
        Err(error) => {
            let _ = env.throw_new("java/lang/IllegalArgumentException", error.message());
            ptr::null_mut()
        }
    }
}

/// Decapsulator half of the exchange: recover the same pre-shared key from the
/// ciphertext, using this peer's ML-KEM-768 seed.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_pqRecoverPsk<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    seed: JByteArray<'local>,
    ciphertext: JByteArray<'local>,
    local_private_key: JByteArray<'local>,
    peer_public_key: JByteArray<'local>,
    context: JString<'local>,
) -> jbyteArray {
    let Some(mut seed) = read_fixed_key(&mut env, &seed, pq::MLKEM768_SEED_LEN, "ML-KEM-768 seed")
    else {
        return ptr::null_mut();
    };
    let Some(ciphertext) = read_fixed_key(
        &mut env,
        &ciphertext,
        pq::MLKEM768_CIPHERTEXT_LEN,
        "ML-KEM-768 ciphertext",
    ) else {
        return ptr::null_mut();
    };
    let Some(local_private) = read_static_key(&mut env, &local_private_key) else {
        return ptr::null_mut();
    };
    let Some(peer_public) = read_static_key(&mut env, &peer_public_key) else {
        return ptr::null_mut();
    };
    let Ok(context) = env.get_string(&context) else {
        return ptr::null_mut();
    };
    let context: String = context.into();

    let result = pq::recover_psk(&seed, &ciphertext, &local_private, &peer_public, &context);
    seed.zeroize();
    match result {
        Ok(mut preshared_key) => {
            let array = env
                .byte_array_from_slice(&preshared_key[..])
                .map(JByteArray::into_raw)
                .unwrap_or(ptr::null_mut());
            // `Zeroizing` would wipe this on scope exit anyway; saying it here
            // keeps the intent obvious next to the copy that crosses the JNI.
            preshared_key.zeroize();
            array
        }
        Err(error) => {
            let _ = env.throw_new("java/lang/IllegalArgumentException", error.message());
            ptr::null_mut()
        }
    }
}

/// A 32-byte AmneziaWG static key, checked for length before it is used.
fn read_static_key<'local>(
    env: &mut JNIEnv<'local>,
    array: &JByteArray<'local>,
) -> Option<[u8; key::AWG_KEY_LEN]> {
    let bytes = read_fixed_key(env, array, key::AWG_KEY_LEN, "AmneziaWG key")?;
    let mut output = [0u8; key::AWG_KEY_LEN];
    output.copy_from_slice(&bytes);
    Some(output)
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


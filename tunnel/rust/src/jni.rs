use crate::session::{CodecError, SessionMetadata};
use crate::{engine, key};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::os::fd::OwnedFd;
use std::os::unix::io::FromRawFd;
use std::ptr;
use zeroize::Zeroize;

fn metadata_result(
    env: &mut JNIEnv<'_>,
    result: Result<SessionMetadata, CodecError>,
) -> jbyteArray {
    match result {
        Ok(metadata) => env
            .byte_array_from_slice(&metadata.encode_protobuf())
            .map(JByteArray::into_raw)
            .unwrap_or(ptr::null_mut()),
        Err(error) => {
            let _ = env.throw_new("java/lang/IllegalArgumentException", error.to_string());
            ptr::null_mut()
        }
    }
}

fn decode_frame_result(env: &mut JNIEnv<'_>, input: &[u8]) -> jbyteArray {
    let result: Result<Vec<u8>, String> = crate::frame::parse(input)
        .map_err(|error| error.to_string())
        .and_then(|frame| {
            let metadata = SessionMetadata::decode_protobuf(frame.payload())
                .map_err(|error| error.to_string())?;
            let payload_id = metadata.uuid().map_err(|error| error.to_string())?;
            if payload_id != frame.session_id() {
                return Err("frame and Protobuf session UUIDs do not match".to_owned());
            }
            Ok(metadata.encode_protobuf())
        });

    match result {
        Ok(metadata) => env
            .byte_array_from_slice(&metadata)
            .map(JByteArray::into_raw)
            .unwrap_or(ptr::null_mut()),
        Err(error) => {
            let _ = env.throw_new("java/lang/IllegalArgumentException", error);
            ptr::null_mut()
        }
    }
}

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

/// Number of UDP descriptors in the port-rotation pool. Java protects all
/// of them before `awgStart`, which is what allows runtime port hops.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSocketFdCount(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jint {
    engine::socket_fds(handle).len() as jint
}

/// The pool descriptor at `index`, or -1 when out of range. Indices walk
/// the flat list returned by [`Java_org_amnezia_awg_RustNative_awgGetSocketFdCount`]:
/// each IPv4 socket followed by its IPv6 companion, when present.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSocketFd(
    _env: JNIEnv,
    _class: JClass,
    handle: jint,
    index: jint,
) -> jint {
    if index < 0 {
        return -1;
    }
    engine::socket_fds(handle)
        .get(index as usize)
        .copied()
        .unwrap_or(-1) as jint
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

#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSessionId<'local>(
    env: JNIEnv<'local>,
    _class: JClass,
    handle: jint,
) -> jstring {
    let Some(id) = engine::session_id(handle) else {
        return ptr::null_mut();
    };
    env.new_string(id)
        .map(JString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Return the canonical Protobuf payload for the current tunnel session.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSessionMetadata(
    env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jbyteArray {
    let Some(metadata) = engine::session_metadata(handle) else {
        return ptr::null_mut();
    };
    env.byte_array_from_slice(&metadata)
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Return the same payload with the zero-copy-friendly fixed header attached.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgGetSessionFrame(
    env: JNIEnv,
    _class: JClass,
    handle: jint,
) -> jbyteArray {
    let Some(frame) = engine::session_frame(handle) else {
        return ptr::null_mut();
    };
    env.byte_array_from_slice(&frame)
        .map(JByteArray::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Convert runtime JSON into the canonical Protobuf metadata payload.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgMetadataFromJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> jbyteArray {
    let Ok(input) = env.get_string(&input) else {
        return ptr::null_mut();
    };
    let input: String = input.into();
    metadata_result(&mut env, SessionMetadata::from_json(&input))
}

/// Convert runtime XML into the canonical Protobuf metadata payload.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgMetadataFromXml<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> jbyteArray {
    let Ok(input) = env.get_string(&input) else {
        return ptr::null_mut();
    };
    let input: String = input.into();
    metadata_result(&mut env, SessionMetadata::from_xml(&input))
}

/// Decode an AWGF frame using its borrowed payload view and return canonical
/// Protobuf metadata. The header and payload UUIDs must agree.
#[no_mangle]
pub extern "system" fn Java_org_amnezia_awg_RustNative_awgDecodeSessionFrame<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    frame: JByteArray<'local>,
) -> jbyteArray {
    let Ok(input) = env.convert_byte_array(&frame) else {
        return ptr::null_mut();
    };
    decode_frame_result(&mut env, &input)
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


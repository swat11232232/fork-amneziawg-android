//! Compile `proto/session.proto` with connectrpc-build. The descriptor
//! set in `proto/session.bin` is precompiled so the build host does not
//! need `protoc`. Regenerate it after changing the .proto:
//!
//! ```sh
//! protoc -I proto --descriptor_set_out=proto/session.bin \
//!     --include_imports --include_source_info session.proto
//! ```

fn main() {
    connectrpc_build::Config::new()
        .descriptor_set("proto/session.bin")
        .files(&["session.proto"])
        .include_file("_connectrpc.rs")
        // Keep the generated HTTP client behind our own `client` Cargo
        // feature (disabled by default): the JNI layer dispatches
        // in-process through the tower service and must not drag the
        // hyper client stack into the Android build.
        .client_feature_name("client")
        .compile()
        .unwrap();
}

fn main() {
    println!("cargo:rerun-if-changed=../../proto/awg/session/v1/session.proto");

    let protoc = protoc_bin_vendored::protoc_bin_path()
        .expect("failed to locate the vendored Protocol Buffers compiler");
    std::env::set_var("PROTOC", protoc);

    connectrpc_build::Config::new()
        .files(&["../../proto/awg/session/v1/session.proto"])
        .includes(&["../../proto"])
        .include_file("_connectrpc.rs")
        .gate_client_feature(true)
        .compile()
        .expect("failed to generate the session ConnectRPC service");
}

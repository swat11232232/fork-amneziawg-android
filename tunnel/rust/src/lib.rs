#![deny(unsafe_op_in_unsafe_fn)]
// The generated service traits use RPITIT signatures; our `async fn`
// impls are equivalent but trip this lint.
#![allow(impl_trait_in_impl_method_signature)]

mod config;
mod congestion;
mod engine;
mod jni;
mod key;

/// ConnectRPC-generated types for `proto/session.proto` (buffa messages,
/// the `SessionService` trait, and registration helpers), emitted by
/// `connectrpc-build` at build time. Generated code refers to message
/// types through `crate::proto::…`, so this module must stay at the
/// crate root with exactly this name.
pub mod proto {
    connectrpc::include_generated!();
}

mod session;

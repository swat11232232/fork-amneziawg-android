#![deny(unsafe_op_in_unsafe_fn)]

mod config;
mod titanium;
mod wpack;
mod engine;
mod jni;
mod key;
mod rpc;
mod session;

#[cfg(test)]
mod requested_crates_tests;

pub mod proto {
    connectrpc::include_generated!();
}

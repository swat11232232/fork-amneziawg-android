#![deny(unsafe_op_in_unsafe_fn)]

mod config;
mod engine;
mod jni;
mod key;
mod pacing;
mod pq;
mod rpc;
mod session;
mod titanium;

#[cfg(test)]
mod requested_crates_tests;

pub mod proto {
    connectrpc::include_generated!();
}

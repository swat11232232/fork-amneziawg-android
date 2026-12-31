#![deny(unsafe_op_in_unsafe_fn)]

mod config;
mod engine;
mod jni;
mod key;
mod ml_kem;
mod pacing;
mod rpc;
mod session;
mod titanium;

#[cfg(test)]
mod ml_kem_tests;
#[cfg(test)]
mod requested_crates_tests;

pub mod proto {
    connectrpc::include_generated!();
}

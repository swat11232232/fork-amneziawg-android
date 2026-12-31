#![deny(unsafe_op_in_unsafe_fn)]

mod config;
// Hardware-accelerated ChaCha20-Poly1305 (ring) in the WireGuard layout.
// Bulk AEAD already runs on ring inside awgtun; this module exposes the
// same primitive at engine level and proves byte-compatibility with the
// RustCrypto backend in its interop test.
#[allow(dead_code)]
mod crypto;
mod engine;
// HYDRA is a self-contained multiplexing layer that is not on the AWG wire
// path yet: stock AmneziaWG peers expect raw AWG datagrams, so HYDRA
// framing may only be inserted once a peer negotiates it (see the module
// docs). Until then it is exercised by its unit tests.
#[allow(dead_code)]
mod hydra;
mod jni;
mod key;
mod pacing;
mod rpc;
mod session;
mod titanium;

#[cfg(test)]
mod requested_crates_tests;

pub mod proto {
    connectrpc::include_generated!();
}

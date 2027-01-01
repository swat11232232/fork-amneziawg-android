#![deny(unsafe_op_in_unsafe_fn)]

mod config;
// Hardware-accelerated ChaCha20-Poly1305 (ring) in the WireGuard layout.
// Bulk AEAD already runs on ring inside awgtun; this module exposes the
// same primitive at engine level and proves byte-compatibility with the
// RustCrypto backend in its interop test.
#[allow(dead_code)]
mod crypto;
mod engine;
// HYDRA stream multiplexing, wired into the engine for peers whose
// config sets `Hydra = true` (both ends must agree); stock peers keep
// the raw AWG path. The allow covers the API surface the engine does
// not use yet (bidirectional streams, resets, GOAWAY).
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

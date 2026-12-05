//! Every integration test of `trailryx-http`, linked into one binary.
//!
//! One binary per crate is what `scripts/one-test-binary-per-crate.sh` holds.
//! A run of one module is `cargo test -p trailryx-http --features tls --test it <module>::`.

#[cfg(feature = "tls")]
mod tls_key_exchange;

//! Every integration test of `trailryx-federation-grpc`, linked into one binary.
//!
//! Each file under `tests/` used to be a test target of its own, and each one
//! linked the whole dependency tree again. One binary per crate is what
//! `scripts/one-test-binary-per-crate.sh` holds. A module here is what a
//! file was, with its tests under the same names, so a run of one file is
//! `cargo test -p trailryx-federation-grpc --test it <module>::`.

mod across_two_environments;
mod hybrid_key_exchange;
mod replication_over_the_wire;

//! Deterministic tool-call fault-injection, cassette replay, and loop-pathology harness.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cassette;
pub mod dag;
pub mod fault;
pub mod fuzz;
pub mod invariants;
pub mod metrics;
pub mod protocol;
pub mod proxy;
pub mod rng;
pub mod runtime;
pub mod scorecard;
pub mod session;
pub mod shrink;
pub mod stream_probe;
pub mod suite;

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_matches_crate() {
        assert_eq!(VERSION, "0.2.0");
    }
}

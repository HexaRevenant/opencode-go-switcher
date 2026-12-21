//! Native OpenCode Go Switcher library.
//!
//! The fixed fleet and strict SSH dispatch core lives in [`fleet`]; the
//! per-device credential receiver lives in [`receiver`]. The native desktop
//! window and keyring store are available with the default `desktop` feature.

pub mod fleet;
pub mod receiver;

#[cfg(feature = "desktop")]
pub mod desktop;
#[cfg(feature = "desktop")]
pub mod store;

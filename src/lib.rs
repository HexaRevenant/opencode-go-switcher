//! Native OpenCode Go Switcher library.
//!
//! The fixed fleet and strict SSH dispatch core lives in [`fleet`]; the
//! per-device credential receiver lives in [`receiver`]. The native desktop
//! window and keyring store are available with the default `desktop` feature.

#[cfg(not(windows))]
pub mod fleet;
pub mod receiver;

#[cfg(all(feature = "desktop", not(windows)))]
pub mod desktop;
#[cfg(all(feature = "desktop", not(windows)))]
pub mod store;

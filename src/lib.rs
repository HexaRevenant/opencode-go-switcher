//! Native OpenCode Go Switcher library.
//!
//! The fixed fleet and strict SSH dispatch core lives in [`fleet`]; the
//! per-device credential receiver lives in [`receiver`]. The native desktop
//! window and Linux Secret Service store are available with the default
//! `desktop` feature; the Windows Credential Manager store is always available
//! on Windows.

#[cfg(not(windows))]
pub mod fleet;
pub mod receiver;

#[cfg(all(feature = "desktop", not(windows)))]
pub mod desktop;
#[cfg(any(windows, all(feature = "desktop", not(windows))))]
pub mod store;
#[cfg(all(feature = "desktop", windows))]
pub mod windows_desktop;

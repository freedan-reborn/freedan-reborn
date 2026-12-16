//! Quiver Launcher build-tool acquisition.
//!
//! `manifest` reads the per-target package list, `archive` checks digests and
//! expands archives, and `machine` runs each package through its steps.

pub mod archive;
pub mod machine;
pub mod manifest;

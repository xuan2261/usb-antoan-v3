//! `usbat-core` — Core provisioning, safety guard, NTFS ACL policy, Ed25519 manifest,
//! verification, and hash-chained audit engine for **USB An Toàn v3.0**.

pub const TOOL_VERSION: &str = "3.0.0";
pub const PUBLISHER: &str = "USBAnToan";
pub const MANIFEST_FILENAME: &str = "usbat-manifest.json";
pub const MANIFEST_SIG_FILENAME: &str = "usbat-manifest.sig";

pub mod acl;
pub mod audit;
pub mod backend;
pub mod manifest;
pub mod model;
pub mod pipeline;
pub mod safety;
pub mod validation;

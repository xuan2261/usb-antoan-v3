//! `usbat-core` — Core provisioning, safety guard, NTFS ACL policy, Ed25519 manifest,
//! cross-OS personal anti-virus shield, removable USB discovery & vault, verification,
//! and hash-chained audit engine for **USB An Toàn v3.3.5**.

pub const TOOL_VERSION: &str = "3.3.5";
pub const PUBLISHER: &str = "USBAnToan";
pub const MANIFEST_FILENAME: &str = "usbat-manifest.json";
pub const MANIFEST_SIG_FILENAME: &str = "usbat-manifest.sig";
pub const VAULT_MANIFEST_FILENAME: &str = "usbat-vault.json";
pub const VAULT_SIG_FILENAME: &str = "usbat-vault.sig";
pub const QUARANTINE_DIR_NAME: &str = ".usbat_quarantine";

pub use zeroize::Zeroizing;

pub mod acl;
pub mod audit;
pub mod backend;
pub mod manifest;
pub mod model;
pub mod mount;
pub mod pipeline;
pub mod safety;
pub mod shield;
pub mod validation;
pub mod vault;

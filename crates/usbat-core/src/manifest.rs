//! Cryptographically signed Ed25519 USB integrity manifest (`usbat-manifest.json` + `.sig`).
//!
//! Enables offline tamper detection (e.g., files altered or added on Linux/macOS/WinPE where
//! NTFS ACLs are bypassed) via deterministic canonical JSON serialization (`BTreeMap`),
//! SHA-256 hashing, and strict Ed25519 signature verification (`ed25519-dalek`).

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::ProvisionProfile;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbManifest {
    pub schema_version: u32,
    pub tool_version: String,
    pub unit_id: String,
    pub provisioned_at_utc: String,
    pub workstation_name: String,
    pub operator_id: String,
    pub usb_vid_pid: String,
    pub usb_serial_sha256: String,
    pub volume_label: String,
    pub data_dir_name: String,
    pub profile: ProvisionProfile,
    pub bitlocker_enabled: bool,
    pub root_files_sha256: BTreeMap<String, String>,
    pub expected_sddl: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPairHex {
    pub signing_key_hex: String,   // 64 hex chars (32 bytes)
    pub verifying_key_hex: String, // 64 hex chars (32 bytes)
}

/// Generate a fresh Ed25519 keypair from OS CSPRNG encoded as lowercase 64-char hex strings.
pub fn generate_ed25519_keypair() -> KeyPairHex {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let secret_bytes = zeroize::Zeroizing::new(signing_key.to_bytes());
    KeyPairHex {
        signing_key_hex: hex::encode(*secret_bytes),
        verifying_key_hex: hex::encode(verifying_key.to_bytes()),
    }
}

/// Compute lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Serialize `UsbManifest` into deterministic compact canonical JSON bytes
/// (all nested maps are `BTreeMap`, guaranteeing identical key ordering across platforms).
pub fn canonical_manifest_bytes(manifest: &UsbManifest) -> Result<Vec<u8>, String> {
    serde_json::to_vec(manifest).map_err(|e| format!("Lỗi tuần tự hóa manifest JSON: {}", e))
}

/// Sign `manifest` with a 32-byte Ed25519 secret seed (64 hex chars).
/// Returns `(canonical_json_bytes, signature_hex, verifying_key_hex)`.
pub fn sign_manifest(
    manifest: &UsbManifest,
    signing_key_hex: &str,
) -> Result<(Vec<u8>, String, String), String> {
    let seed_bytes = zeroize::Zeroizing::new(
        hex::decode(signing_key_hex.trim())
            .map_err(|e| format!("Khóa bí mật Ed25519 không đúng định dạng hex: {}", e))?,
    );
    let seed_arr: [u8; 32] = seed_bytes.as_slice().try_into().map_err(|_| {
        "Khóa bí mật Ed25519 phải có độ dài chính xác 32 byte (64 ký tự hex).".to_string()
    })?;
    let seed = zeroize::Zeroizing::new(seed_arr);

    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let canonical_json = canonical_manifest_bytes(manifest)?;
    let signature = signing_key.sign(&canonical_json);

    Ok((
        canonical_json,
        hex::encode(signature.to_bytes()),
        verifying_key_hex,
    ))
}

/// Strictly verify an Ed25519 signature over `canonical_json` bytes and deserialize `UsbManifest`.
/// Detects even a 1-byte modification in the manifest or signature.
pub fn verify_manifest_signature(
    canonical_json: &[u8],
    signature_hex: &str,
    verifying_key_hex: &str,
) -> Result<UsbManifest, String> {
    let vk_bytes = hex::decode(verifying_key_hex.trim())
        .map_err(|e| format!("Khóa công khai Ed25519 không đúng định dạng hex: {}", e))?;
    let vk_arr: [u8; 32] = vk_bytes.try_into().map_err(|_| {
        "Khóa công khai Ed25519 phải có độ dài chính xác 32 byte (64 ký tự hex).".to_string()
    })?;
    let verifying_key = VerifyingKey::from_bytes(&vk_arr)
        .map_err(|e| format!("Khóa công khai Ed25519 không hợp lệ: {}", e))?;

    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|e| format!("Chữ ký manifest không đúng định dạng hex: {}", e))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        "Chữ ký Ed25519 phải có độ dài chính xác 64 byte (128 ký tự hex).".to_string()
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(canonical_json, &signature)
        .map_err(|_| {
            "Chữ ký số Ed25519 KHÔNG HỢP LỆ — manifest đã bị sửa đổi hoặc ký bằng khóa khác!"
                .to_string()
        })?;

    let manifest: UsbManifest = serde_json::from_slice(canonical_json)
        .map_err(|e| format!("Nội dung JSON của manifest bị lỗi cấu trúc: {}", e))?;

    if manifest.schema_version == 0 {
        return Err("schema_version của manifest không hợp lệ (= 0).".to_string());
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_detect_one_byte_tamper() {
        let kp = generate_ed25519_keypair();
        let manifest = UsbManifest {
            schema_version: 1,
            tool_version: crate::TOOL_VERSION.to_string(),
            unit_id: "ORG-DEFAULT".to_string(),
            provisioned_at_utc: "2026-12-05T10:00:00Z".to_string(),
            workstation_name: "WS-CLEAN-01".to_string(),
            operator_id: "OP-001".to_string(),
            usb_vid_pid: "0781:5581".to_string(),
            usb_serial_sha256: sha256_hex(b"SN12345"),
            volume_label: "USB_ANTOAN".to_string(),
            data_dir_name: "DATA_2345ABCD".to_string(),
            profile: ProvisionProfile::DataOnlyNoExec,
            bitlocker_enabled: false,
            root_files_sha256: BTreeMap::new(),
            expected_sddl: BTreeMap::new(),
        };

        let (mut bytes, sig_hex, vk_hex) = sign_manifest(&manifest, &kp.signing_key_hex).unwrap();
        assert_eq!(vk_hex, kp.verifying_key_hex);
        let verified = verify_manifest_signature(&bytes, &sig_hex, &vk_hex).unwrap();
        assert_eq!(verified, manifest);

        // Flip 1 byte in canonical JSON
        bytes[10] ^= 0x01;
        assert!(verify_manifest_signature(&bytes, &sig_hex, &vk_hex).is_err());
    }
}

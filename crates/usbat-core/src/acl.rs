//! Canonical locale-independent Windows SDDL policy compiler and verifier.
//!
//! Security invariants:
//! - Uses ONLY Binary Well-Known SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`) — 100% locale-independent.
//! - Protected DACL (`D:P`) blocks inherited permission leakage on every target.
//! - Deny ACEs strictly precede Allow ACEs in every generated and verified DACL.
//! - Hardens modern Windows 7/10/11 system directories (`$RECYCLE.BIN`, `System Volume Information`)
//!   and eliminates legacy Windows XP `RECYCLER`.
//! - Protects `DATA_*` against self-deletion (`DELETE`/`WRITE_DAC`/`WRITE_OWNER` Deny on folder itself)
//!   and adds `Deny FILE_EXECUTE` (`OI|CI|IO`) under `DataOnlyNoExec` profile.

use serde::{Deserialize, Serialize};

use crate::backend::EffectiveAccessProbe;
use crate::model::ProvisionProfile;
use crate::{MANIFEST_FILENAME, MANIFEST_SIG_FILENAME};

pub const SID_SYSTEM: &str = "S-1-5-18";
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
pub const SID_EVERYONE: &str = "S-1-1-0";

// NTFS Access Mask bit definitions
const FILE_READ_DATA: u32 = 0x0000_0001;
const FILE_WRITE_DATA: u32 = 0x0000_0002;
const FILE_APPEND_DATA: u32 = 0x0000_0004;
const FILE_READ_EA: u32 = 0x0000_0008;
const FILE_WRITE_EA: u32 = 0x0000_0010;
const FILE_EXECUTE: u32 = 0x0000_0020;
const FILE_DELETE_CHILD: u32 = 0x0000_0040;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const DELETE: u32 = 0x0001_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;

const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
const FILE_GENERIC_READ: u32 =
    READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE; // 0x0012_0089
const FILE_GENERIC_WRITE: u32 =
    READ_CONTROL | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | FILE_APPEND_DATA | SYNCHRONIZE; // 0x0012_0116
const FILE_GENERIC_EXECUTE: u32 = READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_EXECUTE | SYNCHRONIZE; // 0x0012_00A0

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclTargetSpec {
    pub relative_path: String, // "", "DATA_XXXXXXXX", "$RECYCLE.BIN", "System Volume Information", "usbat-manifest.json", ...
    pub owner_sid: String,
    pub sddl: String, // Canonical Windows SDDL with binary well-known SIDs, protected DACL P, Deny before Allow
    pub hidden: bool,
    pub system: bool,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclPolicyMatrix {
    pub profile: ProvisionProfile,
    pub data_dir_name: String,
    pub targets: Vec<AclTargetSpec>,
}

/// Build the canonical, deterministic Windows SDDL ACL matrix for the requested profile.
///
/// NOTE: Never includes legacy Windows XP `RECYCLER`. Always hardens `$RECYCLE.BIN` and
/// `System Volume Information` with Owner=`S-1-5-18`.
pub fn build_canonical_acl_matrix(
    data_dir_name: &str,
    profile: ProvisionProfile,
    include_autorun_icon: bool,
) -> AclPolicyMatrix {
    // Root: Owner Administrators, Protected DACL, Deny Write/Create/Delete/DAC/Owner to Everyone,
    // Allow Full to SYSTEM & Administrators, Allow Read/List/Traverse (0x001200a9) to Everyone on Root only.
    let root_sddl = format!(
        "O:{adm}G:{adm}D:P(D;;0x000d0156;;;{ev})(A;OICI;FA;;;{sys})(A;OICI;FA;;;{adm})(A;;0x001200a9;;;{ev})",
        adm = SID_ADMINISTRATORS,
        sys = SID_SYSTEM,
        ev = SID_EVERYONE
    );

    // DATA_* directory SDDL depends on ProvisionProfile
    let data_sddl = match profile {
        ProvisionProfile::DataOnlyNoExec => format!(
            // Deny DELETE|WRITE_DAC|WRITE_OWNER on DATA_* itself (prevents self-deletion/rename/ACL tamper)
            // Deny FILE_EXECUTE (0x00000020) with OI|CI|IO (files-only inherit-only execution block)
            // Allow Full to SYSTEM & Admins; Allow Modify-minus-Execute (0x001301df) to Everyone
            "O:{adm}G:{adm}D:P(D;;0x000d0000;;;{ev})(D;OICIIO;0x00000020;;;{ev})(A;OICI;FA;;;{sys})(A;OICI;FA;;;{adm})(A;OICI;0x001301df;;;{ev})",
            adm = SID_ADMINISTRATORS,
            sys = SID_SYSTEM,
            ev = SID_EVERYONE
        ),
        ProvisionProfile::StandardWritable => format!(
            // Deny DELETE|WRITE_DAC|WRITE_OWNER on DATA_* itself
            // Allow Full to SYSTEM & Admins; Allow full Modify+Exec (0x001301ff) to Everyone
            "O:{adm}G:{adm}D:P(D;;0x000d0000;;;{ev})(A;OICI;FA;;;{sys})(A;OICI;FA;;;{adm})(A;OICI;0x001301ff;;;{ev})",
            adm = SID_ADMINISTRATORS,
            sys = SID_SYSTEM,
            ev = SID_EVERYONE
        ),
        ProvisionProfile::ReadOnlyDistribution => format!(
            // Deny Write/Delete/Modify/DAC/Owner recursively + Deny FILE_EXECUTE on files
            // Allow Full to SYSTEM & Admins; Allow Read/List (0x001200a9) to Everyone
            "O:{adm}G:{adm}D:P(D;OICI;0x000d0156;;;{ev})(D;OICIIO;0x00000020;;;{ev})(A;OICI;FA;;;{sys})(A;OICI;FA;;;{adm})(A;OICI;0x001200a9;;;{ev})",
            adm = SID_ADMINISTRATORS,
            sys = SID_SYSTEM,
            ev = SID_EVERYONE
        ),
    };

    // Modern NTFS system directories ($RECYCLE.BIN & System Volume Information):
    // Owner=SYSTEM (S-1-5-18), Protected DACL, Deny ALL to Everyone, Allow Full to SYSTEM, Read/List to Admins.
    let system_dir_sddl = format!(
        "O:{sys}G:{sys}D:P(D;OICI;FA;;;{ev})(A;OICI;FA;;;{sys})(A;OICI;0x001200a9;;;{adm})",
        sys = SID_SYSTEM,
        adm = SID_ADMINISTRATORS,
        ev = SID_EVERYONE
    );

    // Protected read-only root files (manifest + signature + optional icon/autorun):
    // Deny Write/Delete/Execute/DAC/Owner (0x000d0176) to Everyone; Allow Read-Only (FR) to Everyone so non-admin Verify works.
    let locked_file_sddl = format!(
        "O:{adm}G:{adm}D:P(D;;0x000d0176;;;{ev})(A;;FA;;;{sys})(A;;FA;;;{adm})(A;;FR;;;{ev})",
        adm = SID_ADMINISTRATORS,
        sys = SID_SYSTEM,
        ev = SID_EVERYONE
    );

    let mut targets = vec![
        AclTargetSpec {
            relative_path: String::new(),
            owner_sid: SID_ADMINISTRATORS.to_string(),
            sddl: root_sddl,
            hidden: false,
            system: false,
            readonly: false,
        },
        AclTargetSpec {
            relative_path: data_dir_name.to_string(),
            owner_sid: SID_ADMINISTRATORS.to_string(),
            sddl: data_sddl,
            hidden: false,
            system: false,
            readonly: matches!(profile, ProvisionProfile::ReadOnlyDistribution),
        },
        AclTargetSpec {
            relative_path: "$RECYCLE.BIN".to_string(),
            owner_sid: SID_SYSTEM.to_string(),
            sddl: system_dir_sddl.clone(),
            hidden: true,
            system: true,
            readonly: true,
        },
        AclTargetSpec {
            relative_path: "System Volume Information".to_string(),
            owner_sid: SID_SYSTEM.to_string(),
            sddl: system_dir_sddl,
            hidden: true,
            system: true,
            readonly: true,
        },
        AclTargetSpec {
            relative_path: MANIFEST_FILENAME.to_string(),
            owner_sid: SID_ADMINISTRATORS.to_string(),
            sddl: locked_file_sddl.clone(),
            hidden: false,
            system: false,
            readonly: true,
        },
        AclTargetSpec {
            relative_path: MANIFEST_SIG_FILENAME.to_string(),
            owner_sid: SID_ADMINISTRATORS.to_string(),
            sddl: locked_file_sddl.clone(),
            hidden: false,
            system: false,
            readonly: true,
        },
    ];

    if include_autorun_icon {
        targets.push(AclTargetSpec {
            relative_path: "AUTORUN.INF".to_string(),
            owner_sid: SID_ADMINISTRATORS.to_string(),
            sddl: locked_file_sddl.clone(),
            hidden: true,
            system: true,
            readonly: true,
        });
        targets.push(AclTargetSpec {
            relative_path: "ATTT.ico".to_string(),
            owner_sid: SID_ADMINISTRATORS.to_string(),
            sddl: locked_file_sddl,
            hidden: true,
            system: true,
            readonly: true,
        });
    }

    AclPolicyMatrix {
        profile,
        data_dir_name: data_dir_name.to_string(),
        targets,
    }
}

/// Detect machine-local or domain-specific SIDs (`S-1-5-21-...`) that turn into
/// Orphan SIDs when the USB is moved to a different standalone workstation (`SC-28`).
pub fn contains_orphan_local_sid(sddl: &str) -> bool {
    sddl.to_ascii_uppercase().contains("S-1-5-21-")
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NormalizedAce {
    ace_type: String,
    flags: Vec<String>,
    rights_mask: u32,
    sid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSddl {
    owner: Option<String>,
    protected: bool,
    aces: Vec<NormalizedAce>,
    deny_before_allow: bool,
}

fn canonicalize_sid(raw: &str) -> String {
    let up = raw.trim().to_ascii_uppercase();
    match up.as_str() {
        "SY" => SID_SYSTEM.to_string(),
        "BA" => SID_ADMINISTRATORS.to_string(),
        "WD" => SID_EVERYONE.to_string(),
        "AU" => "S-1-5-11".to_string(),
        _ => up,
    }
}

fn parse_rights_mask(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return Some(0);
    }
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex_str, 16).ok();
    }
    if s.len() % 2 != 0 {
        return None;
    }
    let mut mask = 0u32;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let code = std::str::from_utf8(&bytes[i..i + 2]).ok()?.to_ascii_uppercase();
        let bit = match code.as_str() {
            "FA" => FILE_ALL_ACCESS,
            "FR" => FILE_GENERIC_READ,
            "FW" => FILE_GENERIC_WRITE,
            "FX" => FILE_GENERIC_EXECUTE,
            "GA" => FILE_ALL_ACCESS,
            "GR" => FILE_GENERIC_READ,
            "GW" => FILE_GENERIC_WRITE,
            "GX" => FILE_GENERIC_EXECUTE,
            "SD" => DELETE,
            "RC" => READ_CONTROL,
            "WD" => WRITE_DAC,
            "WO" => WRITE_OWNER,
            "CC" => FILE_READ_DATA,
            "DC" => FILE_WRITE_DATA,
            "LC" => FILE_APPEND_DATA,
            "SW" => FILE_READ_EA,
            "RP" => FILE_WRITE_EA,
            "WP" => FILE_EXECUTE,
            "DT" => FILE_DELETE_CHILD,
            "LO" => FILE_READ_ATTRIBUTES,
            "CR" => FILE_WRITE_ATTRIBUTES,
            _ => return None,
        };
        mask |= bit;
        i += 2;
    }
    Some(mask)
}

fn parse_flags(raw: &str) -> Vec<String> {
    let s = raw.trim().to_ascii_uppercase();
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let Ok(tok) = std::str::from_utf8(&bytes[i..i + 2]) {
            out.push(tok.to_string());
        }
        i += 2;
    }
    out.sort();
    out.dedup();
    out
}

fn parse_sddl(sddl: &str) -> Option<ParsedSddl> {
    let trimmed = sddl.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Locate O:, G:, D:, S: section starts (outside parentheses)
    let mut owner: Option<String> = None;
    let mut dacl_section: Option<&str> = None;

    let bytes = trimmed.as_bytes();
    let mut positions: Vec<(char, usize)> = Vec::new();
    let mut in_paren = false;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'(' => in_paren = true,
            b')' => in_paren = false,
            b':' if !in_paren && i > 0 => {
                let tag = bytes[i - 1] as char;
                if matches!(tag, 'O' | 'G' | 'D' | 'S') {
                    positions.push((tag, i - 1));
                }
            }
            _ => {}
        }
    }

    for idx in 0..positions.len() {
        let (tag, start) = positions[idx];
        let end = if idx + 1 < positions.len() {
            positions[idx + 1].1
        } else {
            trimmed.len()
        };
        let body = &trimmed[start + 2..end];
        match tag {
            'O' => owner = Some(canonicalize_sid(body)),
            'D' => dacl_section = Some(body),
            _ => {}
        }
    }

    let dacl = dacl_section?;
    let first_paren = dacl.find('(').unwrap_or(dacl.len());
    let dacl_flags = dacl[..first_paren].to_ascii_uppercase();
    let protected = dacl_flags.contains('P');

    let mut aces = Vec::new();
    let mut rest = &dacl[first_paren..];
    let mut seen_allow = false;
    let mut deny_before_allow = true;

    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let close = after_open.find(')')?;
        let ace_str = &after_open[..close];
        rest = &after_open[close + 1..];

        let parts: Vec<&str> = ace_str.split(';').collect();
        if parts.len() != 6 {
            return None;
        }
        let ace_type = parts[0].trim().to_ascii_uppercase();
        if ace_type == "A" {
            seen_allow = true;
        } else if ace_type == "D" && seen_allow {
            deny_before_allow = false;
        }

        let flags = parse_flags(parts[1]);
        let rights_mask = parse_rights_mask(parts[2])?;
        let sid = canonicalize_sid(parts[5]);

        aces.push(NormalizedAce {
            ace_type,
            flags,
            rights_mask,
            sid,
        });
    }

    Some(ParsedSddl {
        owner,
        protected,
        aces,
        deny_before_allow,
    })
}

/// Compare an expected canonical SDDL against an actual SDDL read back from NTFS.
///
/// Normalizes Windows SDDL round-trip formatting differences (e.g., `S-1-5-18` <-> `SY`,
/// `S-1-5-32-544` <-> `BA`, `S-1-1-0` <-> `WD`, `D:PAI` <-> `D:P`, symbolic vs hex access masks)
/// while strictly enforcing:
/// - Zero Orphan Local SIDs (`S-1-5-21-`)
/// - Exact Owner SID match
/// - Protected DACL (`P`) preservation
/// - Deny-before-Allow ACE ordering
/// - Exact match of every ACE type, inheritance flags, access mask, and SID
pub fn verify_sddl_matches(expected: &str, actual: &str) -> bool {
    if contains_orphan_local_sid(actual) {
        return false;
    }

    let (Some(exp), Some(act)) = (parse_sddl(expected), parse_sddl(actual)) else {
        return false;
    };

    if exp.owner != act.owner {
        return false;
    }
    if exp.protected != act.protected {
        return false;
    }
    if !act.deny_before_allow {
        return false;
    }

    // Separate Deny and Allow ACEs and compare canonically (preserving Deny-before-Allow invariant)
    let mut exp_denies: Vec<_> = exp.aces.iter().filter(|a| a.ace_type == "D").cloned().collect();
    let mut act_denies: Vec<_> = act.aces.iter().filter(|a| a.ace_type == "D").cloned().collect();
    let mut exp_allows: Vec<_> = exp.aces.iter().filter(|a| a.ace_type == "A").cloned().collect();
    let mut act_allows: Vec<_> = act.aces.iter().filter(|a| a.ace_type == "A").cloned().collect();
    let exp_others = exp.aces.len() - exp_denies.len() - exp_allows.len();
    let act_others = act.aces.len() - act_denies.len() - act_allows.len();
    if exp_others != 0 || act_others != 0 {
        return false;
    }

    exp_denies.sort();
    act_denies.sort();
    exp_allows.sort();
    act_allows.sort();

    exp_denies == act_denies && exp_allows == act_allows
}

/// Evaluate effective NTFS permissions for `S-1-1-0` (Everyone) from a parsed SDDL.
/// Returns `(effective_self_mask, effective_child_file_mask)`.
fn effective_everyone_masks(sddl: &str) -> (u32, u32) {
    let Some(parsed) = parse_sddl(sddl) else {
        return (0, 0);
    };

    let mut self_denied = 0u32;
    let mut self_allowed = 0u32;
    let mut child_denied = 0u32;
    let mut child_allowed = 0u32;

    for ace in &parsed.aces {
        if ace.sid != SID_EVERYONE {
            continue;
        }
        let is_io = ace.flags.iter().any(|f| f == "IO");
        let is_oi = ace.flags.iter().any(|f| f == "OI");

        match ace.ace_type.as_str() {
            "D" => {
                if !is_io {
                    self_denied |= ace.rights_mask;
                }
                if is_oi {
                    child_denied |= ace.rights_mask;
                }
            }
            "A" => {
                if !is_io {
                    self_allowed |= ace.rights_mask & !self_denied;
                }
                if is_oi {
                    child_allowed |= ace.rights_mask & !child_denied;
                }
            }
            _ => {}
        }
    }

    (self_allowed & !self_denied, child_allowed & !child_denied)
}

/// Shared effective-access evaluator used by both `MockBackend` and `Win32Backend`
/// (allows Standard Users to run Verify Mode without needing Admin or writing test files).
pub(crate) fn evaluate_effective_access_from_sddls(
    root_sddl: &str,
    data_sddl: &str,
    recycle_sddl: &str,
    svi_sddl: &str,
    volume_readonly: bool,
) -> EffectiveAccessProbe {
    let (root_self, _) = effective_everyone_masks(root_sddl);
    let (data_self, data_child) = effective_everyone_masks(data_sddl);
    let (recycle_self, _) = effective_everyone_masks(recycle_sddl);
    let (svi_self, _) = effective_everyone_masks(svi_sddl);

    let root_everyone_can_list = (root_self & FILE_READ_DATA) != 0;
    let root_everyone_can_write =
        !volume_readonly && (root_self & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;

    let data_everyone_can_write = !volume_readonly
        && (data_self & FILE_WRITE_DATA) != 0
        && (data_self & FILE_APPEND_DATA) != 0;
    let data_everyone_can_delete_self = !volume_readonly && (data_self & DELETE) != 0;
    let data_everyone_can_execute = (data_child & FILE_EXECUTE) != 0;

    let recycle_bin_everyone_blocked =
        (recycle_self & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA)) == 0;
    let svi_everyone_blocked =
        (svi_self & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA)) == 0;

    EffectiveAccessProbe {
        root_everyone_can_list,
        root_everyone_can_write,
        data_everyone_can_write,
        data_everyone_can_delete_self,
        data_everyone_can_execute,
        recycle_bin_everyone_blocked,
        svi_everyone_blocked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_matrix_uses_binary_sids_and_excludes_legacy_recycler() {
        let matrix = build_canonical_acl_matrix("DATA_2345ABCD", ProvisionProfile::DataOnlyNoExec, false);
        assert!(matrix.targets.iter().all(|t| !t.relative_path.eq_ignore_ascii_case("RECYCLER")));
        assert!(matrix.targets.iter().any(|t| t.relative_path == "$RECYCLE.BIN"));
        assert!(matrix.targets.iter().any(|t| t.relative_path == "System Volume Information"));

        for target in &matrix.targets {
            assert!(!contains_orphan_local_sid(&target.sddl));
            assert!(verify_sddl_matches(&target.sddl, &target.sddl));
        }
    }

    #[test]
    fn verify_sddl_handles_windows_alias_roundtrip_and_rejects_orphan_sids() {
        let matrix = build_canonical_acl_matrix("DATA_2345ABCD", ProvisionProfile::DataOnlyNoExec, false);
        let root = &matrix.targets[0];
        let win_roundtrip = "O:BAG:BAD:PAI(D;;0x000d0156;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD)";
        assert!(verify_sddl_matches(&root.sddl, win_roundtrip));

        let with_orphan = "O:BAG:BAD:P(D;;0x000d0156;;;WD)(A;OICI;FA;;;S-1-5-21-123456-7890-1111-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD)";
        assert!(contains_orphan_local_sid(with_orphan));
        assert!(!verify_sddl_matches(&root.sddl, with_orphan));
    }
}

// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Binding v2 helpers shared with the Go client: the policy digest
//! `PD(policy)` (hex SHA-256 of the policy's RFC 8785 form), a vault's member
//! id, and the vault identity a member returns.
//!
//! A policy update names the policy it replaces by its `PD`
//! (`update_policy_from`), and every approval-gated request names the
//! constellation's members by their member ids.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::Value;

use crate::client::{Error, Result};

const MEMBER_ID_DOMAIN: &[u8] = b"privasys-vault-member-v1\n";
const VAULT_IDENTITY_DOMAIN: &str = "privasys-vault-identity-v1";

/// The largest integer a policy may hold: what ES6 serialises exactly.
const MAX_EXACT_INT: u64 = 1 << 53;

/// `PD(policy)`: hex SHA-256 of the policy's RFC 8785 (JCS) form.
///
/// Policies hold no fractional numbers, so a number that is not an integer
/// within ±2^53 is refused rather than given an encoding the other
/// implementations might not share. A policy's member names must be ASCII, as
/// the vault requires. The policy is taken as an already parsed value: an
/// object that named a member twice has lost one copy, so digest only a
/// policy as a vault returned it or as this program built it.
pub fn policy_digest(policy: &Value) -> Result<String> {
    Ok(hex(digest(&SHA256, &canonical_json(policy)?).as_ref()))
}

/// The RFC 8785 form of a JSON value whose numbers are all integers within
/// ±2^53 and whose member names are ASCII.
pub fn canonical_json(v: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_jcs(&mut out, v)?;
    Ok(out)
}

fn write_jcs(w: &mut Vec<u8>, v: &Value) -> Result<()> {
    match v {
        Value::Null => w.extend_from_slice(b"null"),
        Value::Bool(true) => w.extend_from_slice(b"true"),
        Value::Bool(false) => w.extend_from_slice(b"false"),
        Value::Number(n) => {
            let s = if let Some(u) = n.as_u64() {
                (u <= MAX_EXACT_INT).then(|| u.to_string())
            } else if let Some(i) = n.as_i64() {
                (i.unsigned_abs() <= MAX_EXACT_INT).then(|| i.to_string())
            } else {
                None
            };
            let s = s.ok_or_else(|| {
                Error::Codec(format!(
                    "canonical json: number {n} is not an integer within 2^53"
                ))
            })?;
            w.extend_from_slice(s.as_bytes());
        }
        Value::String(s) => write_jcs_string(w, s)?,
        Value::Array(a) => {
            w.push(b'[');
            for (i, e) in a.iter().enumerate() {
                if i > 0 {
                    w.push(b',');
                }
                write_jcs(w, e)?;
            }
            w.push(b']');
        }
        Value::Object(m) => {
            // RFC 8785 §3.2.3 sorts by UTF-16 code units; for the ASCII names
            // a policy may hold that is byte order. Sorted here, whatever
            // order the map keeps.
            let mut keys: Vec<&String> = m.keys().collect();
            if let Some(k) = keys.iter().find(|k| !k.is_ascii()) {
                return Err(Error::Codec(format!(
                    "policy: member name {k:?} is not ASCII"
                )));
            }
            keys.sort();
            w.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    w.push(b',');
                }
                write_jcs_string(w, k)?;
                w.push(b':');
                write_jcs(w, &m[k])?;
            }
            w.push(b'}');
        }
    }
    Ok(())
}

/// Escapes as ES6 `JSON.stringify` does: `"`, `\` and the control characters
/// only; everything else is written as UTF-8. U+FFFD is refused, as the Go
/// client refuses it, so the two never digest different text.
fn write_jcs_string(w: &mut Vec<u8>, s: &str) -> Result<()> {
    if s.contains('\u{FFFD}') {
        return Err(Error::Codec(
            "canonical json: a string holds U+FFFD or a lone surrogate".into(),
        ));
    }
    w.push(b'"');
    for c in s.chars() {
        match c {
            '"' => w.extend_from_slice(br#"\""#),
            '\\' => w.extend_from_slice(br"\\"),
            '\u{08}' => w.extend_from_slice(br"\b"),
            '\u{0C}' => w.extend_from_slice(br"\f"),
            '\n' => w.extend_from_slice(br"\n"),
            '\r' => w.extend_from_slice(br"\r"),
            '\t' => w.extend_from_slice(br"\t"),
            c if (c as u32) < 0x20 => {
                w.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
            }
            c => {
                let mut b = [0u8; 4];
                w.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
        }
    }
    w.push(b'"');
    Ok(())
}

/// A vault's id in a constellation: hex SHA-256 of
/// `"privasys-vault-member-v1\n"` followed by the SEC1 uncompressed public key
/// of the member key it generated in its enclave.
pub fn member_id(member_pub_sec1: &[u8]) -> Result<String> {
    if member_pub_sec1.len() != 65 || member_pub_sec1[0] != 0x04 {
        return Err(Error::Codec(
            "member key: not a SEC1 uncompressed P-256 point".into(),
        ));
    }
    let mut m = MEMBER_ID_DOMAIN.to_vec();
    m.extend_from_slice(member_pub_sec1);
    Ok(hex(digest(&SHA256, &m).as_ref()))
}

/// What `GetVaultIdentity` returns: the vault's member key, its billing
/// configuration, and an SGX quote binding the two.
#[derive(Debug, Clone, Deserialize)]
pub struct VaultIdentity {
    pub member_id: String,
    /// Hex, SEC1 uncompressed.
    pub member_public_key: String,
    pub billing_id: String,
    /// Hex.
    pub mrenclave: String,
    /// Base64url, no padding.
    pub quote_b64: String,
    /// The features this vault build enforces. The quote does not cover
    /// them: believe them only as read over the vault's own pinned connection.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

// Offsets in an SGX DCAP quote, version 3 or 4: a 48-byte header, then the
// report body, whose MRENCLAVE is at 64 and report data at 320.
const SGX_QUOTE_MRENCLAVE: usize = 48 + 64;
const SGX_QUOTE_REPORT_DATA: usize = 48 + 320;

impl VaultIdentity {
    /// Whether the vault advertises `capability`.
    pub fn has(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
    }

    /// Checks the identity agrees with itself: `member_id` is the hash of the
    /// member key, and the quote is an SGX v3/v4 quote whose report data
    /// commits to that member id and billing id and whose MRENCLAVE is the
    /// one stated.
    ///
    /// It AUTHENTICATES NOTHING: it does not verify the quote's signature
    /// chain. An identity is trustworthy only as
    /// [`Client::get_vault_identity`](crate::client::Client::get_vault_identity)
    /// obtains it, over a connection that pins the MRENCLAVE.
    pub fn check_consistent(&self) -> Result<()> {
        let bad = |m: &str| Err(Error::Codec(format!("vault identity: {m}")));
        let Some(public) = unhex(&self.member_public_key) else {
            return bad("the member key is not hex");
        };
        if self.member_id != member_id(&public)? {
            return bad("member_id is not the hash of the member key");
        }
        let Ok(quote) = URL_SAFE_NO_PAD.decode(&self.quote_b64) else {
            return bad("the quote is not base64url");
        };
        if quote.len() < SGX_QUOTE_REPORT_DATA + 64 {
            return bad("the quote is too short");
        }
        let version = u16::from_le_bytes([quote[0], quote[1]]);
        if version != 3 && version != 4 {
            return bad(&format!(
                "quote version {version} is not an SGX v3 or v4 quote"
            ));
        }
        if u32::from_le_bytes([quote[4], quote[5], quote[6], quote[7]]) != 0 {
            return bad("the quote is not an SGX quote");
        }
        let rd = identity_report_data(&self.member_id, &self.billing_id);
        if quote[SGX_QUOTE_REPORT_DATA..SGX_QUOTE_REPORT_DATA + 32] != rd {
            return bad("the quote does not carry this member id and billing id");
        }
        if hex(&quote[SGX_QUOTE_MRENCLAVE..SGX_QUOTE_MRENCLAVE + 32])
            != self.mrenclave.to_ascii_lowercase()
        {
            return bad("the quote is from another MRENCLAVE");
        }
        Ok(())
    }
}

/// The report data of a vault's identity quote: SHA-256 of
/// `"privasys-vault-identity-v1\n" member_id "\n" billing_id`.
pub fn identity_report_data(member_id: &str, billing_id: &str) -> [u8; 32] {
    let text = format!("{VAULT_IDENTITY_DOMAIN}\n{member_id}\n{billing_id}");
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, text.as_bytes()).as_ref());
    out
}

pub(crate) fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() & 1 == 1 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hardware pinning (wire formats §14), against the vault's own vectors:
    /// both stored forms digest as the vault says, and the profile keeps the
    /// list through this client's type.
    #[test]
    fn hardware_pinning_vectors() {
        let v: Value =
            serde_json::from_str(include_str!("../../go/vault/testdata/v2_vectors.json")).unwrap();
        let h = &v["hardware_pinning"];
        for (form, pd) in [
            ("stored_form_without_pinning", "stored_pd_without_pinning"),
            ("stored_form_pinned", "stored_pd_pinned"),
        ] {
            let p: Value = serde_json::from_str(h[form].as_str().unwrap()).unwrap();
            assert_eq!(
                policy_digest(&p).unwrap(),
                h[pd].as_str().unwrap(),
                "{form}"
            );
        }
        // This client's profile type does not read the whole stored form yet
        // (a null pinned_spki_sha256_hex; no acceptable_tcb_statuses): the
        // list is checked on the fields it has.
        let p: Value = serde_json::from_str(h["stored_form_pinned"].as_str().unwrap()).unwrap();
        let tee = &p["principals"]["tees"][0]["Tee"];
        let profile: crate::client::AttestationProfile =
            serde_json::from_value(serde_json::json!({
                "name": tee["name"],
                "measurements": tee["measurements"],
                "attestation_servers": [{"url": tee["attestation_servers"][0]["url"]}],
                "allowed_platform_ids": tee["allowed_platform_ids"],
            }))
            .unwrap();
        assert_eq!(
            profile.allowed_platform_ids,
            [
                "00112233445566778899aabbccddeeff",
                "ffeeddccbbaa99887766554433221100"
            ]
        );
        let mut empty = profile.clone();
        empty.allowed_platform_ids.clear();
        assert!(serde_json::to_value(&empty)
            .unwrap()
            .get("allowed_platform_ids")
            .is_none());
    }

    #[test]
    fn canonical_json_sorts_and_escapes() {
        let v: Value = serde_json::from_str(
            r#"{"b":[1,-2,true,null],"a":"x\"\\\n\u0001é","c":{"z":0,"y":9007199254740992}}"#,
        )
        .unwrap();
        let got = String::from_utf8(canonical_json(&v).unwrap()).unwrap();
        assert_eq!(
            got,
            r#"{"a":"x\"\\\n\u0001é","b":[1,-2,true,null],"c":{"y":9007199254740992,"z":0}}"#
        );
    }

    #[test]
    fn canonical_json_refuses_what_go_refuses() {
        for bad in [
            r#"{"n":1.5}"#,
            r#"{"n":9007199254740993}"#,
            r#"{"é":1}"#,
            "{\"s\":\"\u{FFFD}\"}",
        ] {
            let v: Value = serde_json::from_str(bad).unwrap();
            assert!(canonical_json(&v).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn policy_digest_matches_the_go_client() {
        // The digest the Go client's vault.PolicyDigestJSON gives this policy.
        let v: Value = serde_json::from_str(GO_POLICY).unwrap();
        assert_eq!(policy_digest(&v).unwrap(), GO_PD);
    }

    #[test]
    fn member_id_is_the_domain_hash_of_the_key() {
        let mut key = vec![0x04u8];
        key.extend([7u8; 64]);
        let mut m = MEMBER_ID_DOMAIN.to_vec();
        m.extend_from_slice(&key);
        assert_eq!(member_id(&key).unwrap(), hex(digest(&SHA256, &m).as_ref()));
        assert!(member_id(&key[1..]).is_err());
    }

    #[test]
    fn hex_helpers() {
        assert!(is_lower_hex64(&"a1".repeat(32)));
        assert!(!is_lower_hex64(&"A1".repeat(32)));
        assert!(!is_lower_hex64("a1"));
        assert_eq!(unhex("00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(unhex("0g"), None);
    }

    const GO_POLICY: &str = r#"{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"s","required_roles":[]}},"managers":[],"auditors":[],"tees":[]},"operations":[{"ops":["DeleteKey","UpdatePolicy"],"principals":["Owner"],"requires":[{"OidcStepUp":{"required_amr":["webauthn"],"operation_bound":true,"fresh_for_seconds":300,"binding":2}}]}],"mutability":{"owner_can":[],"manager_can":[],"immutable":["Owner"]},"lifecycle":{"ttl_seconds":7776000,"auto_migrate_to_next_attestation_profile":false}}"#;
    const GO_PD: &str = "1a1eb76ce791ed9b5ec73365aec4a2e14afa4f51b201e806b995e8cdca780977";
}

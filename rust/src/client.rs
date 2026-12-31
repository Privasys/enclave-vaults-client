// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Enclave Vaults Rust client (constellation-aware, HSM-shaped wire protocol).
//!
//! Compatible with `enclave-os-mini >= 0.19` and the Privasys
//! `enclave-vaults` composition crate.  Replaces the legacy
//! `StoreSecret`/`GetSecret`/`DeleteSecret`/`UpdateSecretPolicy` API.
//!
//! Three layers:
//!
//!  1. [`RegistryClient`] — query the Attested Registry phonebook for live
//!     vault instances.
//!  2. [`Client`] — single-vault RA-TLS session that issues HSM-shaped
//!     requests (`CreateKey`, `Wrap`, `Sign`, etc.).
//!  3. [`Constellation`] — fan-out helpers for cross-vault operations
//!     (chiefly `StagePendingProfile` / `PromotePendingProfile` during an
//!     enclave upgrade).
//!
//! Shamir Secret Sharing helpers ([`crate::shamir`]) are unchanged and
//! used by [`Constellation::create_key_shares`] to split a secret into a
//! per-vault share supplied as each vault's `create_key` material.

use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use ratls_client::attest::{ClientEvidence, ClientEvidenceRequest};
use ratls_client::{ConnectOptions, RaTlsClient, VerificationPolicy};

// ===========================================================================
//  Errors
// ===========================================================================

/// All errors returned by this crate.
#[derive(Debug)]
pub enum Error {
    /// HTTP / I/O error talking to the registry.
    Registry(String),
    /// Connection or RA-TLS verification error talking to a vault.
    Transport(String),
    /// The vault belongs to the Privasys test platform, and this client
    /// accepts production only (see [`DialOptions::accept_development_fleet`]).
    /// Nothing was sent to it.
    TestPlatform(String),
    /// JSON encoding/decoding error.
    Codec(String),
    /// The vault returned `VaultResponse::Error(msg)`.
    Vault(String),
    /// The vault returned a response variant unrelated to the request.
    UnexpectedResponse,
    /// Configuration error (bad arguments, missing fields, ...).
    Config(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Registry(s) => write!(f, "registry: {s}"),
            Error::Transport(s) => write!(f, "transport: {s}"),
            Error::TestPlatform(s) => write!(f, "test platform: {s}"),
            Error::Codec(s) => write!(f, "codec: {s}"),
            Error::Vault(s) => write!(f, "vault error: {s}"),
            Error::UnexpectedResponse => write!(f, "vault returned unexpected response variant"),
            Error::Config(s) => write!(f, "config: {s}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

// ===========================================================================
//  Registry client
// ===========================================================================

/// One vault registration as published by the Attested Registry.
///
/// Mirrors the JSON shape from `platform/enclave-vaults/registry/main.go`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRegistration {
    pub id: String,
    pub endpoint: String,
    pub mrenclave: String,
    #[serde(default)]
    pub mrsigner: String,
    #[serde(rename = "registeredAt")]
    pub registered_at: String,
    #[serde(rename = "lastHeartbeat")]
    pub last_heartbeat: String,
    pub status: String,
}

impl VaultRegistration {
    /// Host portion of `endpoint` (everything before the last colon).
    pub fn host(&self) -> &str {
        match self.endpoint.rfind(':') {
            Some(i) => &self.endpoint[..i],
            None => &self.endpoint,
        }
    }

    /// Port portion of `endpoint`. Defaults to 8443 if missing or invalid.
    pub fn port(&self) -> u16 {
        self.endpoint
            .rfind(':')
            .and_then(|i| self.endpoint[i + 1..].parse().ok())
            .unwrap_or(8443)
    }
}

/// Thin client for the Attested Registry phonebook.
pub struct RegistryClient {
    base_url: String,
    agent: ureq::Agent,
}

impl RegistryClient {
    /// Construct a `RegistryClient` with a 10 s HTTP timeout.
    pub fn new(base_url: impl Into<String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .build();
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            agent,
        }
    }

    /// Fetch the current set of live vault registrations.
    pub fn list_vaults(&self) -> Result<Vec<VaultRegistration>> {
        #[derive(Deserialize)]
        struct Payload {
            vaults: Vec<VaultRegistration>,
            #[allow(dead_code)]
            #[serde(default)]
            count: u32,
        }

        let url = format!("{}/api/vaults", self.base_url);
        let resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| Error::Registry(e.to_string()))?;
        let body: Payload = resp
            .into_json()
            .map_err(|e| Error::Registry(format!("decode: {e}")))?;
        Ok(body.vaults)
    }
}

// ===========================================================================
//  Wire types — VaultRequest / VaultResponse
//
//  Mirror enclave-os-mini/crates/enclave-os-vault/src/types.rs.
// ===========================================================================

/// Cryptographic type of a stored key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    RawShare,
    Aes256GcmKey,
    P256SigningKey,
    HmacSha256Key,
    /// One vault's share of a threshold Ed25519 key (FROST, RFC 9591). Never
    /// exportable.
    FrostEd25519,
}

/// Per-key operation grantable by an [`OperationRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    ExportKey,
    DeleteKey,
    UpdatePolicy,
    Wrap,
    Unwrap,
    Sign,
    Mac,
    PromoteProfile,
}

/// Top-level policy field whose mutability can be granted / forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyField {
    Owner,
    Managers,
    Auditors,
    Tees,
    Operations,
    Lifecycle,
    Mutability,
    PendingProfiles,
}

/// Outcome recorded in the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditDecision {
    Allowed,
    Denied,
}

// ----------------------------------------------------------------------
//  Principals & attestation
// ----------------------------------------------------------------------

/// Reads a `null` as the type's empty value: the vault writes `null` for an
/// optional field that is not set.
fn null_as_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// One acceptable enclave / VM measurement, in lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Measurement {
    /// SGX MRENCLAVE.
    Mrenclave(String),
    /// TDX: the TD firmware (`mrtd`) and the two registers that identify the
    /// guest image. All three must match.
    Tdx {
        mrtd: String,
        rtmr1: String,
        rtmr2: String,
    },
}

/// Pinned attestation verifier endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationServer {
    pub url: String,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub pinned_spki_sha256_hex: String,
}

/// Required X.509 OID extension on a peer cert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidRequirement {
    pub oid: String,
    pub value: String,
}

/// Attestation profile constraining what a remote TEE quote must satisfy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationProfile {
    pub name: String,
    pub measurements: Vec<Measurement>,
    pub attestation_servers: Vec<AttestationServer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_oids: Vec<OidRequirement>,
    /// The TCB statuses this profile asks for. `None` asks for no check; an
    /// empty list asks for the secure floor (`UpToDate`, `SWHardeningNeeded`)
    /// alone; a list, for the floor plus the statuses in it. Always written,
    /// because `None` and an empty list are different policies.
    #[serde(default)]
    pub acceptable_tcb_statuses: Option<Vec<String>>,
    /// Hardware pinning (wire formats §14): lower-case hex platform identities
    /// as the attestation server reports them (Platform Instance ID, else
    /// PPID, else CHIP_ID). Empty = no hardware check, absent on the wire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_platform_ids: Vec<String>,
}

/// OIDC bearer-token authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcPrincipal {
    pub issuer: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_roles: Vec<String>,
}

/// An identity that can act on a key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Principal {
    Oidc(OidcPrincipal),
    Tee(AttestationProfile),
}

/// Named identities of a key.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrincipalSet {
    pub owner: Option<Principal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managers: Vec<Principal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auditors: Vec<Principal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tees: Vec<Principal>,
}

/// Reference into a [`PrincipalSet`].
///
/// Wire shape (serde externally-tagged enum):
///
/// - `"Owner"` / `"AnyTee"` (unit variants encoded as bare strings).
/// - `{"Manager": <u32>}` / `{"Auditor": <u32>}` / `{"Tee": <u32>}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrincipalRef {
    Owner,
    AnyTee,
    Manager(u32),
    Auditor(u32),
    Tee(u32),
}

/// Extra access-time predicate attached to an [`OperationRule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Condition {
    /// The caller's OIDC bearer must prove a fresh step-up: its `amr` holds
    /// every method in `required_amr`, its `iat` is within
    /// `fresh_for_seconds`, and when `operation_bound` its `vault_op` binds
    /// this operation. `binding` is 0 (absent) for binding v1, which every
    /// key created before binding v2 has, and 2 for binding v2, which the
    /// vault then takes alone.
    OidcStepUp {
        #[serde(default)]
        required_amr: Vec<String>,
        #[serde(default)]
        operation_bound: bool,
        #[serde(default)]
        fresh_for_seconds: u64,
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        binding: u8,
    },
}

fn is_zero_u64(x: &u64) -> bool {
    *x == 0
}

fn is_zero_u8(x: &u8) -> bool {
    *x == 0
}

/// Grants a set of operations to a set of principals, optionally gated by
/// extra conditions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationRule {
    pub ops: Vec<Operation>,
    pub principals: Vec<PrincipalRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<Condition>,
}

/// Controls who can change which fields on `UpdatePolicy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Mutability {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owner_can: Vec<PolicyField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manager_can: Vec<PolicyField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub immutable: Vec<PolicyField>,
}

/// Defines the key TTL.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Lifecycle {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ttl_seconds: u64,
    /// The owner's standing consent to a new platform runtime: a profile the
    /// platform stages that differs only in the runtime measurement is
    /// accepted without the owner's approval.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_migrate_to_next_attestation_profile: bool,
}

/// The full per-key access policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPolicy {
    pub version: u32,
    pub principals: PrincipalSet,
    pub operations: Vec<OperationRule>,
    #[serde(default)]
    pub mutability: Mutability,
    #[serde(default)]
    pub lifecycle: Lifecycle,
    /// `"none"` opts the key out of approval by default; absent on every
    /// other key, and on every key created before binding v2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
}

/// Staged-but-not-promoted attestation profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingProfile {
    pub id: u32,
    pub profile: AttestationProfile,
    pub staged_at: u64,
    pub staged_by_sub: String,
}

/// Public metadata for a key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub handle: String,
    pub key_type: KeyType,
    pub exportable: bool,
    pub created_at: u64,
    pub expires_at: u64,
    pub policy_version: u32,
    /// Empty for a key without a public part.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub public_key: Vec<u8>,
}

/// One entry from `VaultRequest::ListKeys`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyListEntry {
    pub handle: String,
    pub key_type: KeyType,
    pub expires_at: u64,
}

/// One row from the per-key audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: u64,
    pub op: String,
    pub caller: String,
    pub decision: AuditDecision,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

// ----------------------------------------------------------------------
//  Request / Response envelopes
// ----------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(tag = "_dummy")]
enum _SerdeAnchor {} // unused — kept to remind that VaultRequest is hand-shaped

#[derive(Debug, Serialize)]
enum VaultRequest<'a> {
    CreateKey {
        handle: &'a str,
        /// Base64url-encoded raw key material (this vault's share for a
        /// constellation create).
        material_b64: String,
        /// IdP-issued key-creation grant (JWT) carrying owner, scope, key
        /// type, exportable flag and policy.
        grant: &'a str,
        /// The owner's create approval, for a name re-created after a
        /// delete: the bearer is the owner's step-up; this names the members.
        #[serde(skip_serializing_if = "Option::is_none")]
        binding: Option<Members>,
        // A renewal (wire formats §9): the predecessor in place, or the
        // policy carried from another constellation. Absent on a creation.
        #[serde(skip_serializing_if = "Option::is_none")]
        predecessor: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy: Option<&'a serde_json::value::RawValue>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_version: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_billing_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        key_check: Option<&'a KeyCheck>,
        #[serde(skip_serializing_if = "Option::is_none")]
        carried_exportable: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        carried_key_type: Option<KeyType>,
    },
    RetireKey {
        handle: &'a str,
        successor: &'a str,
        successor_members: &'a [String],
    },
    ExportKey {
        handle: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        binding: Option<Members>,
    },
    DeleteKey {
        handle: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        binding: Option<Members>,
    },
    /// Always an `update_policy_from`: the vault refuses an update that does
    /// not name the policy it replaces.
    UpdatePolicy {
        handle: &'a str,
        new_policy: &'a serde_json::Value,
        binding: BindingRequest,
    },
    GetPolicy {
        handle: &'a str,
    },
    GetKeyInfo {
        handle: &'a str,
    },
    ListKeys,
    Wrap {
        handle: &'a str,
        plaintext_b64: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        aad_b64: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        iv_b64: Option<String>,
    },
    Unwrap {
        handle: &'a str,
        ciphertext_b64: String,
        iv_b64: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        aad_b64: Option<String>,
    },
    Sign {
        handle: &'a str,
        message_b64: String,
    },
    Mac {
        handle: &'a str,
        message_b64: String,
    },
    ReadAuditLog {
        handle: &'a str,
        since_seq: u64,
        limit: u32,
    },
    StagePendingProfile {
        handle: &'a str,
        profile: &'a AttestationProfile,
        /// Fixed: older vaults require the field.
        source: &'static str,
    },
    ListPendingProfiles {
        handle: &'a str,
    },
    PromotePendingProfile {
        handle: &'a str,
        pending_id: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        binding: Option<Members>,
    },
    RevokePendingProfile {
        handle: &'a str,
        pending_id: u32,
    },
}

/// The request's part of a binding v2 on an approval-gated operation: the
/// members it names, sorted.
#[derive(Debug, Serialize)]
struct Members {
    members: Vec<String>,
}

/// The request's part of a binding v2 on `update_policy_from`: the members it
/// names, sorted, and the digest of the policy replaced.
#[derive(Debug, Serialize)]
struct BindingRequest {
    members: Vec<String>,
    replaced_pd: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // serde reads every field; not all are exposed by the SDK API
enum VaultResponse {
    KeyCreated {
        handle: String,
        expires_at: u64,
    },
    KeyMaterial {
        material: Vec<u8>,
        expires_at: u64,
    },
    KeyDeleted,
    PolicyUpdated {
        policy_version: u32,
    },
    Policy {
        // Boxed: by far the largest answer.
        policy: Box<KeyPolicy>,
        policy_version: u32,
    },
    KeyRetired {
        was_present: bool,
    },
    KeyInfo(KeyInfo),
    KeyList {
        keys: Vec<KeyListEntry>,
    },
    Wrapped {
        ciphertext: Vec<u8>,
        iv: Vec<u8>,
    },
    Unwrapped {
        plaintext: Vec<u8>,
    },
    Signature {
        signature: Vec<u8>,
        alg: String,
    },
    MacTag {
        mac: Vec<u8>,
        alg: String,
    },
    AuditLog {
        entries: Vec<AuditEntry>,
        next_seq: u64,
    },
    PendingProfileStaged {
        pending_id: u32,
    },
    PendingProfileList {
        pending: Vec<PendingProfile>,
    },
    PendingProfilePromoted {
        policy_version: u32,
    },
    PendingProfileRevoked,
    Error(String),
}

// ===========================================================================
//  AuthTokenSource
// ===========================================================================

/// Provides a fresh OIDC bearer token for vault calls.
///
/// Returning `None` (or `""`) suppresses the `Authorization` header — only
/// useful against an unauth'd dev vault.
pub trait AuthTokenSource: Send + Sync {
    fn token(&self) -> Result<Option<String>>;
}

/// Static bearer string (useful for tests).
pub struct StaticToken(pub String);

impl AuthTokenSource for StaticToken {
    fn token(&self) -> Result<Option<String>> {
        Ok(if self.0.is_empty() {
            None
        } else {
            Some(self.0.clone())
        })
    }
}

// ===========================================================================
//  Per-vault Client
// ===========================================================================

/// Configuration for a single-vault [`Client`].
#[derive(Default)]
pub struct DialOptions {
    /// Supplies the OIDC bearer token sent on every request.
    pub auth: Option<Box<dyn AuthTokenSource>>,

    /// Optional PEM CA file used to verify the vault's outer TLS certificate
    /// (in addition to RA-TLS quote checks). Default: the embedded Privasys
    /// production CA.
    pub ca_cert_pem: Option<String>,

    /// Accepts the vaults of the Privasys test platform in addition to
    /// production, as [`ConnectOptions::accept_development_fleet`] does. The
    /// default is production only: a test platform vault is refused with
    /// [`Error::TestPlatform`]. It widens the chain check and nothing else;
    /// `vault_policy` applies either way. Set it only in a program meant for
    /// the test platform, never from an environment variable or from anything
    /// a server sends. Not combined with `ca_cert_pem`.
    pub accept_development_fleet: bool,

    /// RA-TLS verification policy: the build the vaults must run (pin
    /// `mr_enclave`) and the attestation servers that must confirm the quote.
    /// Take that build from the published vault release (mrenclave.txt of
    /// Privasys/enclave-vaults), never from an answer of the platform.
    /// Required: without it nothing is dialled and [`Client::dial`] fails
    /// with [`Error::Config`].
    pub vault_policy: Option<VerificationPolicy>,

    /// Static RA-TLS client certificate chain (DER, leaf first) for mutual
    /// attestation (e.g. enclave-to-vault calls).
    pub client_cert_der: Option<Vec<Vec<u8>>>,

    /// PKCS#8 DER-encoded private key matching `client_cert_der`.
    pub client_key_pkcs8: Option<Vec<u8>>,

    /// Produces evidence for the presented client identity when the vault
    /// requires it (RA-TLS v2 mutual leg, `client_evidence: required`): a
    /// quote whose report_data commits to the client leaf key, the vault's
    /// `client_context` and this connection's exporter value. Shared across
    /// reconnects, hence `Arc`. `None` leaves the dial server-auth only
    /// (a vault that requires client evidence then refuses the session).
    pub client_evidence: Option<ClientEvidenceProvider>,

    /// The constellation's member ids (binding v2), named by every request
    /// that carries a binding, such as [`Client::update_policy_from`]. Read
    /// them with [`Client::get_vault_identity`] from each member over a
    /// connection that pins the MRENCLAVE. Empty: such requests are refused
    /// before anything is sent.
    pub binding_members: Vec<String>,
}

impl DialOptions {
    /// The options of one connection. Challenge mode (the default): the
    /// vault's evidence is requested after the handshake and bound to this
    /// connection's exporter value. The client identity, when configured, is
    /// presented in the handshake and proven by client evidence on demand.
    fn connect_options(&self) -> ConnectOptions {
        let mut opts = ConnectOptions {
            ca_cert_pem: self.ca_cert_pem.clone(),
            accept_development_fleet: self.accept_development_fleet,
            ..ConnectOptions::default()
        };
        if let (Some(chain), Some(key)) = (&self.client_cert_der, &self.client_key_pkcs8) {
            opts.client_cert_der = Some(chain.clone());
            opts.client_key_pkcs8 = Some(key.clone());
            if let Some(source) = &self.client_evidence {
                let source = Arc::clone(source);
                opts.client_evidence = Some(Box::new(move |req| source(req)));
            }
        }
        opts
    }
}

/// The error of a failed dial.
fn dial_error(what: &str, host: &str, port: u16, e: &std::io::Error) -> Error {
    let detail = format!("{what} {host}:{port}: {e}");
    if ratls_client::is_test_platform(e) {
        Error::TestPlatform(detail)
    } else {
        Error::Transport(detail)
    }
}

/// Reads a `Policy` answer keeping the policy's bytes exactly as the vault
/// wrote them.
fn raw_policy_answer(body: &[u8]) -> Result<(Box<serde_json::value::RawValue>, u32)> {
    #[derive(Deserialize)]
    struct Policy {
        policy: Box<serde_json::value::RawValue>,
        policy_version: u32,
    }
    #[derive(Deserialize)]
    struct Envelope {
        #[serde(rename = "Policy")]
        policy: Option<Policy>,
        #[serde(rename = "Error")]
        error: Option<String>,
    }
    let env: Envelope =
        serde_json::from_slice(body).map_err(|e| Error::Codec(format!("parse response: {e}")))?;
    if let Some(e) = env.error {
        return Err(Error::Vault(e));
    }
    match env.policy {
        Some(p) if p.policy.get().trim_start().starts_with('{') => Ok((p.policy, p.policy_version)),
        _ => Err(Error::UnexpectedResponse),
    }
}

/// How the next generation of a key gets its policy (wire formats §9): in
/// place from its predecessor on the same vaults, or carried from the source
/// constellation, with the source key's shape.
#[derive(Debug, Clone, Default)]
pub struct Renewal {
    /// In place: the handle of the generation being renewed.
    pub predecessor: Option<String>,
    /// Carried: the policy exactly as the source vaults return it
    /// ([`Client::get_policy_raw`]), with its version. Sent byte for byte,
    /// never parsed and written again: the target must get what the source
    /// returned.
    pub policy: Option<Box<serde_json::value::RawValue>>,
    pub policy_version: u32,
    /// Carried: the source's billing id.
    pub source_billing_id: Option<String>,
    /// Fresh for a move, a rotation or a creation; `None` in place.
    pub key_check: Option<KeyCheck>,
    /// Carried: the source key's exportable flag and type, as
    /// [`Client::get_key_info`] reported them on every source vault.
    pub carried_exportable: Option<bool>,
    pub carried_key_type: Option<KeyType>,
}

impl Renewal {
    fn check(&self) -> Result<()> {
        let problem = if self.predecessor.is_none() && self.policy.is_none() {
            Some("a renewal needs a predecessor (in place) or a carried policy")
        } else if self.policy.is_some() && self.source_billing_id.is_none() {
            Some("a carried policy needs the source billing id")
        } else if self.policy.is_some()
            && (self.carried_exportable.is_none() || self.carried_key_type.is_none())
        {
            Some("a carried policy needs the source key's exportable flag and type")
        } else {
            None
        };
        match problem {
            Some(p) => Err(Error::Config(p.into())),
            None => Ok(()),
        }
    }
}

/// A check value that lets a vault confirm two shares sets hold the same key
/// without seeing it: Argon2id over the key, salted (wire formats §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCheck {
    pub salt_b64: String,
    pub digest_hex: String,
}

const KEY_CHECK_DOMAIN: &[u8] = b"privasys-key-check-v1";

impl KeyCheck {
    /// A check value for `key` with a fresh random salt.
    pub fn new(key: &[u8]) -> Result<Self> {
        let mut salt = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut salt)
            .map_err(|_| Error::Config("random salt".into()))?;
        Self::with_salt(key, &salt)
    }

    /// The check value for `key` and `salt`: the same as the Go client's.
    pub fn with_salt(key: &[u8], salt: &[u8]) -> Result<Self> {
        use argon2::{Algorithm, Argon2, Params, Version};
        let params = Params::new(64 * 1024, 3, 1, Some(32))
            .map_err(|e| Error::Config(format!("argon2 params: {e}")))?;
        let mut s = KEY_CHECK_DOMAIN.to_vec();
        s.extend_from_slice(salt);
        let mut out = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(key, &s, &mut out)
            .map_err(|e| Error::Config(format!("argon2: {e}")))?;
        Ok(Self {
            salt_b64: URL_SAFE_NO_PAD.encode(salt),
            digest_hex: hex::encode(out),
        })
    }
}

/// Shareable evidence source for the mutual RA-TLS v2 leg (see
/// [`DialOptions::client_evidence`]).
pub type ClientEvidenceProvider = Arc<
    dyn Fn(&ClientEvidenceRequest) -> std::result::Result<ClientEvidence, String> + Send + Sync,
>;

/// Authenticated session against a single vault instance.
pub struct Client {
    registration: VaultRegistration,
    opts: DialOptions,
    conn: Mutex<Option<RaTlsClient>>,
}

impl Client {
    /// Open an RA-TLS connection to a single vault.
    pub fn dial(reg: VaultRegistration, opts: DialOptions) -> Result<Self> {
        let mut c = Self {
            registration: reg,
            opts,
            conn: Mutex::new(None),
        };
        c.connect_locked()?;
        Ok(c)
    }

    /// Underlying registration record.
    pub fn registration(&self) -> &VaultRegistration {
        &self.registration
    }

    fn connect_locked(&mut self) -> Result<()> {
        let conn = self.open_connection()?;
        *self.conn.lock().unwrap() = Some(conn);
        Ok(())
    }

    fn open_connection(&self) -> Result<RaTlsClient> {
        let host = self.registration.host();
        let port = self.registration.port();

        let Some(policy) = &self.opts.vault_policy else {
            return Err(Error::Config(format!(
                "vault {}: no vault_policy: a vault's quote is always verified",
                self.registration.endpoint
            )));
        };

        let opts = self.opts.connect_options();
        let mutual = opts.client_cert_der.is_some();
        let mut conn = RaTlsClient::connect_with(host, port, opts).map_err(|e| {
            let what = if mutual {
                "mutual ratls dial"
            } else {
                "ratls dial"
            };
            dial_error(what, host, port, &e)
        })?;

        conn.verify_certificate(policy)
            .map_err(|e| Error::Transport(format!("ratls verify {host}:{port}: {e}")))?;

        Ok(conn)
    }

    /// Send a `VaultRequest` and decode the `VaultResponse`. Retries once
    /// on transport failure with a fresh connection.
    fn call(&self, req: &VaultRequest<'_>) -> Result<VaultResponse> {
        let payload =
            serde_json::to_vec(req).map_err(|e| Error::Codec(format!("serialise: {e}")))?;
        decode_response(&self.send(&payload)?)
    }

    /// Send a request and return the response's `variant` as raw JSON, for
    /// answers the typed `VaultResponse` would reshape (a policy exactly as
    /// the vault serialised it).
    fn call_raw(&self, payload: &[u8], variant: &str) -> Result<serde_json::Value> {
        let body = self.send(payload)?;
        let mut v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| Error::Codec(format!("parse response: {e}")))?;
        if let Some(e) = v.get("Error") {
            return Err(Error::Vault(e.as_str().unwrap_or_default().to_string()));
        }
        v.get_mut(variant)
            .map(serde_json::Value::take)
            .ok_or(Error::UnexpectedResponse)
    }

    /// Send a payload and return the response body. Retries once on
    /// transport failure with a fresh connection.
    fn send(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let token = match &self.opts.auth {
            Some(src) => src.token()?,
            None => None,
        };
        let token_ref = token.as_deref();

        let mut guard = self.conn.lock().unwrap();
        if guard.is_none() {
            *guard = Some(self.open_connection()?);
        }

        let first_err = match guard.as_mut().unwrap().send_data(payload, token_ref) {
            Ok(b) => return Ok(b),
            Err(e) => e,
        };

        // Retry once on transport error with a fresh connection.
        *guard = None;
        *guard = Some(self.open_connection().map_err(|e| match e {
            Error::TestPlatform(_) => e,
            e => Error::Transport(format!("send failed ({first_err}); reconnect failed: {e}")),
        })?);
        guard
            .as_mut()
            .unwrap()
            .send_data(payload, token_ref)
            .map_err(|e| Error::Transport(format!("send: {e}")))
    }

    // -------------------------------------------------------------------
    //  Operations
    // -------------------------------------------------------------------

    /// Create a new key in a single call. The caller presents an IdP-issued
    /// grant carrying the owner, scope, key type, exportable flag and policy;
    /// the vault binds it to the caller's attested app-id (OID 3.6) or
    /// holder-of-key cnf. `material` is this vault's raw key material (a share,
    /// for a constellation create). Returns the expiry (unix seconds).
    pub fn create_key(&self, handle: &str, material: &[u8], grant: &str) -> Result<u64> {
        let resp = self.call(&VaultRequest::CreateKey {
            handle,
            material_b64: URL_SAFE_NO_PAD.encode(material),
            grant,
            binding: self.members(),
            predecessor: None,
            policy: None,
            policy_version: None,
            source_billing_id: None,
            key_check: None,
            carried_exportable: None,
            carried_key_type: None,
        })?;
        match resp {
            VaultResponse::KeyCreated { expires_at, .. } => Ok(expires_at),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Create the next generation of a key under `handle` (wire formats §9):
    /// `material` is this vault's share, `grant` the admission grant, and
    /// `renewal` says where its policy comes from. Returns the expiry (unix
    /// seconds).
    pub fn create_key_renewal(
        &self,
        handle: &str,
        material: &[u8],
        grant: &str,
        renewal: &Renewal,
    ) -> Result<u64> {
        renewal.check()?;
        let resp = self.call(&VaultRequest::CreateKey {
            handle,
            material_b64: URL_SAFE_NO_PAD.encode(material),
            grant,
            binding: None,
            predecessor: renewal.predecessor.as_deref(),
            policy: renewal.policy.as_deref(),
            policy_version: renewal.policy.as_ref().map(|_| renewal.policy_version),
            source_billing_id: renewal.source_billing_id.as_deref(),
            key_check: renewal.key_check.as_ref(),
            carried_exportable: renewal.carried_exportable,
            carried_key_type: renewal.carried_key_type,
        })?;
        match resp {
            VaultResponse::KeyCreated { expires_at, .. } => Ok(expires_at),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Delete the previous generation of a key after a renewal in place, with
    /// no approval (wire formats §9.1). The caller must be an enclave the
    /// key's policy names; `successor_members` are the sorted member ids of
    /// the vaults holding `successor`. Returns false when the key was gone
    /// already.
    pub fn retire_key(
        &self,
        handle: &str,
        successor: &str,
        successor_members: &[String],
    ) -> Result<bool> {
        match self.call(&VaultRequest::RetireKey {
            handle,
            successor,
            successor_members,
        })? {
            VaultResponse::KeyRetired { was_present } => Ok(was_present),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Export raw key material (only when `exportable` and the policy
    /// grants `ExportKey` to the caller).
    pub fn export_key(&self, handle: &str) -> Result<Vec<u8>> {
        match self.call(&VaultRequest::ExportKey {
            handle,
            binding: self.members(),
        })? {
            VaultResponse::KeyMaterial { material, .. } => Ok(material),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Delete a key and its policy.
    pub fn delete_key(&self, handle: &str) -> Result<()> {
        match self.call(&VaultRequest::DeleteKey {
            handle,
            binding: self.members(),
        })? {
            VaultResponse::KeyDeleted => Ok(()),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Replace the policy on an existing key, as `update_policy_from`: the
    /// only policy update a vault takes, with or without an approval.
    /// `replaced_pd` is [`policy_digest`](crate::binding_v2::policy_digest)
    /// of the policy being replaced as [`Client::get_policy_raw`] returns it;
    /// the vault refuses the update if its policy has another digest.
    /// `new_policy` must be in the vault's stored form, as
    /// [`Client::canonical_policy`] returns it, or the vault refuses it.
    /// When the key's rule asks for an approval, the bearer is that approval.
    /// Needs [`DialOptions::binding_members`]. Returns the new
    /// `policy_version`.
    pub fn update_policy_from(
        &self,
        handle: &str,
        new_policy: &serde_json::Value,
        replaced_pd: &str,
    ) -> Result<u32> {
        let binding = self.binding_request(replaced_pd)?;
        match self.call(&VaultRequest::UpdatePolicy {
            handle,
            new_policy,
            binding,
        })? {
            VaultResponse::PolicyUpdated { policy_version } => Ok(policy_version),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// The member set an approval-gated request names, sorted; `None` (the
    /// field left out) when [`DialOptions::binding_members`] is empty, as the
    /// Go client does.
    fn members(&self) -> Option<Members> {
        if self.opts.binding_members.is_empty() {
            return None;
        }
        let mut members = self.opts.binding_members.clone();
        members.sort();
        Some(Members { members })
    }

    fn binding_request(&self, replaced_pd: &str) -> Result<BindingRequest> {
        if self.opts.binding_members.is_empty() {
            return Err(Error::Config(
                "update_policy_from needs a binding v2 member set (DialOptions::binding_members)"
                    .into(),
            ));
        }
        if !crate::binding_v2::is_lower_hex64(replaced_pd) {
            return Err(Error::Config(
                "update_policy_from: the replaced policy digest must be 64 lowercase hex digits"
                    .into(),
            ));
        }
        let mut members = self.opts.binding_members.clone();
        members.sort();
        Ok(BindingRequest {
            members,
            replaced_pd: replaced_pd.to_string(),
        })
    }

    /// Read a key's policy exactly as the vault serialised it, with its
    /// version: what [`Client::update_policy_from`] names by its digest.
    pub fn get_policy_raw(&self, handle: &str) -> Result<(Box<serde_json::value::RawValue>, u32)> {
        let payload = serde_json::to_vec(&VaultRequest::GetPolicy { handle })
            .map_err(|e| Error::Codec(format!("serialise: {e}")))?;
        raw_policy_answer(&self.send(&payload)?)
    }

    /// The vault's verdict on a policy, storing nothing: the policy as the
    /// vault would store it (the form [`Client::update_policy_from`] must
    /// send) and its digest, or the vault's refusal. Unauthenticated.
    pub fn canonical_policy(
        &self,
        policy: &serde_json::Value,
    ) -> Result<(serde_json::Value, String)> {
        let payload =
            serde_json::to_vec(&serde_json::json!({ "CanonicalisePolicy": { "policy": policy } }))
                .map_err(|e| Error::Codec(format!("serialise: {e}")))?;
        let mut c = self.call_raw(&payload, "CanonicalPolicy")?;
        let pd = c
            .get("pd")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        match c.get_mut("policy").map(serde_json::Value::take) {
            Some(policy) if policy.is_object() && !pd.is_empty() => Ok((policy, pd)),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Read the vault's identity: its member id (for
    /// [`DialOptions::binding_members`]), billing id and capabilities.
    ///
    /// The identity may be trusted only because it came over this RA-TLS
    /// connection, and only when the connection pinned an expected MRENCLAVE
    /// (`DialOptions::vault_policy`): it is refused otherwise, and refused if
    /// it names another MRENCLAVE or does not agree with itself.
    pub fn get_vault_identity(&self) -> Result<crate::binding_v2::VaultIdentity> {
        let pinned = self
            .opts
            .vault_policy
            .as_ref()
            .and_then(|p| p.mr_enclave)
            .ok_or_else(|| {
                Error::Config(
                    "vault identity: the connection does not pin an MRENCLAVE, so the vault's identity cannot be trusted"
                        .into(),
                )
            })?;
        let id: crate::binding_v2::VaultIdentity =
            serde_json::from_value(self.call_raw(br#""GetVaultIdentity""#, "VaultIdentity")?)
                .map_err(|e| Error::Codec(format!("vault identity: {e}")))?;
        id.check_consistent()?;
        if id.mrenclave.to_ascii_lowercase() != crate::binding_v2::hex(&pinned) {
            return Err(Error::Codec(
                "vault identity: the identity names another MRENCLAVE than the attested connection"
                    .into(),
            ));
        }
        Ok(id)
    }

    /// Read the current policy + version for a key, to look at. A field this
    /// client does not know is left out, so never build an update from it:
    /// [`Client::update_policy_from`] starts from [`Client::get_policy_raw`].
    pub fn get_policy(&self, handle: &str) -> Result<(KeyPolicy, u32)> {
        match self.call(&VaultRequest::GetPolicy { handle })? {
            VaultResponse::Policy {
                policy,
                policy_version,
            } => Ok((*policy, policy_version)),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Read public metadata for a key.
    pub fn get_key_info(&self, handle: &str) -> Result<KeyInfo> {
        match self.call(&VaultRequest::GetKeyInfo { handle })? {
            VaultResponse::KeyInfo(info) => Ok(info),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// List all keys owned by the caller.
    pub fn list_keys(&self) -> Result<Vec<KeyListEntry>> {
        match self.call(&VaultRequest::ListKeys)? {
            VaultResponse::KeyList { keys } => Ok(keys),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Encrypt under an `Aes256GcmKey`. Returns `(ciphertext, iv)`.
    pub fn wrap(
        &self,
        handle: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
        iv: Option<&[u8]>,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let req = VaultRequest::Wrap {
            handle,
            plaintext_b64: URL_SAFE_NO_PAD.encode(plaintext),
            aad_b64: aad.map(|a| URL_SAFE_NO_PAD.encode(a)),
            iv_b64: iv.map(|i| URL_SAFE_NO_PAD.encode(i)),
        };
        match self.call(&req)? {
            VaultResponse::Wrapped { ciphertext, iv } => Ok((ciphertext, iv)),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Decrypt under an `Aes256GcmKey`.
    pub fn unwrap(
        &self,
        handle: &str,
        ciphertext: &[u8],
        iv: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let req = VaultRequest::Unwrap {
            handle,
            ciphertext_b64: URL_SAFE_NO_PAD.encode(ciphertext),
            iv_b64: URL_SAFE_NO_PAD.encode(iv),
            aad_b64: aad.map(|a| URL_SAFE_NO_PAD.encode(a)),
        };
        match self.call(&req)? {
            VaultResponse::Unwrapped { plaintext } => Ok(plaintext),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Produce an IEEE P1363 ECDSA-P256-SHA256 signature.
    pub fn sign(&self, handle: &str, message: &[u8]) -> Result<(Vec<u8>, String)> {
        match self.call(&VaultRequest::Sign {
            handle,
            message_b64: URL_SAFE_NO_PAD.encode(message),
        })? {
            VaultResponse::Signature { signature, alg } => Ok((signature, alg)),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Produce an HMAC-SHA-256 tag.
    pub fn mac(&self, handle: &str, message: &[u8]) -> Result<(Vec<u8>, String)> {
        match self.call(&VaultRequest::Mac {
            handle,
            message_b64: URL_SAFE_NO_PAD.encode(message),
        })? {
            VaultResponse::MacTag { mac, alg } => Ok((mac, alg)),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Fetch audit entries with `seq > since_seq` (up to `limit`).
    pub fn read_audit_log(
        &self,
        handle: &str,
        since_seq: u64,
        limit: u32,
    ) -> Result<(Vec<AuditEntry>, u64)> {
        match self.call(&VaultRequest::ReadAuditLog {
            handle,
            since_seq,
            limit,
        })? {
            VaultResponse::AuditLog { entries, next_seq } => Ok((entries, next_seq)),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Stage an attestation profile on this vault. Returns the
    /// `pending_id` (vault-local).
    pub fn stage_pending_profile(&self, handle: &str, profile: &AttestationProfile) -> Result<u32> {
        match self.call(&VaultRequest::StagePendingProfile {
            handle,
            profile,
            source: "PlatformBuild",
        })? {
            VaultResponse::PendingProfileStaged { pending_id } => Ok(pending_id),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// List currently-staged profiles for a key.
    pub fn list_pending_profiles(&self, handle: &str) -> Result<Vec<PendingProfile>> {
        match self.call(&VaultRequest::ListPendingProfiles { handle })? {
            VaultResponse::PendingProfileList { pending } => Ok(pending),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Promote a pending profile into `principals.tees`. Returns the new
    /// `policy_version`.
    pub fn promote_pending_profile(&self, handle: &str, pending_id: u32) -> Result<u32> {
        match self.call(&VaultRequest::PromotePendingProfile {
            handle,
            pending_id,
            binding: self.members(),
        })? {
            VaultResponse::PendingProfilePromoted { policy_version } => Ok(policy_version),
            _ => Err(Error::UnexpectedResponse),
        }
    }

    /// Drop a pending profile without promoting it.
    pub fn revoke_pending_profile(&self, handle: &str, pending_id: u32) -> Result<()> {
        match self.call(&VaultRequest::RevokePendingProfile { handle, pending_id })? {
            VaultResponse::PendingProfileRevoked => Ok(()),
            _ => Err(Error::UnexpectedResponse),
        }
    }
}

// ===========================================================================
//  Decode helper (handles serde's bare-string unit-variant encoding)
// ===========================================================================

fn decode_response(body: &[u8]) -> Result<VaultResponse> {
    // Serde encodes unit enum variants as bare JSON strings (e.g.
    // `"KeyDeleted"`). Inflate those to `{"KeyDeleted": null}` for
    // serde_json's tag dispatch.
    let trimmed_len = body
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_whitespace())
        .count();
    let body = &body[..body.len() - trimmed_len];
    let body = body
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(body, |i| &body[i..]);

    let resp: VaultResponse = if body.first() == Some(&b'"') && body.last() == Some(&b'"') {
        let variant = std::str::from_utf8(&body[1..body.len() - 1])
            .map_err(|e| Error::Codec(format!("non-utf8 variant: {e}")))?;
        let inflated = format!(r#"{{"{variant}":null}}"#);
        serde_json::from_str(&inflated)
            .map_err(|e| Error::Codec(format!("inflate {variant}: {e}")))?
    } else {
        serde_json::from_slice(body).map_err(|e| Error::Codec(format!("parse response: {e}")))?
    };

    if let VaultResponse::Error(msg) = resp {
        return Err(Error::Vault(msg));
    }
    Ok(resp)
}

// ===========================================================================
//  Constellation — fan-out across all live vaults
// ===========================================================================

/// Outcome of one fan-out operation against one vault.
pub struct EndpointResult {
    pub vault: VaultRegistration,
    pub result: Result<EndpointPayload>,
}

/// Per-operation success payload returned by [`Constellation`] fan-outs.
pub enum EndpointPayload {
    /// Returned by `stage_pending_profile`.
    PendingId(u32),
    /// Returned by `promote_pending_profile`.
    PolicyVersion(u32),
    /// Returned by `list_pending_profiles`.
    Pending(Vec<PendingProfile>),
    /// Returned by `revoke_pending_profile` (no payload).
    Empty,
}

/// Where a [`Constellation`] gets its membership from. Trust never comes
/// from either source: the SDK verifies each vault's attestation quote
/// itself at dial time.
pub enum VaultSource {
    /// Registry phonebook (decommissioned in the current deployment;
    /// vault inventory will later move into the platform API,
    /// fleet-style).
    Registry(RegistryClient),
    /// Fixed endpoint list — how the 2-of-4 production constellation is
    /// addressed today.
    Static(Vec<VaultRegistration>),
}

/// Fan-out helper for cross-vault operations.
///
/// Each call to a `Constellation` method:
///
///  1. Resolves the vault list (static endpoints or registry).
///  2. Dials each one in turn (sequentially, dropping the connection
///     before moving on).
///  3. Returns one [`EndpointResult`] per vault.
pub struct Constellation {
    pub source: VaultSource,
    /// Builder closure invoked once per vault to produce a fresh
    /// [`DialOptions`]. Required because [`AuthTokenSource`] is not `Clone`.
    pub dial: Box<dyn Fn() -> DialOptions + Send + Sync>,
}

impl Constellation {
    /// Construct a `Constellation` backed by a registry phonebook.
    pub fn new(
        registry: RegistryClient,
        dial: impl Fn() -> DialOptions + Send + Sync + 'static,
    ) -> Self {
        Self {
            source: VaultSource::Registry(registry),
            dial: Box::new(dial),
        }
    }

    /// Construct a `Constellation` from a fixed endpoint list
    /// (`"host:port"` each), no registry involved.
    pub fn with_endpoints(
        endpoints: &[&str],
        dial: impl Fn() -> DialOptions + Send + Sync + 'static,
    ) -> Self {
        let vaults = endpoints
            .iter()
            .map(|e| VaultRegistration {
                id: (*e).to_string(),
                endpoint: (*e).to_string(),
                mrenclave: String::new(),
                mrsigner: String::new(),
                registered_at: String::new(),
                last_heartbeat: String::new(),
                status: "static".to_string(),
            })
            .collect();
        Self {
            source: VaultSource::Static(vaults),
            dial: Box::new(dial),
        }
    }

    fn list_vaults(&self) -> Result<Vec<VaultRegistration>> {
        match &self.source {
            VaultSource::Registry(reg) => reg.list_vaults(),
            VaultSource::Static(vaults) => Ok(vaults.clone()),
        }
    }

    fn for_each<F>(&self, mut f: F) -> Result<Vec<EndpointResult>>
    where
        F: FnMut(&Client) -> Result<EndpointPayload>,
    {
        let vaults = self.list_vaults()?;
        if vaults.is_empty() {
            return Err(Error::Registry("constellation has no vaults".into()));
        }
        let mut out = Vec::with_capacity(vaults.len());
        for v in vaults {
            let opts = (self.dial)();
            let res = match Client::dial(v.clone(), opts) {
                Ok(c) => f(&c),
                Err(e) => Err(e),
            };
            out.push(EndpointResult {
                vault: v,
                result: res,
            });
        }
        Ok(out)
    }

    /// Stage `profile` on every live vault.
    pub fn stage_pending_profile(
        &self,
        handle: &str,
        profile: &AttestationProfile,
    ) -> Result<Vec<EndpointResult>> {
        self.for_each(|c| {
            c.stage_pending_profile(handle, profile)
                .map(EndpointPayload::PendingId)
        })
    }

    /// Query every live vault for pending profiles on `handle`.
    pub fn list_pending_profiles(&self, handle: &str) -> Result<Vec<EndpointResult>> {
        self.for_each(|c| {
            c.list_pending_profiles(handle)
                .map(EndpointPayload::Pending)
        })
    }

    /// Promote `pending_id` on every live vault.
    pub fn promote_pending_profile(
        &self,
        handle: &str,
        pending_id: u32,
    ) -> Result<Vec<EndpointResult>> {
        self.for_each(|c| {
            c.promote_pending_profile(handle, pending_id)
                .map(EndpointPayload::PolicyVersion)
        })
    }

    /// Revoke `pending_id` on every live vault.
    pub fn revoke_pending_profile(
        &self,
        handle: &str,
        pending_id: u32,
    ) -> Result<Vec<EndpointResult>> {
        self.for_each(|c| {
            c.revoke_pending_profile(handle, pending_id)
                .map(|()| EndpointPayload::Empty)
        })
    }

    /// Shamir-split `secret` across all live vaults and create the key on
    /// each with its own share as material (one share per vault, k-of-n
    /// reconstruction), presenting the same grant to every vault. Intended
    /// to run inside the TEE (or CLI agent) that generated the secret: the
    /// whole secret never leaves the caller.
    ///
    /// A vault rejects a duplicate handle, so on partial failure re-drive
    /// only the vaults that did not ack with the SAME per-vault share
    /// (returned alongside the results, in vault order). The caller decides
    /// whether `threshold` acks are enough.
    pub fn create_key_shares(
        &self,
        handle: &str,
        secret: &[u8],
        threshold: usize,
        grant: &str,
    ) -> Result<(Vec<EndpointResult>, Vec<Vec<u8>>)> {
        let vaults = self.list_vaults()?;
        if vaults.is_empty() {
            return Err(Error::Registry("constellation has no vaults".into()));
        }
        let shares = crate::shamir::split(secret, threshold, vaults.len())
            .map_err(|e| Error::Codec(format!("shamir split: {e}")))?;
        let share_bytes: Vec<Vec<u8>> = shares.iter().map(|s| s.to_bytes()).collect();

        let mut out = Vec::with_capacity(vaults.len());
        for (v, share) in vaults.into_iter().zip(share_bytes.iter()) {
            let opts = (self.dial)();
            let res = match Client::dial(v.clone(), opts) {
                Ok(c) => c
                    .create_key(handle, share, grant)
                    .map(|_| EndpointPayload::Empty),
                Err(e) => Err(e),
            };
            out.push(EndpointResult {
                vault: v,
                result: res,
            });
        }
        Ok((out, share_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The option reaches the connection's options, and the default is
    /// production only.
    #[test]
    fn accept_development_fleet_reaches_the_connection() {
        assert!(
            !DialOptions::default()
                .connect_options()
                .accept_development_fleet
        );
        let opts = DialOptions {
            accept_development_fleet: true,
            ..Default::default()
        };
        assert!(opts.connect_options().accept_development_fleet);
    }

    /// A vault's quote is always verified: without a policy a dial is refused
    /// before it connects, and so is the connection a request opens.
    #[test]
    fn a_dial_without_a_policy_is_refused_before_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut c = offline_client(&[]);
        c.registration.endpoint = listener.local_addr().unwrap().to_string();

        let dialled = Client::dial(c.registration.clone(), DialOptions::default());
        let reconnected = c.send(b"{}").map(|_| ());
        for r in [dialled.map(|_| ()), reconnected] {
            match r {
                Err(Error::Config(m)) => assert!(m.contains("no vault_policy"), "{m}"),
                other => panic!("not refused for its missing policy: {other:?}"),
            }
        }
        let e = listener.accept().unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "it connected");
    }

    /// A refused test platform vault has its own error, any other failure
    /// the ordinary one.
    #[test]
    fn a_test_platform_vault_has_its_own_error() {
        let refused = std::io::Error::other(ratls_client::TestPlatform);
        let e = dial_error("ratls dial", "vault.example", 8443, &refused);
        assert!(matches!(e, Error::TestPlatform(_)), "{e}");
        let other = std::io::Error::other("connection reset");
        let e = dial_error("ratls dial", "vault.example", 8443, &other);
        assert!(matches!(e, Error::Transport(_)), "{e}");
    }

    /// A carried policy goes to the target byte for byte, as the source
    /// returned it: key order and number forms included.
    #[test]
    fn a_carried_policy_is_sent_byte_for_byte() {
        let body = br#"{"Policy":{"policy":{"z":1.0,"a":{"y":2,"b":[3, 1]},"version":1},"policy_version":4}}"#;
        let (policy, version) = raw_policy_answer(body).unwrap();
        assert_eq!(version, 4);
        let wanted = r#"{"z":1.0,"a":{"y":2,"b":[3, 1]},"version":1}"#;
        assert_eq!(policy.get(), wanted);
        let renewal = Renewal {
            policy: Some(policy),
            policy_version: version,
            ..Default::default()
        };
        let req = VaultRequest::CreateKey {
            handle: "h/v2",
            material_b64: "bQ".into(),
            grant: "g",
            binding: None,
            predecessor: None,
            policy: renewal.policy.as_deref(),
            policy_version: Some(renewal.policy_version),
            source_billing_id: None,
            key_check: None,
            carried_exportable: None,
            carried_key_type: None,
        };
        let wire = serde_json::to_string(&req).unwrap();
        assert!(wire.contains(&format!(r#""policy":{wanted},"#)), "{wire}");
        assert!(raw_policy_answer(br#"{"Error":"no such key"}"#).is_err());
        assert!(raw_policy_answer(br#"{"Policy":{"policy":[1],"policy_version":1}}"#).is_err());
    }

    /// The same value as the Go client's keyCheckWithSalt for this key and
    /// an all-zero salt (computed with the Go client, 2026-12-06).
    #[test]
    fn key_check_matches_the_go_client() {
        let k = KeyCheck::with_salt(b"0123456789abcdef0123456789abcdef", &[0u8; 16]).unwrap();
        assert_eq!(k.salt_b64, "AAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(
            k.digest_hex,
            "6cf67ebb6df03005c21a7e5804536e424273145a9ec81a9760af80b17545df36"
        );
        let fresh = KeyCheck::new(b"0123456789abcdef0123456789abcdef").unwrap();
        assert_ne!(fresh.salt_b64, k.salt_b64);
    }

    #[test]
    fn a_renewal_names_where_its_policy_comes_from() {
        assert!(Renewal::default().check().is_err());
        let in_place = Renewal {
            predecessor: Some("apps.example/k/v1".into()),
            ..Default::default()
        };
        assert!(in_place.check().is_ok());
        let carried = Renewal {
            policy: Some(
                serde_json::value::RawValue::from_string(r#"{"version":1}"#.into()).unwrap(),
            ),
            policy_version: 3,
            ..Default::default()
        };
        assert!(carried.check().is_err(), "no billing id");
        let carried = Renewal {
            source_billing_id: Some("b".into()),
            ..carried
        };
        assert!(carried.check().is_err(), "no shape");
        let carried = Renewal {
            carried_exportable: Some(true),
            carried_key_type: Some(KeyType::RawShare),
            ..carried
        };
        assert!(carried.check().is_ok());
    }

    /// The renewal fields go on the wire as the Go client sends them, and a
    /// plain creation sends none of them.
    #[test]
    fn renewal_request_shape() {
        let kc = KeyCheck {
            salt_b64: "s".into(),
            digest_hex: "d".into(),
        };
        let policy = serde_json::value::RawValue::from_string(r#"{"version":1}"#.into()).unwrap();
        let req = VaultRequest::CreateKey {
            handle: "h/v2",
            material_b64: "bQ".into(),
            grant: "g",
            binding: None,
            predecessor: None,
            policy: Some(&*policy),
            policy_version: Some(7),
            source_billing_id: Some("bill"),
            key_check: Some(&kc),
            carried_exportable: Some(true),
            carried_key_type: Some(KeyType::RawShare),
        };
        let v = serde_json::to_value(&req).unwrap();
        let c = &v["CreateKey"];
        assert_eq!(c["policy_version"], 7);
        assert_eq!(c["source_billing_id"], "bill");
        assert_eq!(c["key_check"]["digest_hex"], "d");
        assert_eq!(c["carried_exportable"], true);
        assert_eq!(c["carried_key_type"], "RawShare");
        assert!(c.get("predecessor").is_none());
        let plain = VaultRequest::CreateKey {
            handle: "h/v1",
            material_b64: "bQ".into(),
            grant: "g",
            binding: None,
            predecessor: None,
            policy: None,
            policy_version: None,
            source_billing_id: None,
            key_check: None,
            carried_exportable: None,
            carried_key_type: None,
        };
        let v = serde_json::to_value(&plain).unwrap();
        assert_eq!(v["CreateKey"].as_object().unwrap().len(), 3);
        let retire = VaultRequest::RetireKey {
            handle: "h/v1",
            successor: "h/v2",
            successor_members: &["a".to_string()],
        };
        assert_eq!(
            serde_json::to_string(&retire).unwrap(),
            r#"{"RetireKey":{"handle":"h/v1","successor":"h/v2","successor_members":["a"]}}"#
        );
    }

    fn offline_client(members: &[&str]) -> Client {
        Client {
            registration: VaultRegistration {
                id: "v".into(),
                endpoint: "127.0.0.1:1".into(),
                mrenclave: String::new(),
                mrsigner: String::new(),
                registered_at: String::new(),
                last_heartbeat: String::new(),
                status: String::new(),
            },
            opts: DialOptions {
                binding_members: members.iter().map(|m| m.to_string()).collect(),
                ..DialOptions::default()
            },
            conn: Mutex::new(None),
        }
    }

    // The same request the Go client sends (TestUpdatePolicyRawFromSendsReplacedPD):
    // the members sorted, the replaced digest, the policy as given.
    #[test]
    fn update_policy_from_names_members_and_the_replaced_policy() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let c = offline_client(&[&b, &a]);
        let pd = "c".repeat(64);
        let policy = serde_json::json!({"operations": []});
        let req = VaultRequest::UpdatePolicy {
            handle: "h",
            new_policy: &policy,
            binding: c.binding_request(&pd).unwrap(),
        };
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            format!(
                r#"{{"UpdatePolicy":{{"handle":"h","new_policy":{{"operations":[]}},"binding":{{"members":["{a}","{b}"],"replaced_pd":"{pd}"}}}}}}"#
            )
        );
    }

    // Approval-gated requests name the members, sorted, as the Go client does,
    // and leave the binding out when no member set is configured.
    #[test]
    fn approval_gated_requests_name_the_members() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let c = offline_client(&[&b, &a]);
        let with = |r: &VaultRequest<'_>| serde_json::to_string(r).unwrap();
        let m = format!(r#""binding":{{"members":["{a}","{b}"]}}"#);
        assert_eq!(
            with(&VaultRequest::DeleteKey {
                handle: "h",
                binding: c.members()
            }),
            format!(r#"{{"DeleteKey":{{"handle":"h",{m}}}}}"#)
        );
        assert_eq!(
            with(&VaultRequest::ExportKey {
                handle: "h",
                binding: c.members()
            }),
            format!(r#"{{"ExportKey":{{"handle":"h",{m}}}}}"#)
        );
        assert_eq!(
            with(&VaultRequest::PromotePendingProfile {
                handle: "h",
                pending_id: 3,
                binding: c.members()
            }),
            format!(r#"{{"PromotePendingProfile":{{"handle":"h","pending_id":3,{m}}}}}"#)
        );
        let none = offline_client(&[]);
        assert_eq!(
            with(&VaultRequest::DeleteKey {
                handle: "h",
                binding: none.members()
            }),
            r#"{"DeleteKey":{"handle":"h"}}"#
        );
    }

    #[test]
    fn update_policy_from_is_refused_before_sending() {
        let pd = "c".repeat(64);
        assert!(matches!(
            offline_client(&[]).binding_request(&pd),
            Err(Error::Config(_))
        ));
        let c = offline_client(&["m"]);
        for bad in ["", "C".repeat(64).as_str(), &"c".repeat(63)] {
            assert!(
                matches!(c.binding_request(bad), Err(Error::Config(_))),
                "{bad:?}"
            );
        }
        // No MRENCLAVE pinned: the identity is not even asked for.
        assert!(matches!(c.get_vault_identity(), Err(Error::Config(_))));
    }

    // A policy as a current vault returns it: a binding v2 step-up and an
    // explicit "approval".
    #[test]
    fn current_policy_parses() {
        let raw = r#"{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"s","required_roles":[]}},"managers":[],"auditors":[],"tees":[]},
            "operations":[{"ops":["PromoteProfile","UpdatePolicy","DeleteKey"],"principals":["Owner"],
            "requires":[{"OidcStepUp":{"required_amr":["webauthn"],"operation_bound":true,"fresh_for_seconds":300,"binding":2}}]}],
            "lifecycle":{"ttl_seconds":7776000},"approval":"none"}"#;
        let p: KeyPolicy = serde_json::from_str(raw).unwrap();
        assert_eq!(p.approval.as_deref(), Some("none"));
        let Condition::OidcStepUp {
            required_amr,
            operation_bound,
            fresh_for_seconds,
            binding,
        } = &p.operations[0].requires[0];
        assert_eq!(required_amr, &["webauthn".to_string()]);
        assert!(*operation_bound);
        assert_eq!((*fresh_for_seconds, *binding), (300, 2));
        let back = serde_json::to_value(&p).unwrap();
        assert_eq!(back["approval"], "none");
        assert_eq!(
            back["operations"][0]["requires"][0]["OidcStepUp"]["binding"],
            2
        );
    }

    // An older answer: no "approval", a v1 step-up with no "binding".
    #[test]
    fn older_policy_parses() {
        let raw = r#"{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"s","required_roles":[]}},"managers":[],"auditors":[],"tees":[]},
            "operations":[{"ops":["ExportKey"],"principals":["Owner"],"requires":[{"OidcStepUp":{"required_amr":["webauthn"]}}]}]}"#;
        let p: KeyPolicy = serde_json::from_str(raw).unwrap();
        assert!(p.approval.is_none());
        let Condition::OidcStepUp {
            operation_bound,
            fresh_for_seconds,
            binding,
            ..
        } = &p.operations[0].requires[0];
        assert_eq!(
            (*operation_bound, *fresh_for_seconds, *binding),
            (false, 0, 0)
        );
        let back = serde_json::to_string(&p).unwrap();
        assert!(!back.contains("approval") && !back.contains("binding"));
    }

    // The vault writes null for a key without a public part.
    #[test]
    fn key_info_without_a_public_key_parses() {
        let info = |public_key: &str| {
            let raw = format!(
                r#"{{"KeyInfo":{{"handle":"h","key_type":"RawShare","exportable":true,"created_at":1,"expires_at":2,"policy_version":3{public_key}}}}}"#
            );
            match serde_json::from_str(&raw).unwrap() {
                VaultResponse::KeyInfo(i) => i.public_key,
                other => panic!("{other:?}"),
            }
        };
        assert!(info(r#","public_key":null"#).is_empty());
        assert!(info("").is_empty());
        assert_eq!(info(r#","public_key":[4,5]"#), [4, 5]);
    }

    // No TCB check, the floor alone, and the floor plus a status are three
    // different policies: each keeps its form.
    #[test]
    fn tcb_statuses_keep_their_three_forms() {
        for form in ["null", "[]", r#"["ConfigurationNeeded"]"#] {
            let raw = format!(
                r#"{{"name":"n","measurements":[{{"Tdx":{{"mrtd":"a","rtmr1":"b","rtmr2":"c"}}}}],"attestation_servers":[],"acceptable_tcb_statuses":{form}}}"#
            );
            let p: AttestationProfile = serde_json::from_str(&raw).unwrap();
            assert_eq!(serde_json::to_string(&p).unwrap(), raw);
        }
    }

    #[test]
    fn threshold_key_type_parses() {
        let e: KeyListEntry =
            serde_json::from_str(r#"{"handle":"h","key_type":"FrostEd25519","expires_at":1}"#)
                .unwrap();
        assert_eq!(e.key_type, KeyType::FrostEd25519);
    }
}

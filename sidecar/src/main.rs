//! IBTC FROST sidecar: FROST(Ed25519, SHA-512) operations only.
//!
//! Security invariants (SPEC 「实现要求」):
//! - Round-1 nonces are generated on demand from the OS RNG, kept only in process memory,
//!   used at most once (removed on the first round2 attempt) and expire after 60 s. They
//!   are never written to disk or logged.
//! - round2 refuses to sign unless the SigningPackage message equals the caller-supplied
//!   expected message byte-for-byte.
//! - Only the library's round1/round2/aggregate/refresh/repair APIs are used.
//! - The HTTP server binds 127.0.0.1 only.
//!
//! Credential lifecycle (identity Y never changes):
//! - `prove`:   Ed25519 signature with this party's share under its public verifying
//!              share. The share itself is the party's channel credential, so refreshing
//!              shares rotates every channel credential too.
//! - `refresh`: proactive share refresh (zero-sharing); old shares become useless.
//! - `repair`:  repairable threshold scheme; two helpers rebuild a lost share for a fresh,
//!              unprovisioned instance.
//! The same operations are exposed over HTTP (A, G) and as an offline CLI (R, which is
//! never loaded by a running service).
//!
//! Pairwise identities: round2, aggregate, prove and pubkey accept an optional
//! `tweak_hex` / `tweak_slope_hex` (scalars t, a). Share i is shifted by g(i) = t + a·i, so
//! the quorum signs under Y + t·B (g(0) = t) without any new keygen; verifying share i is
//! shifted by g(i)·B. Refreshing or repairing the base shares
//! therefore refreshes/repairs every derived identity at once.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand, ValueEnum};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use frost_ed25519 as frost;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

const NONCE_TTL: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 1024;

#[derive(Parser)]
#[command(name = "sidecar", about = "IBTC FROST(Ed25519, SHA-512) sidecar")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum, Debug)]
enum Role {
    /// A's sidecar: may build signing packages and aggregate.
    Agent,
    /// G's sidecar: round1/round2, and deals share refreshes.
    Guard,
    /// R: offline recovery share (CLI only).
    Recovery,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Agent => "A",
            Role::Guard => "G",
            Role::Recovery => "R",
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Trusted-dealer key generation (2-of-3: A, G, R).
    Keygen {
        #[arg(long, default_value_t = 2)]
        min: u16,
        #[arg(long, default_value_t = 3)]
        max: u16,
        #[arg(long)]
        out: PathBuf,
        /// Overwrite existing key files.
        #[arg(long)]
        force: bool,
    },
    /// Serve the sidecar HTTP API on 127.0.0.1. A missing --key file starts the sidecar
    /// unprovisioned (it can then only receive a repaired share).
    Serve {
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        port: u16,
    },
    /// Run one share operation offline (used for R). Request JSON on stdin, response on stdout.
    Offline {
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        /// pubkey | prove | refresh-apply | repair-part1 | repair-part2
        #[arg(long)]
        op: String,
    },
}

/// Participant names used on the wire; mapped to FROST identifiers 1, 2, 3.
const PARTICIPANTS: [(&str, u16); 3] = [("A", 1), ("G", 2), ("R", 3)];

fn ident(name: &str) -> Result<frost::Identifier, ApiError> {
    PARTICIPANTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, i)| frost::Identifier::try_from(*i).expect("nonzero id"))
        .ok_or_else(|| ApiError::bad("unknown_participant"))
}

fn ident_name(id: &frost::Identifier) -> &'static str {
    for (n, i) in PARTICIPANTS {
        if frost::Identifier::try_from(i).expect("nonzero id") == *id {
            return n;
        }
    }
    "?"
}

fn all_ids() -> Vec<frost::Identifier> {
    PARTICIPANTS.iter().map(|(_, i)| frost::Identifier::try_from(*i).unwrap()).collect()
}

// ---------------------------------------------------------------- files

/// Atomically write a secret file (0600) via a temp file + rename.
fn write_secret(path: &Path, contents: &str, overwrite: bool) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    if !overwrite && path.exists() {
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "exists"));
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<String, ApiError> {
    serde_json::to_string_pretty(v).map_err(|_| ApiError::bad("ser"))
}

fn keygen(min: u16, max: u16, out: &Path, force: bool) -> Result<(), String> {
    if (min, max) != (2, 3) {
        return Err("IBTC uses a fixed 2-of-3 (A, G, R) threshold".into());
    }
    let ids = all_ids();
    // The group secret exists only inside generate_with_dealer and is zeroized when it
    // returns: "生成后删除主密钥".
    let (shares, pubkeys) = frost::keys::generate_with_dealer(
        max,
        min,
        frost::keys::IdentifierList::Custom(&ids),
        OsRng,
    )
    .map_err(|e| format!("keygen failed: {e}"))?;

    let dir = |name: &str| match name {
        "A" => out.join("agent"),
        "G" => out.join("guard"),
        _ => out.join("offline"),
    };
    let pk = serde_json::to_string_pretty(&pubkeys).map_err(|e| e.to_string())?;
    for (id, share) in shares {
        let kp = frost::keys::KeyPackage::try_from(share).map_err(|e| e.to_string())?;
        let s = serde_json::to_string_pretty(&kp).map_err(|e| e.to_string())?;
        let name = ident_name(&id);
        let d = dir(name);
        let kfile = if name == "R" { "key_package_R.json" } else { "key_package.json" };
        for (p, c) in [(d.join(kfile), &s), (d.join("pubkey_package.json"), &pk)] {
            write_secret(&p, c, force).map_err(|e| format!("{}: {e}", p.display()))?;
        }
    }
    let p = out.join("pubkey_package.json");
    write_secret(&p, &pk, force).map_err(|e| format!("{}: {e}", p.display()))?;
    let y = hex::encode(pubkeys.verifying_key().serialize().map_err(|e| e.to_string())?);
    println!("group verifying key Y = {y}");
    Ok(())
}

// ---------------------------------------------------------------- core

/// KeyPackage whose verifying share is derived from its signing share (V_i = s_i·B).
fn rebuild(kp: &frost::keys::KeyPackage) -> frost::keys::KeyPackage {
    let vs: frost::keys::VerifyingShare = (*kp.signing_share()).into();
    frost::keys::KeyPackage::new(
        *kp.identifier(),
        *kp.signing_share(),
        vs,
        *kp.verifying_key(),
        *kp.min_signers(),
    )
}

/// A pairwise rerandomization: the random line g(z) = t + a·z. Party i's share moves by
/// g(i), so the shares still interpolate (at 0) to x + t and the group key becomes Y + t·B.
/// A per-party offset is what keeps derived identities unlinkable *with* published
/// verifying shares: with one common offset, V_i' - Y' = V_i - Y would be identical for
/// every identity of the same user.
#[derive(Clone, Copy)]
struct Tweak {
    t: Scalar,
    a: Scalar,
}

impl Tweak {
    fn at(&self, id: &frost::Identifier) -> Scalar {
        let n = PARTICIPANTS.iter().find(|(n, _)| *n == ident_name(id)).map(|(_, i)| *i).unwrap_or(0);
        self.t + self.a * Scalar::from(n as u64)
    }
}

fn scalar_field(req: &Value, k: &str) -> Result<Option<Scalar>, ApiError> {
    match req.get(k).and_then(|v| v.as_str()) {
        None => Ok(None),
        Some(h) => {
            let b: [u8; 32] = hex::decode(h)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or(ApiError::bad("bad_tweak"))?;
            Option::<Scalar>::from(Scalar::from_canonical_bytes(b))
                .map(Some)
                .ok_or(ApiError::bad("bad_tweak"))
        }
    }
}

fn tweak_of(req: &Value) -> Result<Option<Tweak>, ApiError> {
    match scalar_field(req, "tweak_hex")? {
        None => Ok(None),
        Some(t) if t == Scalar::ZERO => Err(ApiError::bad("bad_tweak")),
        Some(t) => Ok(Some(Tweak { t, a: scalar_field(req, "tweak_slope_hex")?.unwrap_or(Scalar::ZERO) })),
    }
}

fn shift_point(p: &[u8], by: &Scalar) -> Result<Vec<u8>, ApiError> {
    let a: [u8; 32] = p.try_into().map_err(|_| ApiError::bad("ser"))?;
    let pt = CompressedEdwardsY(a).decompress().ok_or(ApiError::bad("ser"))?;
    Ok((pt + by * ED25519_BASEPOINT_TABLE).compress().as_bytes().to_vec())
}

/// Public key package of the derived identity: Y + t·B, V_j + g(j)·B.
fn tweak_pubkeys(pk: &frost::keys::PublicKeyPackage, tw: &Tweak) -> Result<frost::keys::PublicKeyPackage, ApiError> {
    let ser = |_| ApiError::bad("ser");
    let mut shares = BTreeMap::new();
    for (id, vs) in pk.verifying_shares() {
        let b = shift_point(&vs.serialize().map_err(ser)?, &tw.at(id))?;
        shares.insert(*id, frost::keys::VerifyingShare::deserialize(&b).map_err(ser)?);
    }
    let y = shift_point(&pk.verifying_key().serialize().map_err(ser)?, &tw.t)?;
    Ok(frost::keys::PublicKeyPackage::new(
        shares,
        frost::VerifyingKey::deserialize(&y).map_err(ser)?,
        pk.min_signers(),
    ))
}

/// This party's key package for the derived identity: s_i + g(i), V_i + g(i)·B, Y + t·B.
fn tweak_key(kp: &frost::keys::KeyPackage, tw: &Tweak) -> Result<frost::keys::KeyPackage, ApiError> {
    let ser = |_| ApiError::bad("ser");
    let off = tw.at(kp.identifier());
    let s_bytes: [u8; 32] = kp.signing_share().serialize().try_into().map_err(|_| ApiError::bad("ser"))?;
    let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)).ok_or(ApiError::bad("bad_share"))?;
    let share = frost::keys::SigningShare::deserialize((s + off).as_bytes()).map_err(ser)?;
    let vs = frost::keys::VerifyingShare::deserialize(
        &shift_point(&kp.verifying_share().serialize().map_err(ser)?, &off)?).map_err(ser)?;
    let y = frost::VerifyingKey::deserialize(
        &shift_point(&kp.verifying_key().serialize().map_err(ser)?, &tw.t)?).map_err(ser)?;
    Ok(frost::keys::KeyPackage::new(*kp.identifier(), share, vs, y, *kp.min_signers()))
}

struct Session {
    nonces: frost::round1::SigningNonces,
    commitments: frost::round1::SigningCommitments,
    created: Instant,
}

struct Core {
    role: Role,
    key_path: PathBuf,
    pubkey_path: PathBuf,
    key: Option<frost::keys::KeyPackage>,
    pubkeys: frost::keys::PublicKeyPackage,
    sessions: HashMap<String, Session>,
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl ApiError {
    fn bad(code: &'static str) -> Self {
        ApiError(StatusCode::BAD_REQUEST, code)
    }
    fn forbidden(code: &'static str) -> Self {
        ApiError(StatusCode::FORBIDDEN, code)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

type R = Result<Value, ApiError>;

fn b64(s: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(s).map_err(|_| ApiError::bad("bad_base64"))
}

fn from_value<T: DeserializeOwned>(v: Value, code: &'static str) -> Result<T, ApiError> {
    serde_json::from_value(v).map_err(|_| ApiError::bad(code))
}

fn field(v: &Value, k: &str) -> Value {
    v.get(k).cloned().unwrap_or(Value::Null)
}

fn purge_expired(map: &mut HashMap<String, Session>) {
    map.retain(|_, s| s.created.elapsed() < NONCE_TTL);
}

impl Core {
    fn load(role: Role, key_path: &Path, pubkey_path: &Path) -> Result<Self, String> {
        let pubkeys: frost::keys::PublicKeyPackage = serde_json::from_str(
            &fs::read_to_string(pubkey_path)
                .map_err(|e| format!("{}: {e}", pubkey_path.display()))?,
        )
        .map_err(|e| format!("bad pubkey package: {e}"))?;
        let key = if key_path.exists() {
            let kp: frost::keys::KeyPackage = serde_json::from_str(
                &fs::read_to_string(key_path).map_err(|e| format!("{}: {e}", key_path.display()))?,
            )
            .map_err(|e| format!("bad key package: {e}"))?;
            if kp.verifying_key() != pubkeys.verifying_key() {
                return Err("key package does not match pubkey package".into());
            }
            if ident_name(kp.identifier()) != role.name() {
                return Err(format!("role requires the {} key package", role.name()));
            }
            Some(kp)
        } else {
            None
        };
        Ok(Core {
            role,
            key_path: key_path.to_path_buf(),
            pubkey_path: pubkey_path.to_path_buf(),
            key,
            pubkeys,
            sessions: HashMap::new(),
        })
    }

    fn key(&self) -> Result<&frost::keys::KeyPackage, ApiError> {
        self.key.as_ref().ok_or(ApiError(StatusCode::CONFLICT, "unprovisioned"))
    }

    /// Key package for the requested identity (base, or derived by `tweak_hex`).
    fn key_for(&self, req: &Value) -> Result<frost::keys::KeyPackage, ApiError> {
        let kp = self.key()?;
        match tweak_of(req)? {
            None => Ok(kp.clone()),
            Some(t) => tweak_key(kp, &t),
        }
    }

    fn pubkeys_for(&self, req: &Value) -> Result<frost::keys::PublicKeyPackage, ApiError> {
        match tweak_of(req)? {
            None => Ok(self.pubkeys.clone()),
            Some(t) => tweak_pubkeys(&self.pubkeys, &t),
        }
    }

    fn require(&self, role: Role) -> Result<(), ApiError> {
        if self.role != role {
            return Err(ApiError::forbidden("not_permitted_for_role"));
        }
        Ok(())
    }

    fn persist(&self) -> Result<(), ApiError> {
        let io = |_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "persist_failed");
        write_secret(&self.key_path, &to_json(self.key()?)?, true).map_err(io)?;
        write_secret(&self.pubkey_path, &to_json(&self.pubkeys)?, true).map_err(io)
    }

    // ------------------------------------------------------------ public info

    fn pubkey(&self) -> R {
        self.pubkey_of(&Value::Null)
    }

    fn pubkey_of(&self, req: &Value) -> R {
        let pubkeys = self.pubkeys_for(req)?;
        let y = pubkeys.verifying_key().serialize().map_err(|_| ApiError::bad("ser"))?;
        let mut shares = serde_json::Map::new();
        for (id, vs) in pubkeys.verifying_shares() {
            let b = vs.serialize().map_err(|_| ApiError::bad("ser"))?;
            shares.insert(ident_name(id).into(), Value::String(hex::encode(b)));
        }
        Ok(json!({
            "verifying_key_hex": hex::encode(y),
            "verifying_shares": shares,
            "role": self.role.name(),
            "provisioned": self.key.is_some(),
        }))
    }

    // ------------------------------------------------------------ signing

    fn round1(&mut self) -> R {
        let (nonces, commitments) = frost::round1::commit(self.key()?.signing_share(), &mut OsRng);
        let mut sid = [0u8; 16];
        OsRng.fill_bytes(&mut sid);
        let sid = hex::encode(sid);
        let cj = serde_json::to_value(commitments).map_err(|_| ApiError::bad("ser"))?;
        purge_expired(&mut self.sessions);
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_sessions"));
        }
        self.sessions.insert(sid.clone(), Session { nonces, commitments, created: Instant::now() });
        Ok(json!({ "session_id": sid, "commitments": cj }))
    }

    fn signing_package(&self, req: Value) -> R {
        self.require(Role::Agent)?;
        let comms: BTreeMap<String, Value> = from_value(field(&req, "commitments"), "bad_commitments")?;
        let mut commitments = BTreeMap::new();
        for (name, c) in comms {
            commitments.insert(ident(&name)?, from_value(c, "bad_commitments")?);
        }
        if commitments.len() < *self.pubkeys.min_signers().as_ref().unwrap_or(&2) as usize {
            return Err(ApiError::bad("not_enough_signers"));
        }
        let msg = b64(field(&req, "message_b64").as_str().unwrap_or(""))?;
        Ok(json!({ "signing_package": frost::SigningPackage::new(commitments, &msg) }))
    }

    fn round2(&mut self, req: Value) -> R {
        // Take the nonces out first: a session can be attempted exactly once, whether or
        // not the attempt succeeds.
        purge_expired(&mut self.sessions);
        let sid = field(&req, "session_id");
        let session = self
            .sessions
            .remove(sid.as_str().unwrap_or(""))
            .ok_or(ApiError(StatusCode::NOT_FOUND, "unknown_or_used_session"))?;
        let key = &self.key_for(&req)?;
        let pkg: frost::SigningPackage = from_value(field(&req, "signing_package"), "bad_signing_package")?;
        let expected = b64(field(&req, "expected_message_b64").as_str().unwrap_or(""))?;
        if pkg.message().as_slice() != expected.as_slice() {
            return Err(ApiError::forbidden("message_mismatch"));
        }
        if pkg.signing_commitment(key.identifier()) != Some(session.commitments) {
            return Err(ApiError::forbidden("commitment_mismatch"));
        }
        if pkg.signing_commitments().len() < *key.min_signers() as usize {
            return Err(ApiError::bad("not_enough_signers"));
        }
        let share = frost::round2::sign(&pkg, &session.nonces, key)
            .map_err(|_| ApiError::forbidden("sign_failed"))?;
        Ok(json!({ "signature_share": share }))
    }

    fn aggregate(&self, req: Value) -> R {
        self.require(Role::Agent)?;
        let pkg: frost::SigningPackage = from_value(field(&req, "signing_package"), "bad_signing_package")?;
        let raw: BTreeMap<String, Value> = from_value(field(&req, "shares"), "bad_share")?;
        let mut shares = BTreeMap::new();
        for (name, s) in raw {
            shares.insert(ident(&name)?, from_value(s, "bad_share")?);
        }
        if shares.len() < *self.key()?.min_signers() as usize {
            return Err(ApiError::bad("not_enough_signers"));
        }
        let pubkeys = self.pubkeys_for(&req)?;
        let sig = frost::aggregate(&pkg, &shares, &pubkeys)
            .map_err(|_| ApiError::forbidden("aggregate_failed"))?;
        // Self-verify with Y (or the derived identity) before releasing.
        pubkeys
            .verifying_key()
            .verify(pkg.message(), &sig)
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "self_verify_failed"))?;
        let bytes = sig.serialize().map_err(|_| ApiError::bad("ser"))?;
        Ok(json!({ "signature_b64": B64.encode(bytes) }))
    }

    // ------------------------------------------------------------ share-bound proofs

    /// Standard Ed25519 signature with the signing share s_i under the public verifying
    /// share V_i = s_i·B. Verifiable with any Ed25519 library against V_i.
    fn prove(&self, req: Value) -> R {
        let msg = b64(field(&req, "message_b64").as_str().unwrap_or(""))?;
        let key = &self.key_for(&req)?;
        let s_bytes: [u8; 32] = key
            .signing_share()
            .serialize()
            .try_into()
            .map_err(|_| ApiError::bad("ser"))?;
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes))
            .ok_or(ApiError::bad("bad_share"))?;
        let a: [u8; 32] = key
            .verifying_share()
            .serialize()
            .map_err(|_| ApiError::bad("ser"))?
            .try_into()
            .map_err(|_| ApiError::bad("ser"))?;
        let mut wide = [0u8; 64];
        OsRng.fill_bytes(&mut wide);
        let r = Scalar::from_bytes_mod_order_wide(&wide);
        let big_r = (&r * ED25519_BASEPOINT_TABLE).compress();
        let h: [u8; 64] = Sha512::new()
            .chain_update(big_r.as_bytes())
            .chain_update(a)
            .chain_update(&msg)
            .finalize()
            .into();
        let k = Scalar::from_bytes_mod_order_wide(&h);
        let z = r + k * s;
        let mut sig = Vec::with_capacity(64);
        sig.extend_from_slice(big_r.as_bytes());
        sig.extend_from_slice(z.as_bytes());
        debug_assert!(CompressedEdwardsY(a).decompress().is_some());
        Ok(json!({ "signature_b64": B64.encode(sig), "verifying_share_hex": hex::encode(a) }))
    }

    // ------------------------------------------------------------ refresh

    /// Deal zero-shares for a proactive refresh of A, G and R. The dealer needs only the
    /// public key package; Y is unchanged by construction (constant term 0).
    fn refresh_deal(&self) -> R {
        self.require(Role::Guard)?;
        let ids = all_ids();
        let (zero, new_pkg) =
            frost::keys::refresh::compute_refreshing_shares(self.pubkeys.clone(), &ids, &mut OsRng)
                .map_err(|_| ApiError::bad("refresh_deal_failed"))?;
        if new_pkg.verifying_key() != self.pubkeys.verifying_key() {
            return Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, "group_key_changed"));
        }
        let mut out = serde_json::Map::new();
        for (id, z) in ids.iter().zip(zero) {
            out.insert(ident_name(id).into(), serde_json::to_value(z).map_err(|_| ApiError::bad("ser"))?);
        }
        Ok(json!({ "zero_shares": out, "pubkey_package": new_pkg }))
    }

    fn refresh_apply(&mut self, req: Value) -> R {
        let zero: frost::keys::SecretShare = from_value(field(&req, "zero_share"), "bad_zero_share")?;
        let new_pkg: frost::keys::PublicKeyPackage =
            from_value(field(&req, "pubkey_package"), "bad_pubkey_package")?;
        if new_pkg.verifying_key() != self.pubkeys.verifying_key() {
            return Err(ApiError::forbidden("group_key_changed"));
        }
        let refreshed = frost::keys::refresh::refresh_share(zero, self.key()?)
            .map_err(|_| ApiError::forbidden("refresh_failed"))?;
        // frost-core 3.0.0's refresh_share updates the signing share but leaves the
        // KeyPackage's verifying_share at its pre-refresh value; recompute it.
        let new_kp = rebuild(&refreshed);
        if new_kp.verifying_key() != self.pubkeys.verifying_key()
            || new_pkg.verifying_shares().get(new_kp.identifier()) != Some(new_kp.verifying_share())
        {
            return Err(ApiError::forbidden("refresh_inconsistent"));
        }
        self.key = Some(new_kp);
        self.pubkeys = new_pkg;
        self.sessions.clear(); // no nonce outlives the share it was made for
        self.persist()?;
        self.pubkey()
    }

    // ------------------------------------------------------------ repair (RTS)

    fn repair_part1(&self, req: Value) -> R {
        let helpers: Vec<String> = from_value(field(&req, "helpers"), "bad_helpers")?;
        let helper_ids = helpers.iter().map(|h| ident(h)).collect::<Result<Vec<_>, _>>()?;
        let participant = ident(field(&req, "participant").as_str().unwrap_or(""))?;
        let key = self.key()?;
        if !helper_ids.contains(key.identifier()) || helper_ids.contains(&participant) {
            return Err(ApiError::bad("bad_helpers"));
        }
        let deltas = frost::keys::repairable::repair_share_part1::<frost::Ed25519Sha512, _>(
            &helper_ids, key, &mut OsRng, participant,
        )
        .map_err(|_| ApiError::bad("repair_failed"))?;
        let mut out = serde_json::Map::new();
        for (id, d) in deltas {
            out.insert(ident_name(&id).into(), serde_json::to_value(d).map_err(|_| ApiError::bad("ser"))?);
        }
        Ok(json!({ "deltas": out }))
    }

    fn repair_part2(&self, req: Value) -> R {
        self.key()?; // only a provisioned helper may combine deltas
        let deltas: Vec<frost::keys::repairable::Delta> = from_value(field(&req, "deltas"), "bad_deltas")?;
        let sigma = frost::keys::repairable::repair_share_part2(&deltas);
        Ok(json!({ "sigma": sigma }))
    }

    fn repair_part3(&mut self, req: Value) -> R {
        if self.key.is_some() {
            return Err(ApiError(StatusCode::CONFLICT, "already_provisioned"));
        }
        let sigmas: Vec<frost::keys::repairable::Sigma> = from_value(field(&req, "sigmas"), "bad_sigmas")?;
        let id = ident(self.role.name())?;
        let kp = rebuild(
            &frost::keys::repairable::repair_share_part3(&sigmas, id, &self.pubkeys)
                .map_err(|_| ApiError::forbidden("repair_failed"))?,
        );
        // The repaired share must match the public verifying share on record.
        if self.pubkeys.verifying_shares().get(&id) != Some(kp.verifying_share()) {
            return Err(ApiError::forbidden("repair_inconsistent"));
        }
        self.key = Some(kp);
        self.persist()?;
        self.pubkey()
    }

    fn dispatch(&mut self, op: &str, req: Value) -> R {
        match op {
            "pubkey" => self.pubkey_of(&req),
            "round1" => self.round1(),
            "signing_package" => self.signing_package(req),
            "round2" => self.round2(req),
            "aggregate" => self.aggregate(req),
            "prove" => self.prove(req),
            "refresh-deal" => self.refresh_deal(),
            "refresh-apply" => self.refresh_apply(req),
            "repair-part1" => self.repair_part1(req),
            "repair-part2" => self.repair_part2(req),
            "repair-part3" => self.repair_part3(req),
            _ => Err(ApiError::bad("unknown_op")),
        }
    }
}

// ---------------------------------------------------------------- server

type Shared = Arc<Mutex<Core>>;

fn op_handler(op: &'static str) -> impl Fn(State<Shared>, Option<Json<Value>>) -> std::future::Ready<Result<Json<Value>, ApiError>> + Clone {
    move |State(st): State<Shared>, body: Option<Json<Value>>| {
        let req = body.map(|Json(v)| v).unwrap_or(Value::Null);
        let res = st.lock().unwrap().dispatch(op, req).map(Json);
        std::future::ready(res)
    }
}

async fn serve(role: Role, key: &Path, pubkey_path: &Path, port: u16) -> Result<(), String> {
    if role == Role::Recovery {
        return Err("R is offline: use `sidecar offline`".into());
    }
    let core = Core::load(role, key, pubkey_path)?;
    let provisioned = core.key.is_some();
    let state: Shared = Arc::new(Mutex::new(core));

    // Background sweep so expired nonces do not linger in memory.
    let sweeper = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            purge_expired(&mut sweeper.lock().unwrap().sessions);
        }
    });

    let app = Router::new()
        .route("/pubkey", get(op_handler("pubkey")).post(op_handler("pubkey")))
        .route("/round1", post(op_handler("round1")))
        .route("/signing_package", post(op_handler("signing_package")))
        .route("/round2", post(op_handler("round2")))
        .route("/aggregate", post(op_handler("aggregate")))
        .route("/prove", post(op_handler("prove")))
        .route("/refresh/deal", post(op_handler("refresh-deal")))
        .route("/refresh/apply", post(op_handler("refresh-apply")))
        .route("/repair/part1", post(op_handler("repair-part1")))
        .route("/repair/part2", post(op_handler("repair-part2")))
        .route("/repair/part3", post(op_handler("repair-part3")))
        .with_state(state);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
    // Only non-secret info goes to logs.
    eprintln!(
        "sidecar[{}] listening on {addr}{}",
        role.name(),
        if provisioned { "" } else { " (unprovisioned)" }
    );
    axum::serve(listener, app).await.map_err(|e| e.to_string())
}

fn offline(role: Role, key: &Path, pubkey: &Path, op: &str) -> Result<(), String> {
    const ALLOWED: [&str; 5] = ["pubkey", "prove", "refresh-apply", "repair-part1", "repair-part2"];
    if !ALLOWED.contains(&op) {
        return Err(format!("op {op} not available offline"));
    }
    let mut core = Core::load(role, key, pubkey)?;
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())?;
    let req: Value = if input.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&input).map_err(|e| format!("bad input: {e}"))?
    };
    let out = core.dispatch(op, req).map_err(|e| e.1.to_string())?;
    println!("{out}");
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::Keygen { min, max, out, force } => keygen(min, max, &out, force),
        Cmd::Serve { role, key, pubkey, port } => serve(role, &key, &pubkey, port).await,
        Cmd::Offline { role, key, pubkey, op } => offline(role, &key, &pubkey, &op),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dealer() -> (Vec<frost::keys::KeyPackage>, frost::keys::PublicKeyPackage) {
        let ids = all_ids();
        let (shares, pk) =
            frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Custom(&ids), OsRng)
                .unwrap();
        (shares.into_values().map(|s| s.try_into().unwrap()).collect(), pk)
    }

    fn sign(kps: &[&frost::keys::KeyPackage], pk: &frost::keys::PublicKeyPackage, msg: &[u8])
        -> Result<frost::Signature, frost::Error> {
        let mut nonces = BTreeMap::new();
        let mut comms = BTreeMap::new();
        for kp in kps {
            let (n, c) = frost::round1::commit(kp.signing_share(), &mut OsRng);
            nonces.insert(*kp.identifier(), n);
            comms.insert(*kp.identifier(), c);
        }
        let pkg = frost::SigningPackage::new(comms, msg);
        let mut shares = BTreeMap::new();
        for kp in kps {
            shares.insert(*kp.identifier(), frost::round2::sign(&pkg, &nonces[kp.identifier()], kp)?);
        }
        frost::aggregate(&pkg, &shares, pk)
    }

    #[test]
    fn any_two_of_three_sign_under_same_y() {
        let (kps, pk) = dealer();
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let sig = sign(&[&kps[i], &kps[j]], &pk, b"m").unwrap();
            pk.verifying_key().verify(b"m", &sig).unwrap();
        }
    }

    #[test]
    fn one_share_cannot_sign() {
        let (kps, pk) = dealer();
        assert!(sign(&[&kps[0]], &pk, b"m").is_err());
    }

    #[test]
    fn refresh_keeps_y_and_kills_old_shares() {
        let (kps, pk) = dealer();
        let (zero, pk2) =
            frost::keys::refresh::compute_refreshing_shares(pk.clone(), &all_ids(), &mut OsRng).unwrap();
        assert_eq!(pk2.verifying_key(), pk.verifying_key());
        let new: Vec<_> = zero
            .into_iter()
            .zip(&kps)
            .map(|(z, kp)| frost::keys::refresh::refresh_share(z, kp).unwrap())
            .collect();
        // Library quirk: refresh_share leaves verifying_share stale; rebuild() fixes it.
        assert_ne!(new[0].verifying_share(), pk2.verifying_shares().get(new[0].identifier()).unwrap());
        let fixed = rebuild(&new[0]);
        assert_eq!(fixed.verifying_share(), pk2.verifying_shares().get(new[0].identifier()).unwrap());
        let sig = sign(&[&new[0], &new[1]], &pk2, b"m").unwrap();
        pk.verifying_key().verify(b"m", &sig).unwrap(); // verifiers see the same Y
        // An old (stolen) A share combined with the new G share does not work.
        assert!(sign(&[&kps[0], &new[1]], &pk2, b"m").is_err());
    }

    #[test]
    fn repair_rebuilds_lost_share() {
        let (kps, pk) = dealer();
        let helpers = [ident("G").unwrap(), ident("R").unwrap()];
        let a = ident("A").unwrap();
        let d_g = frost::keys::repairable::repair_share_part1::<frost::Ed25519Sha512, _>(&helpers, &kps[1], &mut OsRng, a).unwrap();
        let d_r = frost::keys::repairable::repair_share_part1::<frost::Ed25519Sha512, _>(&helpers, &kps[2], &mut OsRng, a).unwrap();
        let s_g = frost::keys::repairable::repair_share_part2(&[d_g[&helpers[0]], d_r[&helpers[0]]]);
        let s_r = frost::keys::repairable::repair_share_part2(&[d_g[&helpers[1]], d_r[&helpers[1]]]);
        let kp = frost::keys::repairable::repair_share_part3(&[s_g, s_r], a, &pk).unwrap();
        assert_eq!(kp.signing_share(), kps[0].signing_share());
    }

    #[test]
    fn tweaked_shares_sign_under_derived_identity() {
        let (kps, pk) = dealer();
        let rnd = || {
            let mut w = [0u8; 64];
            OsRng.fill_bytes(&mut w);
            Scalar::from_bytes_mod_order_wide(&w)
        };
        let tw = Tweak { t: rnd(), a: rnd() };
        let pk_t = tweak_pubkeys(&pk, &tw).unwrap();
        let a = tweak_key(&kps[0], &tw).unwrap();
        let g = tweak_key(&kps[1], &tw).unwrap();
        let r = tweak_key(&kps[2], &tw).unwrap();
        for pair in [[&a, &g], [&a, &r], [&g, &r]] {
            let sig = sign(&pair, &pk_t, b"m").unwrap();
            pk_t.verifying_key().verify(b"m", &sig).unwrap();
            assert!(pk.verifying_key().verify(b"m", &sig).is_err());
        }
        // Y_t = Y + t*B
        let y = CompressedEdwardsY(pk.verifying_key().serialize().unwrap().try_into().unwrap())
            .decompress().unwrap();
        let y_t = (y + &tw.t * ED25519_BASEPOINT_TABLE).compress();
        assert_eq!(pk_t.verifying_key().serialize().unwrap(), y_t.as_bytes().to_vec());
        // mixing a base share with a tweaked one fails
        assert!(sign(&[&kps[0], &g], &pk_t, b"m").is_err());
        // derived verifying shares match derived signing shares
        assert_eq!(a.verifying_share(), pk_t.verifying_shares().get(a.identifier()).unwrap());
    }

    #[test]
    fn participant_mapping() {
        assert_eq!(ident_name(&ident("G").ok().unwrap()), "G");
        assert!(ident("X").is_err());
    }
}

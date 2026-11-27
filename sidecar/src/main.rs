//! IBTC FROST sidecar: FROST(Ed25519, SHA-512) operations only.
//!
//! Security invariants (SPEC 「实现要求」):
//! - Round-1 nonces are generated on demand from the OS RNG, kept only in
//!   process memory, used at most once (removed on the first round2 attempt),
//!   and expire after 60 s. They are never written to disk or logged.
//! - round2 refuses to sign unless the SigningPackage message equals the
//!   caller-supplied expected message byte-for-byte.
//! - Only the library's round1/round2/aggregate APIs are used.
//! - The HTTP server binds 127.0.0.1 only.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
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
use frost_ed25519 as frost;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};

const NONCE_TTL: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 1024;

#[derive(Parser)]
#[command(name = "sidecar", about = "IBTC FROST(Ed25519, SHA-512) sidecar")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Role {
    /// A's sidecar: may build signing packages and aggregate.
    Agent,
    /// G's sidecar: round1/round2/pubkey only.
    Guard,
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
    /// Serve the sidecar HTTP API on 127.0.0.1.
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

// ---------------------------------------------------------------- keygen

fn write_secret(path: &Path, contents: &str, force: bool) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).mode(0o600);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts.open(path)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()
}

fn keygen(min: u16, max: u16, out: &Path, force: bool) -> Result<(), String> {
    if (min, max) != (2, 3) {
        return Err("IBTC uses a fixed 2-of-3 (A, G, R) threshold".into());
    }
    let ids: Vec<frost::Identifier> = PARTICIPANTS
        .iter()
        .map(|(_, i)| frost::Identifier::try_from(*i).unwrap())
        .collect();
    // The group secret exists only inside generate_with_dealer and is dropped
    // (zeroized) when it returns: "生成后删除主密钥".
    let (shares, pubkeys) = frost::keys::generate_with_dealer(
        max,
        min,
        frost::keys::IdentifierList::Custom(&ids),
        OsRng,
    )
    .map_err(|e| format!("keygen failed: {e}"))?;

    let dest = |name: &str| match name {
        "A" => out.join("agent/key_package.json"),
        "G" => out.join("guard/key_package.json"),
        _ => out.join("offline/key_package_R.json"),
    };
    for (id, share) in shares {
        let kp = frost::keys::KeyPackage::try_from(share).map_err(|e| e.to_string())?;
        let s = serde_json::to_string_pretty(&kp).map_err(|e| e.to_string())?;
        let p = dest(ident_name(&id));
        write_secret(&p, &s, force).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let pk = serde_json::to_string_pretty(&pubkeys).map_err(|e| e.to_string())?;
    let p = out.join("pubkey_package.json");
    write_secret(&p, &pk, force).map_err(|e| format!("{}: {e}", p.display()))?;
    let y = hex::encode(pubkeys.verifying_key().serialize().map_err(|e| e.to_string())?);
    println!("group verifying key Y = {y}");
    Ok(())
}

// ---------------------------------------------------------------- server

struct Session {
    nonces: frost::round1::SigningNonces,
    commitments: frost::round1::SigningCommitments,
    created: Instant,
}

struct AppState {
    role: Role,
    key: frost::keys::KeyPackage,
    pubkeys: frost::keys::PublicKeyPackage,
    sessions: Mutex<HashMap<String, Session>>,
}

type Shared = Arc<AppState>;

struct ApiError(StatusCode, &'static str);

impl ApiError {
    fn bad(code: &'static str) -> Self {
        ApiError(StatusCode::BAD_REQUEST, code)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

fn purge_expired(map: &mut HashMap<String, Session>) {
    map.retain(|_, s| s.created.elapsed() < NONCE_TTL);
}

fn require_agent(st: &AppState) -> Result<(), ApiError> {
    if st.role != Role::Agent {
        return Err(ApiError(StatusCode::FORBIDDEN, "not_permitted_for_role"));
    }
    Ok(())
}

fn b64(s: &str) -> Result<Vec<u8>, ApiError> {
    B64.decode(s).map_err(|_| ApiError::bad("bad_base64"))
}

fn from_value<T: serde::de::DeserializeOwned>(v: Value, code: &'static str) -> Result<T, ApiError> {
    serde_json::from_value(v).map_err(|_| ApiError::bad(code))
}

async fn round1(State(st): State<Shared>) -> ApiResult {
    let (nonces, commitments) = frost::round1::commit(st.key.signing_share(), &mut OsRng);
    let mut sid = [0u8; 16];
    OsRng.fill_bytes(&mut sid);
    let sid = hex::encode(sid);
    let commitments_json = serde_json::to_value(commitments).map_err(|_| ApiError::bad("ser"))?;
    let mut map = st.sessions.lock().unwrap();
    purge_expired(&mut map);
    if map.len() >= MAX_SESSIONS {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_sessions"));
    }
    map.insert(
        sid.clone(),
        Session { nonces, commitments, created: Instant::now() },
    );
    Ok(Json(json!({ "session_id": sid, "commitments": commitments_json })))
}

#[derive(Deserialize)]
struct SigningPackageReq {
    commitments: BTreeMap<String, Value>,
    message_b64: String,
}

async fn signing_package(State(st): State<Shared>, Json(req): Json<SigningPackageReq>) -> ApiResult {
    require_agent(&st)?;
    let mut commitments = BTreeMap::new();
    for (name, c) in req.commitments {
        commitments.insert(ident(&name)?, from_value(c, "bad_commitments")?);
    }
    if commitments.len() < *st.key.min_signers() as usize {
        return Err(ApiError::bad("not_enough_signers"));
    }
    let msg = b64(&req.message_b64)?;
    let pkg = frost::SigningPackage::new(commitments, &msg);
    Ok(Json(json!({ "signing_package": pkg })))
}

#[derive(Deserialize)]
struct Round2Req {
    session_id: String,
    signing_package: Value,
    expected_message_b64: String,
}

async fn round2(State(st): State<Shared>, Json(req): Json<Round2Req>) -> ApiResult {
    // Take the nonces out first: a session can be attempted exactly once,
    // whether or not the attempt succeeds.
    let session = {
        let mut map = st.sessions.lock().unwrap();
        purge_expired(&mut map);
        map.remove(&req.session_id)
    }
    .ok_or(ApiError(StatusCode::NOT_FOUND, "unknown_or_used_session"))?;

    let pkg: frost::SigningPackage = from_value(req.signing_package, "bad_signing_package")?;
    let expected = b64(&req.expected_message_b64)?;
    if pkg.message().as_slice() != expected.as_slice() {
        return Err(ApiError(StatusCode::FORBIDDEN, "message_mismatch"));
    }
    if pkg.signing_commitment(st.key.identifier()) != Some(session.commitments) {
        return Err(ApiError(StatusCode::FORBIDDEN, "commitment_mismatch"));
    }
    if pkg.signing_commitments().len() < *st.key.min_signers() as usize {
        return Err(ApiError::bad("not_enough_signers"));
    }
    let share = frost::round2::sign(&pkg, &session.nonces, &st.key)
        .map_err(|_| ApiError(StatusCode::FORBIDDEN, "sign_failed"))?;
    drop(session); // SigningNonces zeroize on drop
    Ok(Json(json!({ "signature_share": share })))
}

#[derive(Deserialize)]
struct AggregateReq {
    signing_package: Value,
    shares: BTreeMap<String, Value>,
}

async fn aggregate(State(st): State<Shared>, Json(req): Json<AggregateReq>) -> ApiResult {
    require_agent(&st)?;
    let pkg: frost::SigningPackage = from_value(req.signing_package, "bad_signing_package")?;
    let mut shares = BTreeMap::new();
    for (name, s) in req.shares {
        shares.insert(ident(&name)?, from_value(s, "bad_share")?);
    }
    if shares.len() < *st.key.min_signers() as usize {
        return Err(ApiError::bad("not_enough_signers"));
    }
    let sig = frost::aggregate(&pkg, &shares, &st.pubkeys)
        .map_err(|_| ApiError(StatusCode::FORBIDDEN, "aggregate_failed"))?;
    // Self-verify with Y before releasing.
    st.pubkeys
        .verifying_key()
        .verify(pkg.message(), &sig)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "self_verify_failed"))?;
    let bytes = sig.serialize().map_err(|_| ApiError::bad("ser"))?;
    Ok(Json(json!({ "signature_b64": B64.encode(bytes) })))
}

async fn pubkey(State(st): State<Shared>) -> ApiResult {
    let y = st.pubkeys.verifying_key().serialize().map_err(|_| ApiError::bad("ser"))?;
    Ok(Json(json!({ "verifying_key_hex": hex::encode(y) })))
}

async fn serve(role: Role, key: &Path, pubkey_path: &Path, port: u16) -> Result<(), String> {
    let key: frost::keys::KeyPackage = serde_json::from_str(
        &fs::read_to_string(key).map_err(|e| format!("{}: {e}", key.display()))?,
    )
    .map_err(|e| format!("bad key package: {e}"))?;
    let pubkeys: frost::keys::PublicKeyPackage = serde_json::from_str(
        &fs::read_to_string(pubkey_path).map_err(|e| format!("{}: {e}", pubkey_path.display()))?,
    )
    .map_err(|e| format!("bad pubkey package: {e}"))?;
    if key.verifying_key() != pubkeys.verifying_key() {
        return Err("key package does not match pubkey package".into());
    }
    let expected_name = if role == Role::Agent { "A" } else { "G" };
    if ident_name(key.identifier()) != expected_name {
        return Err(format!("role requires the {expected_name} key package"));
    }

    let state = Arc::new(AppState { role, key, pubkeys, sessions: Mutex::new(HashMap::new()) });

    // Background sweep so expired nonces do not linger in memory.
    let sweeper = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            purge_expired(&mut sweeper.sessions.lock().unwrap());
        }
    });

    let app = Router::new()
        .route("/round1", post(round1))
        .route("/signing_package", post(signing_package))
        .route("/round2", post(round2))
        .route("/aggregate", post(aggregate))
        .route("/pubkey", get(pubkey))
        .with_state(state);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
    // Only non-secret info goes to logs.
    eprintln!("sidecar[{expected_name}] listening on {addr}");
    axum::serve(listener, app).await.map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::Keygen { min, max, out, force } => keygen(min, max, &out, force),
        Cmd::Serve { role, key, pubkey, port } => serve(role, &key, &pubkey, port).await,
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
        let ids: Vec<_> = (1u16..=3).map(|i| frost::Identifier::try_from(i).unwrap()).collect();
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
    fn participant_mapping() {
        assert_eq!(ident_name(&ident("G").ok().unwrap()), "G");
        assert!(ident("X").is_err());
    }
}

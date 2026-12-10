use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::chain::{ResolvedInput, MAX_HEADERS_RANGE};
use crate::crypto::{format_address, parse_address, parse_address_for_network, Hash32};
use crate::p2p::{NodeContext, MAX_TX_BUMP_LEN};
use crate::params::{BLOCK_REWARD, DUST_FLOOR, MAX_BLOCK_SIZE, MAX_TX_SIZE};
use crate::pow::{random_start_nonce, work_from_bits, RandomXMiner, RandomXMode, U256};
use crate::types::{Block, OutPoint, Output, Transaction, TxBump, Utxo};

pub const RPC_COOKIE_FILENAME: &str = ".cookie";
/// Environment variable consulted for a persistent RPC auth token (both node-side and client-side).
pub const RPC_TOKEN_ENV: &str = "SCRUPLE_RPC_TOKEN";
/// Minimum length for a user-configured static RPC token (32 printable non-whitespace ASCII chars).
pub const MIN_STATIC_RPC_TOKEN_LEN: usize = 32;
/// Maximum length for a user-configured static RPC token.
pub const MAX_STATIC_RPC_TOKEN_LEN: usize = 512;
/// Consecutive `unauthorized` retries allowed while waiting for a rotated `.cookie` file on disk.
const MAX_COOKIE_RELOAD_RETRIES: u32 = 5;

/// Maximum RPC HTTP request body size (large enough for hex-encoded 1 MB `submit_block` + JSON).
pub const MAX_RPC_BODY_LEN: usize = MAX_BLOCK_SIZE * 2 + 65_536;
pub const MAX_RPC_HEADER_LINES: usize = 64;
pub const MAX_RPC_HEADER_LINE_LEN: usize = 8 * 1024;
pub const RPC_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const RPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub const RPC_REQUEST_DEADLINE: Duration = Duration::from_secs(15);
pub const MAX_CONCURRENT_RPC_CONNS: usize = 64;
/// Maximum number of address hashes accepted in a single `utxos` / `address_history` RPC call.
pub const MAX_ADDR_HASH_FILTER: usize = 1_000;
/// Default page size returned by `address_history` when `limit` is omitted.
pub const DEFAULT_ADDRESS_HISTORY_LIMIT: usize = 100;
/// Maximum page size allowed by `address_history`.
pub const MAX_ADDRESS_HISTORY_LIMIT: usize = 1_000;
/// Number of blocks fetched per `chain` mutex acquisition during `address_history`.
const ADDRESS_HISTORY_LOCK_BATCH: u64 = 128;

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainInfo {
    pub height: u64,
    pub header_height: u64,
    pub tip_hash: String,
    pub genesis_hash: String,
    pub mempool_len: usize,
    pub mempool_bytes: usize,
    pub utxo_count: usize,
    pub pruned_below_height: u64,
    pub next_target_bits: String,
    pub peers: Vec<String>,
    pub connected_peers: usize,
    pub ban_count: usize,
    /// Network name (`mainnet`, `testnet`, or `devnet`) reported by the node.
    #[serde(default)]
    pub network: String,
    /// Coinbase maturity in blocks for the active network.
    #[serde(default)]
    pub coinbase_maturity: u64,
    /// Fixed per-block subsidy in grains.
    #[serde(default)]
    pub block_reward: u64,
    /// Consensus dust floor in grains.
    #[serde(default)]
    pub dust_floor: u64,
    /// Whether the persistent transaction index (`--txindex`) is enabled.
    #[serde(default)]
    pub txindex: bool,
    /// Number of peer headers/blocks rejected as too far in the future (non-zero indicates clock skew).
    #[serde(default)]
    pub clock_skew_warnings: u64,
    /// Number of active 0-conf double-spend fraud proofs currently tracked.
    #[serde(default)]
    pub dsproof_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendableUtxo {
    pub outpoint: OutPoint,
    pub utxo: Utxo,
    pub mature: bool,
}

/// A wallet-owned output observed while replaying chain history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryOutput {
    pub out_index: u32,
    pub addr_hash: String,
    pub amount: u64,
}

/// A wallet-owned input observed while replaying chain history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryInput {
    pub outpoint: OutPoint,
    pub addr_hash: String,
    pub amount: u64,
}

/// Address-scoped transaction history entry returned by the `address_history` RPC.
///
/// `amount` is the signed net movement for the queried wallet (positive for received /
/// mined, negative for sent / self-transfer fee burn). `fee` is the full transaction
/// fee when every input amount could be resolved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressHistoryEntry {
    pub txid: String,
    pub direction: String,
    pub amount: i64,
    pub fee: u64,
    pub block_height: Option<u64>,
    pub timestamp: Option<u64>,
    pub confirmations: u64,
    pub coinbase: bool,
    pub wallet_outputs: Vec<HistoryOutput>,
    pub wallet_inputs: Vec<HistoryInput>,
    pub external_outputs: Vec<HistoryOutput>,
    pub raw_hex: String,
}

// ---------------------------------------------------------------------------
// Cookie authentication helpers
// ---------------------------------------------------------------------------

/// Resolved client-side RPC authentication token and optional backing file path for auto-reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRpcAuth {
    pub token: String,
    pub cookie_path: Option<PathBuf>,
}

fn validate_rpc_cookie_chars(raw: &str, label: &str) -> Result<String, String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(format!("{label} is empty"));
    }
    if !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!(
            "{label} must contain only printable non-whitespace ASCII characters"
        ));
    }
    Ok(token.to_string())
}

/// Validate a user-supplied static RPC auth token (e.g. from `--rpc-token` or `$SCRUPLE_RPC_TOKEN`).
///
/// Requires `32..=512` printable non-whitespace ASCII characters (`0x21..=0x7e`) so weak LAN
/// secrets are rejected and HTTP header injection (CR/LF/control bytes) is impossible.
pub fn validate_static_rpc_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    if token.len() < MIN_STATIC_RPC_TOKEN_LEN {
        return Err(format!(
            "static RPC token too short ({} chars; minimum is {MIN_STATIC_RPC_TOKEN_LEN} non-whitespace ASCII characters; tip: generate one with `openssl rand -hex 32`)",
            token.len()
        ));
    }
    if token.len() > MAX_STATIC_RPC_TOKEN_LEN {
        return Err(format!(
            "static RPC token too long ({} chars; maximum is {MAX_STATIC_RPC_TOKEN_LEN})",
            token.len()
        ));
    }
    validate_rpc_cookie_chars(token, "static RPC token")
}

fn is_base64_chars(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

/// Heuristic to catch mistyped file paths (e.g. `./lan.token`, `/etc/scruple/rpc.token`,
/// `dir/lan.token`, `C:\scruple\lan.token`) instead of silently treating a missing path string as
/// a literal RPC secret, while still permitting base64 tokens (e.g. `openssl rand -base64 32`)
/// containing `/`.
pub fn looks_like_file_path(raw: &str) -> bool {
    if raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with("~/")
        || raw.starts_with(".\\")
        || raw.starts_with("..\\")
        || raw == "~"
        || raw.contains('\\')
        || raw.ends_with('/')
    {
        return true;
    }
    if raw.contains('/') && (raw.len() < MIN_STATIC_RPC_TOKEN_LEN || !is_base64_chars(raw)) {
        return true;
    }
    false
}

#[cfg(unix)]
fn warn_if_cookie_file_permissive(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            eprintln!(
                "[warn] RPC token/cookie file {} has permissive mode {:04o}; recommend `chmod 600 {}`",
                path.display(),
                mode,
                path.display()
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_cookie_file_permissive(_path: &Path) {}

/// Shared file-or-literal resolver for RPC credentials.
///
/// Returns `(token, Some(path))` if `raw` points to an existing file, or `(raw, None)` if it is a
/// literal token. Rejects values that look like missing file paths or contain whitespace/control
/// bytes.
fn resolve_file_or_literal_credential(
    raw: &str,
    source_label: &str,
) -> Result<(String, Option<PathBuf>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{source_label} cannot be empty"));
    }
    let candidate = Path::new(trimmed);
    if candidate.is_file() {
        warn_if_cookie_file_permissive(candidate);
        let token = read_rpc_cookie_file(candidate)?;
        return Ok((token, Some(candidate.to_path_buf())));
    }
    if looks_like_file_path(trimmed) {
        return Err(format!(
            "RPC token/cookie file {} (from {source_label}) does not exist",
            trimmed
        ));
    }
    let token = validate_rpc_cookie_chars(trimmed, source_label)?;
    Ok((token, None))
}

/// Resolve an optional node-side static RPC token from `--rpc-token` (highest priority) or
/// `$SCRUPLE_RPC_TOKEN` (`env_val`).
///
/// Each source may be either a path to an existing file containing the token or a literal token
/// string. Returns `Ok(Some((validated_token, passed_inline_on_cli)))` when configured, or
/// `Ok(None)` when neither source is set (falling back to a fresh random `.cookie`).
pub fn resolve_static_rpc_token(
    cli_arg: Option<&str>,
    env_val: Option<&str>,
) -> Result<Option<(String, bool)>, String> {
    if let Some(raw) = cli_arg {
        let (cred, from_path) = resolve_file_or_literal_credential(raw, "--rpc-token")?;
        let tok = validate_static_rpc_token(&cred)?;
        return Ok(Some((tok, from_path.is_none())));
    }

    if let Some(raw) = env_val {
        if raw.trim().is_empty() {
            return Ok(None);
        }
        let (cred, _from_path) =
            resolve_file_or_literal_credential(raw, &format!("${RPC_TOKEN_ENV}"))?;
        let tok = validate_static_rpc_token(&cred)?;
        return Ok(Some((tok, false)));
    }

    Ok(None)
}

/// Resolve client-side RPC authentication in priority order:
/// 1. Explicit `--cookie` (file path or literal token)
/// 2. `$SCRUPLE_RPC_TOKEN` (`env_val`, file path or literal token)
/// 3. `<data_dir>/.cookie`
pub fn resolve_rpc_client_auth(
    cookie_arg: Option<&str>,
    env_val: Option<&str>,
    data_dir: &Path,
) -> Result<ResolvedRpcAuth, String> {
    if let Some(raw) = cookie_arg {
        let (token, cookie_path) = resolve_file_or_literal_credential(raw, "--cookie")?;
        return Ok(ResolvedRpcAuth { token, cookie_path });
    }
    if let Some(raw) = env_val {
        if !raw.trim().is_empty() {
            let (token, cookie_path) =
                resolve_file_or_literal_credential(raw, &format!("${RPC_TOKEN_ENV}"))?;
            return Ok(ResolvedRpcAuth { token, cookie_path });
        }
    }
    let path = data_dir.join(RPC_COOKIE_FILENAME);
    warn_if_cookie_file_permissive(&path);
    let token = read_rpc_cookie_file(&path)?;
    Ok(ResolvedRpcAuth {
        token,
        cookie_path: Some(path),
    })
}

/// Atomically write an RPC cookie/token to `path` (Unix mode 0600) via a private temp file +
/// rename in the same parent directory so permissions are never wider than 0600 and readers never
/// observe a missing or partially written file.
pub fn write_rpc_cookie_file(path: &Path, cookie: &str) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };

    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let tmp_path = parent.join(format!(".cookie.tmp.{}", hex::encode(suffix)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(cookie.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

/// Atomically write an RPC cookie/token to `<data_dir>/.cookie` (Unix mode 0600)
/// via a private temp file + rename so permissions are never wider than 0600.
pub fn write_rpc_cookie(data_dir: &Path, cookie: &str) -> std::io::Result<()> {
    write_rpc_cookie_file(&data_dir.join(RPC_COOKIE_FILENAME), cookie)
}

/// Generate a fresh random 32-byte hex `.cookie` file in `data_dir` (Unix mode 0600)
/// atomically via a private temp file + rename so permissions are never wider than 0600.
pub fn generate_rpc_cookie(data_dir: &Path) -> std::io::Result<String> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let cookie = hex::encode(bytes);
    write_rpc_cookie(data_dir, &cookie)?;
    Ok(cookie)
}

/// Read and validate a trimmed non-empty RPC cookie/token from an explicit file path.
pub fn read_rpc_cookie_file(path: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read RPC cookie {}: {e}", path.display()))?;
    validate_rpc_cookie_chars(&raw, &format!("RPC cookie file {}", path.display()))
}

/// Read the hex RPC cookie token from `<data_dir>/.cookie`.
pub fn read_rpc_cookie(data_dir: &Path) -> Result<String, String> {
    read_rpc_cookie_file(&data_dir.join(RPC_COOKIE_FILENAME))
}

/// Constant-time equality check to avoid leaking cookie bytes via timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Minimal std-only RFC 4648 base64 decoder for HTTP Basic Auth headers.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let total_chunks = clean.len() / 4;
    let mut out = Vec::with_capacity(total_chunks * 3);
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            break;
        }
        let c = val(chunk[2])?;
        if chunk[3] == b'=' {
            if !is_last || (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            break;
        }
        let d = val(chunk[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    Some(out)
}

fn verify_auth(
    expected_cookie: &str,
    header_cookie: Option<&str>,
    auth_header: Option<&str>,
) -> bool {
    if let Some(tok) = header_cookie {
        if ct_eq(tok.trim().as_bytes(), expected_cookie.as_bytes()) {
            return true;
        }
    }
    if let Some(auth) = auth_header {
        let trimmed = auth.trim();
        let rest = if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("basic ") {
            &trimmed[6..]
        } else {
            return false;
        };
        if let Some(decoded) = decode_base64(rest.trim()) {
            if let Ok(creds) = std::str::from_utf8(&decoded) {
                // Accept either `<user>:<cookie>` (e.g. `__cookie__:<hex>`) or raw `<cookie>`.
                let candidate = match creds.split_once(':') {
                    Some((_, pass)) => pass,
                    None => creds,
                };
                if ct_eq(candidate.as_bytes(), expected_cookie.as_bytes()) {
                    return true;
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Hardened HTTP JSON-RPC server
// ---------------------------------------------------------------------------

/// Start the hardened local HTTP JSON-RPC server with `.cookie` authentication.
/// Generates a fresh 32-byte hex `.cookie` file (Unix mode 0600) inside `data_dir`
/// and returns the generated cookie string.
pub fn start_rpc(
    ctx: Arc<NodeContext>,
    bind_addr: String,
    data_dir: &Path,
) -> std::io::Result<String> {
    start_rpc_with_token(ctx, bind_addr, data_dir, None)
}

/// Start the hardened HTTP JSON-RPC server with either an explicit persistent `static_token`
/// (validated via [`validate_static_rpc_token`] and mirrored to `<data_dir>/.cookie` mode 0600)
/// or a freshly generated 32-byte random `.cookie` when `static_token` is `None`.
pub fn start_rpc_with_token(
    ctx: Arc<NodeContext>,
    bind_addr: String,
    data_dir: &Path,
    static_token: Option<&str>,
) -> std::io::Result<String> {
    let (_addr, cookie) = start_rpc_with_addr_and_token(ctx, &bind_addr, data_dir, static_token)?;
    Ok(cookie)
}

/// Start RPC and return both the actual bound `SocketAddr` and the generated cookie token.
pub fn start_rpc_with_addr(
    ctx: Arc<NodeContext>,
    bind_addr: &str,
    data_dir: &Path,
) -> std::io::Result<(SocketAddr, String)> {
    start_rpc_with_addr_and_token(ctx, bind_addr, data_dir, None)
}

/// Start RPC with an optional persistent static token and return `(bound_addr, active_token)`.
pub fn start_rpc_with_addr_and_token(
    ctx: Arc<NodeContext>,
    bind_addr: &str,
    data_dir: &Path,
    static_token: Option<&str>,
) -> std::io::Result<(SocketAddr, String)> {
    let (cookie, is_static) = match static_token {
        Some(raw) => {
            let validated = validate_static_rpc_token(raw)
                .map_err(|msg| std::io::Error::new(ErrorKind::InvalidInput, msg))?;
            write_rpc_cookie(data_dir, &validated)?;
            (validated, true)
        }
        None => (generate_rpc_cookie(data_dir)?, false),
    };
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    if !local_addr.ip().is_loopback() {
        eprintln!(
            "[rpc] WARNING: RPC server is bound to non-loopback address {local_addr}; keep the RPC token/.cookie secret and firewall this port from untrusted networks!"
        );
    }
    if is_static {
        eprintln!(
            "[rpc] listening on http://{local_addr} (static token auth; mirrored to {})",
            data_dir.join(RPC_COOKIE_FILENAME).display()
        );
    } else {
        eprintln!(
            "[rpc] listening on http://{local_addr} (cookie auth: {})",
            data_dir.join(RPC_COOKIE_FILENAME).display()
        );
    }

    let expected_cookie = Arc::new(cookie.clone());
    let active_conns = Arc::new(AtomicUsize::new(0));
    let mine_lock = Arc::new(std::sync::Mutex::new(()));

    thread::spawn(move || {
        while !ctx.is_shutdown() {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_CONCURRENT_RPC_CONNS {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        let mut s = stream;
                        let _ = write_http_json(
                            &mut s,
                            "503 Service Unavailable",
                            None,
                            &RpcResponse {
                                ok: false,
                                result: None,
                                error: Some("too many concurrent RPC connections".into()),
                            },
                        );
                        continue;
                    }
                    let req_ctx = Arc::clone(&ctx);
                    let req_cookie = Arc::clone(&expected_cookie);
                    let counter = Arc::clone(&active_conns);
                    let req_mine_lock = Arc::clone(&mine_lock);
                    thread::spawn(move || {
                        let _ = handle_http(req_ctx, stream, &req_cookie, &req_mine_lock);
                        counter.fetch_sub(1, Ordering::AcqRel);
                    });
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    if ctx.is_shutdown() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    Ok((local_addr, cookie))
}

enum HttpParseError {
    Io(std::io::Error),
    Timeout,
    HeaderTooLarge,
    TooManyHeaders,
    BadRequest(&'static str),
    MethodNotAllowed,
    PayloadTooLarge,
}

/// Read a single `\n`-terminated line up to `max_bytes`, respecting `deadline`.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
) -> Result<String, HttpParseError> {
    let mut buf = Vec::with_capacity(128);
    loop {
        if Instant::now() > deadline {
            return Err(HttpParseError::Timeout);
        }
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err(HttpParseError::Timeout);
            }
            Err(e) => return Err(HttpParseError::Io(e)),
        };
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                return Err(HttpParseError::HeaderTooLarge);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len() + len > max_bytes {
                return Err(HttpParseError::HeaderTooLarge);
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    String::from_utf8(buf).map_err(|_| HttpParseError::BadRequest("non-UTF-8 HTTP header"))
}

fn read_exact_with_deadline<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), HttpParseError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if Instant::now() > deadline {
            return Err(HttpParseError::Timeout);
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => return Err(HttpParseError::BadRequest("unexpected EOF in RPC body")),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err(HttpParseError::Timeout);
            }
            Err(e) => return Err(HttpParseError::Io(e)),
        }
    }
    Ok(())
}

fn write_http_json(
    stream: &mut TcpStream,
    status: &str,
    extra_header: Option<&str>,
    resp: &RpcResponse,
) -> std::io::Result<()> {
    let json = serde_json::to_string(resp).unwrap_or_else(|_| "{\"ok\":false}".into());
    let extra = extra_header.unwrap_or("");
    let http = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{}",
        json.len(),
        json
    );
    stream.write_all(http.as_bytes())?;
    stream.flush()
}

fn handle_http(
    ctx: Arc<NodeContext>,
    mut stream: TcpStream,
    expected_cookie: &str,
    mine_lock: &std::sync::Mutex<()>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(RPC_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(RPC_WRITE_TIMEOUT))?;
    let deadline = Instant::now() + RPC_REQUEST_DEADLINE;
    let mut reader = BufReader::new(stream.try_clone()?);

    let parsed = parse_http_headers(&mut reader, deadline);
    let (header_cookie, auth_header, content_len) = match parsed {
        Ok(v) => v,
        Err(err) => return write_http_parse_error(&mut stream, err),
    };

    if !verify_auth(
        expected_cookie,
        header_cookie.as_deref(),
        auth_header.as_deref(),
    ) {
        return write_http_json(
            &mut stream,
            "401 Unauthorized",
            Some("WWW-Authenticate: Basic realm=\"scruple-rpc\"\r\n"),
            &RpcResponse {
                ok: false,
                result: None,
                error: Some("unauthorized: missing or invalid RPC cookie".into()),
            },
        );
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        if let Err(err) = read_exact_with_deadline(&mut reader, &mut body, deadline) {
            return write_http_parse_error(&mut stream, err);
        }
    }

    let resp = match serde_json::from_slice::<RpcRequest>(&body) {
        Ok(req) => dispatch_rpc(&ctx, req, mine_lock),
        Err(e) => RpcResponse {
            ok: false,
            result: None,
            error: Some(format!("invalid RPC JSON: {e}")),
        },
    };

    write_http_json(&mut stream, "200 OK", None, &resp)
}

fn write_http_parse_error(stream: &mut TcpStream, err: HttpParseError) -> std::io::Result<()> {
    match err {
        HttpParseError::Timeout => write_http_json(
            stream,
            "408 Request Timeout",
            None,
            &RpcResponse {
                ok: false,
                result: None,
                error: Some("request timed out".into()),
            },
        ),
        HttpParseError::HeaderTooLarge | HttpParseError::TooManyHeaders => write_http_json(
            stream,
            "431 Request Header Fields Too Large",
            None,
            &RpcResponse {
                ok: false,
                result: None,
                error: Some("HTTP headers exceed size limit".into()),
            },
        ),
        HttpParseError::PayloadTooLarge => write_http_json(
            stream,
            "413 Payload Too Large",
            None,
            &RpcResponse {
                ok: false,
                result: None,
                error: Some(format!(
                    "RPC request body exceeds limit ({MAX_RPC_BODY_LEN} bytes)"
                )),
            },
        ),
        HttpParseError::MethodNotAllowed => write_http_json(
            stream,
            "405 Method Not Allowed",
            Some("Allow: POST\r\n"),
            &RpcResponse {
                ok: false,
                result: None,
                error: Some("only POST is allowed".into()),
            },
        ),
        HttpParseError::BadRequest(msg) => write_http_json(
            stream,
            "400 Bad Request",
            None,
            &RpcResponse {
                ok: false,
                result: None,
                error: Some(msg.into()),
            },
        ),
        HttpParseError::Io(e) => Err(e),
    }
}

fn parse_http_headers<R: BufRead>(
    reader: &mut R,
    deadline: Instant,
) -> Result<(Option<String>, Option<String>, usize), HttpParseError> {
    let request_line = read_line_bounded(reader, MAX_RPC_HEADER_LINE_LEN, deadline)?;
    if request_line.is_empty() || !request_line.ends_with('\n') {
        return Err(HttpParseError::BadRequest(
            "malformed or incomplete HTTP request line",
        ));
    }
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpParseError::BadRequest("malformed HTTP request line"))?;
    let _path = parts
        .next()
        .ok_or(HttpParseError::BadRequest("malformed HTTP request line"))?;
    let version = parts
        .next()
        .ok_or(HttpParseError::BadRequest("malformed HTTP request line"))?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(HttpParseError::BadRequest("malformed HTTP request line"));
    }
    if !method.eq_ignore_ascii_case("POST") {
        return Err(HttpParseError::MethodNotAllowed);
    }

    let mut content_length: Option<usize> = None;
    let mut header_cookie: Option<String> = None;
    let mut auth_header: Option<String> = None;

    for i in 0..=MAX_RPC_HEADER_LINES {
        let line = read_line_bounded(reader, MAX_RPC_HEADER_LINE_LEN, deadline)?;
        if line.is_empty() || !line.ends_with('\n') {
            return Err(HttpParseError::BadRequest("unexpected EOF in HTTP headers"));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if i == MAX_RPC_HEADER_LINES {
            return Err(HttpParseError::TooManyHeaders);
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpParseError::BadRequest("malformed HTTP header"));
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpParseError::BadRequest(
                    "duplicate Content-Length header",
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpParseError::BadRequest("invalid Content-Length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| HttpParseError::PayloadTooLarge)?;
            if parsed > MAX_RPC_BODY_LEN {
                return Err(HttpParseError::PayloadTooLarge);
            }
            content_length = Some(parsed);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpParseError::BadRequest(
                "Transfer-Encoding not supported; send Content-Length",
            ));
        } else if key.eq_ignore_ascii_case("x-scruple-cookie") {
            header_cookie = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("authorization") {
            auth_header = Some(val.to_string());
        }
    }

    Ok((header_cookie, auth_header, content_length.unwrap_or(0)))
}

// ---------------------------------------------------------------------------
// RPC method dispatch
// ---------------------------------------------------------------------------

fn ok_resp(val: serde_json::Value) -> RpcResponse {
    RpcResponse {
        ok: true,
        result: Some(val),
        error: None,
    }
}

fn err_resp(msg: impl Into<String>) -> RpcResponse {
    RpcResponse {
        ok: false,
        result: None,
        error: Some(msg.into()),
    }
}

/// Scan the mempool and active chain **newest-to-oldest** using persisted `BlockUndo` prevouts
/// and return paginated transactions touching any of the supplied address hashes.
///
/// Compared to a genesis-forward replay, reverse scanning:
/// - Terminates early once `offset + limit` matching transactions are collected (O(matched), not O(chain)).
/// - Resolves spent inputs accurately on pruned nodes for all unpruned blocks via `BlockUndo`
///   (never misreporting Sent txs spending pre-prune UTXOs as `"received"`).
/// - Uses zero global UTXO RAM map and checks `tip_hash` consistency against mid-scan reorgs.
fn build_address_history(
    ctx: &Arc<NodeContext>,
    addr_hashes: &[Hash32],
    include_mempool: bool,
    limit: usize,
    offset: usize,
) -> Result<Vec<AddressHistoryEntry>, String> {
    if addr_hashes.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }

    let wanted: HashSet<Hash32> = addr_hashes.iter().copied().collect();
    let target_len = offset.saturating_add(limit);

    // 1. Collect matching unconfirmed mempool entries first (always sorted to the top).
    let mut mempool_entries: Vec<AddressHistoryEntry> = Vec::new();
    if include_mempool {
        let mem_snapshot = ctx.chain.lock().unwrap().mempool_entries();
        for mem in mem_snapshot {
            let tx = &mem.tx;
            let mut wallet_inputs: Vec<HistoryInput> = Vec::new();
            let mut input_total: u64 = 0;
            let mut all_inputs_resolved = true;

            for (i, op) in tx.inputs.iter().enumerate() {
                match mem.spent_utxos.get(i) {
                    Some(u) => {
                        input_total = input_total.saturating_add(u.output.amount);
                        if wanted.contains(&u.output.addr_hash) {
                            wallet_inputs.push(HistoryInput {
                                outpoint: *op,
                                addr_hash: hex::encode(u.output.addr_hash),
                                amount: u.output.amount,
                            });
                        }
                    }
                    None => all_inputs_resolved = false,
                }
            }

            let mut wallet_outputs: Vec<HistoryOutput> = Vec::new();
            let mut external_outputs: Vec<HistoryOutput> = Vec::new();
            let mut output_total: u64 = 0;
            for (out_index, out) in tx.outputs.iter().enumerate() {
                output_total = output_total.saturating_add(out.amount);
                let item = HistoryOutput {
                    out_index: out_index as u32,
                    addr_hash: hex::encode(out.addr_hash),
                    amount: out.amount,
                };
                if wanted.contains(&out.addr_hash) {
                    wallet_outputs.push(item);
                } else {
                    external_outputs.push(item);
                }
            }

            let wallet_in_sum: u64 = wallet_inputs.iter().map(|i| i.amount).sum();
            let wallet_out_sum: u64 = wallet_outputs.iter().map(|o| o.amount).sum();

            let direction = if !wallet_inputs.is_empty() {
                if external_outputs.is_empty() {
                    Some("self")
                } else {
                    Some("sent")
                }
            } else if !wallet_outputs.is_empty() {
                Some("received")
            } else {
                None
            };

            if let Some(direction) = direction {
                let amount: i64 = match direction {
                    "received" => i64::try_from(wallet_out_sum).unwrap_or(i64::MAX),
                    _ => (wallet_out_sum as i128 - wallet_in_sum as i128)
                        .clamp(i64::MIN as i128, i64::MAX as i128) as i64,
                };
                let fee = if !all_inputs_resolved {
                    0
                } else {
                    input_total.saturating_sub(output_total)
                };
                mempool_entries.push(AddressHistoryEntry {
                    txid: hex::encode(tx.txid()),
                    direction: direction.to_string(),
                    amount,
                    fee,
                    block_height: None,
                    timestamp: None,
                    confirmations: 0,
                    coinbase: false,
                    wallet_outputs,
                    wallet_inputs,
                    external_outputs,
                    raw_hex: hex::encode(tx.to_bytes()),
                });
            }
        }
        mempool_entries.sort_by(|a, b| a.txid.cmp(&b.txid));
    }

    if mempool_entries.len() >= target_len {
        return Ok(mempool_entries
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect());
    }

    // 2. Scan confirmed blocks newest-to-oldest using BlockUndo prevouts, verifying tip_hash
    // consistency across lock batches (retry up to 2 times if a reorg occurred mid-scan).
    let mut confirmed_entries: Vec<AddressHistoryEntry> = Vec::new();
    for _attempt in 0..3 {
        confirmed_entries.clear();
        let (tip, tip_hash, min_h) = {
            let c = ctx.chain.lock().unwrap();
            (c.height(), c.tip_hash(), c.pruned_below_height())
        };

        let mut cur_high = tip;
        let mut tip_changed = false;
        loop {
            if ctx.is_shutdown() {
                return Err("node is shutting down".into());
            }
            let cur_low = cur_high
                .saturating_sub(ADDRESS_HISTORY_LOCK_BATCH - 1)
                .max(min_h);

            type HistoryBlockBatch = Vec<(u64, Block, HashMap<OutPoint, Output>)>;
            let batch: Option<HistoryBlockBatch> = {
                let c = ctx.chain.lock().unwrap();
                if c.tip_hash() != tip_hash {
                    None
                } else {
                    let mut blocks = Vec::with_capacity((cur_high - cur_low + 1) as usize);
                    for height in (cur_low..=cur_high).rev() {
                        if let Some(block) = c.get_block_by_height(height) {
                            let prevouts = if block.transactions.len() > 1 {
                                c.resolve_block_prevouts(&block)
                            } else {
                                HashMap::new()
                            };
                            blocks.push((height, block, prevouts));
                        }
                    }
                    Some(blocks)
                }
            };

            let Some(batch) = batch else {
                tip_changed = true;
                break;
            };

            for (height, block, prevouts) in batch {
                for tx in block.transactions.iter().rev() {
                    let coinbase = tx.is_coinbase();
                    let mut wallet_inputs: Vec<HistoryInput> = Vec::new();
                    let mut input_total: u64 = 0;
                    let mut all_inputs_resolved = true;

                    for op in &tx.inputs {
                        match prevouts.get(op) {
                            Some(prev) => {
                                input_total = input_total.saturating_add(prev.amount);
                                if wanted.contains(&prev.addr_hash) {
                                    wallet_inputs.push(HistoryInput {
                                        outpoint: *op,
                                        addr_hash: hex::encode(prev.addr_hash),
                                        amount: prev.amount,
                                    });
                                }
                            }
                            None => all_inputs_resolved = false,
                        }
                    }

                    let mut wallet_outputs: Vec<HistoryOutput> = Vec::new();
                    let mut external_outputs: Vec<HistoryOutput> = Vec::new();
                    let mut output_total: u64 = 0;
                    for (out_index, out) in tx.outputs.iter().enumerate() {
                        output_total = output_total.saturating_add(out.amount);
                        let item = HistoryOutput {
                            out_index: out_index as u32,
                            addr_hash: hex::encode(out.addr_hash),
                            amount: out.amount,
                        };
                        if wanted.contains(&out.addr_hash) {
                            wallet_outputs.push(item);
                        } else {
                            external_outputs.push(item);
                        }
                    }

                    let wallet_in_sum: u64 = wallet_inputs.iter().map(|i| i.amount).sum();
                    let wallet_out_sum: u64 = wallet_outputs.iter().map(|o| o.amount).sum();

                    let direction = if coinbase {
                        if wallet_outputs.is_empty() {
                            None
                        } else {
                            Some("mined")
                        }
                    } else if !wallet_inputs.is_empty() {
                        if external_outputs.is_empty() {
                            Some("self")
                        } else {
                            Some("sent")
                        }
                    } else if !wallet_outputs.is_empty() {
                        Some("received")
                    } else {
                        None
                    };

                    if let Some(direction) = direction {
                        let amount: i64 = match direction {
                            "mined" | "received" => {
                                i64::try_from(wallet_out_sum).unwrap_or(i64::MAX)
                            }
                            _ => (wallet_out_sum as i128 - wallet_in_sum as i128)
                                .clamp(i64::MIN as i128, i64::MAX as i128)
                                as i64,
                        };
                        let fee = if coinbase || !all_inputs_resolved {
                            0
                        } else {
                            input_total.saturating_sub(output_total)
                        };
                        let idx = mempool_entries.len() + confirmed_entries.len();
                        let raw_hex = if idx >= offset {
                            hex::encode(tx.to_bytes())
                        } else {
                            String::new()
                        };
                        confirmed_entries.push(AddressHistoryEntry {
                            txid: hex::encode(tx.txid()),
                            direction: direction.to_string(),
                            amount,
                            fee,
                            block_height: Some(height),
                            timestamp: Some(block.header.timestamp),
                            confirmations: tip.saturating_sub(height).saturating_add(1),
                            coinbase,
                            wallet_outputs,
                            wallet_inputs,
                            external_outputs,
                            raw_hex,
                        });
                        if mempool_entries.len() + confirmed_entries.len() >= target_len {
                            break;
                        }
                    }
                }
                if mempool_entries.len() + confirmed_entries.len() >= target_len {
                    break;
                }
            }

            if mempool_entries.len() + confirmed_entries.len() >= target_len || cur_low <= min_h {
                break;
            }
            cur_high = cur_low - 1;
        }

        if !tip_changed {
            break;
        }
    }

    mempool_entries.extend(confirmed_entries);
    Ok(mempool_entries
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect())
}

fn parse_addr_hash_filter(params: &serde_json::Value) -> Result<Option<Vec<Hash32>>, String> {
    let Some(val) = params.get("addr_hashes") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let arr = val
        .as_array()
        .ok_or_else(|| "'addr_hashes' must be an array of 64-char hex strings".to_string())?;
    if arr.len() > MAX_ADDR_HASH_FILTER {
        return Err(format!(
            "'addr_hashes' exceeds maximum length ({} > {MAX_ADDR_HASH_FILTER})",
            arr.len()
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| "'addr_hashes' entries must be hex strings".to_string())?;
        let raw = hex::decode(s).map_err(|e| format!("invalid hex in 'addr_hashes': {e}"))?;
        let hash: Hash32 = raw
            .try_into()
            .map_err(|_| "'addr_hashes' entries must be 32 bytes (64 hex chars)".to_string())?;
        out.push(hash);
    }
    Ok(Some(out))
}

fn decoded_input_json(inp: &ResolvedInput) -> serde_json::Value {
    let (amount, address, addr_version, addr_hash) = match &inp.prev_output {
        Some(out) => (
            serde_json::json!(out.amount),
            serde_json::json!(format_address(out.addr_version, &out.addr_hash)),
            serde_json::json!(out.addr_version),
            serde_json::json!(hex::encode(out.addr_hash)),
        ),
        None => (
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
    };
    serde_json::json!({
        "height": inp.outpoint.height,
        "tx_index": inp.outpoint.tx_index,
        "out_index": inp.outpoint.out_index,
        "amount": amount,
        "address": address,
        "addr_version": addr_version,
        "addr_hash": addr_hash,
    })
}

fn decoded_outputs_json(outputs: &[Output]) -> Vec<serde_json::Value> {
    outputs
        .iter()
        .enumerate()
        .map(|(index, out)| {
            serde_json::json!({
                "index": index as u32,
                "address": format_address(out.addr_version, &out.addr_hash),
                "addr_version": out.addr_version,
                "addr_hash": hex::encode(out.addr_hash),
                "amount": out.amount,
            })
        })
        .collect()
}

fn decode_block_tx_json(
    tx_index: usize,
    tx: &Transaction,
    prevouts: &HashMap<OutPoint, Output>,
) -> serde_json::Value {
    let bytes = tx.to_bytes().len();
    let is_coinbase = tx.is_coinbase();
    let (inputs, fee) = if is_coinbase {
        (Vec::new(), Some(0u64))
    } else {
        let mut resolved = Vec::with_capacity(tx.inputs.len());
        let mut total_in: u64 = 0;
        let mut all_resolved = true;
        for op in &tx.inputs {
            let prev = prevouts.get(op).cloned();
            if let Some(ref out) = prev {
                total_in = total_in.saturating_add(out.amount);
            } else {
                all_resolved = false;
            }
            resolved.push(decoded_input_json(&ResolvedInput {
                outpoint: *op,
                prev_output: prev,
            }));
        }
        let total_out: u64 = tx
            .outputs
            .iter()
            .map(|o| o.amount)
            .fold(0u64, u64::saturating_add);
        let fee = if all_resolved {
            Some(total_in.saturating_sub(total_out))
        } else {
            None
        };
        (resolved, fee)
    };
    let fee_per_byte = fee.map(|f| (f as f64) / (bytes.max(1) as f64));
    serde_json::json!({
        "txid": hex::encode(tx.txid()),
        "wtxid": hex::encode(tx.wtxid()),
        "tx_index": tx_index as u32,
        "is_coinbase": is_coinbase,
        "bytes": bytes,
        "fee": fee,
        "fee_per_byte": fee_per_byte,
        "inputs": inputs,
        "outputs": decoded_outputs_json(&tx.outputs),
    })
}

fn dispatch_rpc(
    ctx: &Arc<NodeContext>,
    req: RpcRequest,
    mine_lock: &std::sync::Mutex<()>,
) -> RpcResponse {
    if !req.params.is_object() && !req.params.is_null() {
        return err_resp("'params' must be a JSON object");
    }
    match req.method.as_str() {
        "info" => {
            let peers = ctx.peer_list();
            let connected_peers = ctx.connected_peer_count();
            let ban_count = ctx.ban_count();
            let c = ctx.chain.lock().unwrap();
            let bits = c.next_target_bits();
            let genesis_hash = c.hash_at_height(0).map(hex::encode).unwrap_or_default();
            let info = ChainInfo {
                height: c.height(),
                header_height: c.header_height(),
                tip_hash: hex::encode(c.tip_hash()),
                genesis_hash,
                mempool_len: c.mempool_len(),
                mempool_bytes: c.mempool_bytes(),
                utxo_count: c.utxo_count(),
                pruned_below_height: c.pruned_below_height(),
                next_target_bits: format!("0x{bits:08x}"),
                peers,
                connected_peers,
                ban_count,
                network: format!("{:?}", c.params.network).to_lowercase(),
                coinbase_maturity: c.params.coinbase_maturity,
                block_reward: BLOCK_REWARD,
                dust_floor: DUST_FLOOR,
                txindex: c.txindex_enabled(),
                clock_skew_warnings: c.clock_skew_warnings(),
                dsproof_count: c.dsproofs().len(),
            };
            ok_resp(serde_json::to_value(info).unwrap())
        }

        "seen_addresses" => {
            let filter = match parse_addr_hash_filter(&req.params) {
                Ok(Some(v)) => {
                    if v.is_empty() {
                        return ok_resp(serde_json::json!([]));
                    }
                    v
                }
                Ok(None) => {
                    return err_resp(
                        "missing required 'addr_hashes' array (pass an explicit list of 64-char hex address hashes)",
                    );
                }
                Err(e) => return err_resp(e),
            };
            let seen = ctx.chain.lock().unwrap().seen_addresses(&filter);
            let out: Vec<String> = seen.into_iter().map(hex::encode).collect();
            ok_resp(serde_json::to_value(out).unwrap())
        }

        "utxos" => {
            let filter = match parse_addr_hash_filter(&req.params) {
                Ok(Some(v)) => {
                    if v.is_empty() {
                        return ok_resp(serde_json::json!([]));
                    }
                    v
                }
                Ok(None) => {
                    return err_resp(
                        "missing required 'addr_hashes' array (pass an explicit list of 64-char hex address hashes)",
                    );
                }
                Err(e) => return err_resp(e),
            };
            let c = ctx.chain.lock().unwrap();
            let next_h = c.height() + 1;
            let maturity = c.params.coinbase_maturity;
            let list: Vec<SpendableUtxo> = c
                .utxos_for_addresses(&filter)
                .into_iter()
                .map(|(op, u)| {
                    let mature = !u.is_coinbase || next_h >= op.height.saturating_add(maturity);
                    SpendableUtxo {
                        outpoint: op,
                        utxo: u,
                        mature,
                    }
                })
                .collect();
            ok_resp(serde_json::to_value(list).unwrap())
        }

        "address_history" => {
            let filter = match parse_addr_hash_filter(&req.params) {
                Ok(Some(v)) => v,
                Ok(None) => Vec::new(),
                Err(e) => return err_resp(e),
            };
            let include_mempool = match req.params.get("include_mempool") {
                None | Some(serde_json::Value::Null) => true,
                Some(v) => match v.as_bool() {
                    Some(b) => b,
                    None => return err_resp("'include_mempool' must be a boolean"),
                },
            };
            let limit = match req.params.get("limit") {
                None | Some(serde_json::Value::Null) => DEFAULT_ADDRESS_HISTORY_LIMIT,
                Some(v) => match v.as_u64() {
                    Some(0) => return err_resp("'limit' must be at least 1"),
                    Some(n) => n.min(MAX_ADDRESS_HISTORY_LIMIT as u64) as usize,
                    None => return err_resp("'limit' must be a positive integer"),
                },
            };
            let offset = match req.params.get("offset") {
                None | Some(serde_json::Value::Null) => 0usize,
                Some(v) => match v.as_u64() {
                    Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
                    None => return err_resp("'offset' must be a non-negative integer"),
                },
            };
            match build_address_history(ctx, &filter, include_mempool, limit, offset) {
                Ok(entries) => ok_resp(serde_json::to_value(entries).unwrap()),
                Err(e) => err_resp(e),
            }
        }

        "mempool" => {
            let c = ctx.chain.lock().unwrap();
            let entries = c.mempool_entries();
            let total_bytes = c.mempool_bytes();
            let txs: Vec<serde_json::Value> = entries
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "txid": hex::encode(e.tx.txid()),
                        "fee": e.fee,
                        "bytes": e.size,
                        "fee_per_byte": (e.fee as f64) / (e.size.max(1) as f64),
                        "inputs": e.tx.inputs.len(),
                        "outputs": e.tx.outputs.len(),
                    })
                })
                .collect();
            ok_resp(serde_json::json!({
                "count": entries.len(),
                "bytes": total_bytes,
                "txs": txs,
            }))
        }

        "get_tx" => {
            let txid_hex = match req.params.get("txid") {
                Some(v) => match v.as_str() {
                    Some(s) => s,
                    None => return err_resp("'txid' must be a 64-char hex string"),
                },
                None => return err_resp("missing 'txid'"),
            };
            let raw_txid = match hex::decode(txid_hex) {
                Ok(b) => b,
                Err(e) => return err_resp(format!("bad txid hex: {e}")),
            };
            let txid: Hash32 = match raw_txid.try_into() {
                Ok(a) => a,
                Err(_) => return err_resp("txid must be 32 bytes (64 hex chars)"),
            };

            let c = ctx.chain.lock().unwrap();
            match c.get_tx(&txid) {
                Some(res) => {
                    let raw = res.tx.to_bytes();
                    let fee_per_byte = res.fee.map(|f| (f as f64) / (res.bytes.max(1) as f64));
                    let inputs: Vec<serde_json::Value> =
                        res.inputs.iter().map(decoded_input_json).collect();
                    let outputs = decoded_outputs_json(&res.tx.outputs);
                    ok_resp(serde_json::json!({
                        "txid": hex::encode(res.tx.txid()),
                        "wtxid": hex::encode(res.tx.wtxid()),
                        "status": if res.in_mempool { "mempool" } else { "confirmed" },
                        "confirmations": res.confirmations,
                        "block_height": res.block_height,
                        "block_hash": res.block_hash.map(hex::encode),
                        "tx_index": res.tx_index,
                        "timestamp": res.timestamp,
                        "is_coinbase": res.tx.is_coinbase(),
                        "bytes": res.bytes,
                        "fee": res.fee,
                        "fee_per_byte": fee_per_byte,
                        "double_spend_detected": res.in_mempool && c.has_dsproof_for_tx(&txid),
                        "inputs": inputs,
                        "outputs": outputs,
                        "raw_hex": hex::encode(raw),
                    }))
                }
                None => {
                    if !c.txindex_enabled() {
                        err_resp(
                            "transaction not found in mempool; start the node with --txindex to look up confirmed transactions",
                        )
                    } else {
                        err_resp(format!("transaction not found: {txid_hex}"))
                    }
                }
            }
        }

        "get_headers" => {
            let from_height = match req.params.get("from_height") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(h) => Some(h),
                    None => return err_resp("'from_height' must be a non-negative integer"),
                },
            };
            let count = match req.params.get("count") {
                None | Some(serde_json::Value::Null) => 100usize,
                Some(v) => match v.as_u64() {
                    Some(0) => return err_resp("'count' must be at least 1"),
                    Some(n) => n.min(MAX_HEADERS_RANGE as u64) as usize,
                    None => return err_resp("'count' must be a positive integer"),
                },
            };

            let c = ctx.chain.lock().unwrap();
            let tip_height = c.height();
            let start_height =
                from_height.unwrap_or_else(|| tip_height.saturating_sub(count as u64 - 1));
            let items = c.headers_range(start_height, count);
            let headers: Vec<serde_json::Value> = items
                .into_iter()
                .map(|(height, header, tx_count, bytes)| {
                    let work = work_from_bits(header.target_bits).unwrap_or(U256::ONE);
                    serde_json::json!({
                        "height": height,
                        "hash": hex::encode(header.block_hash()),
                        "prev_hash": hex::encode(header.prev_hash),
                        "merkle_root": hex::encode(header.merkle_root),
                        "timestamp": header.timestamp,
                        "target_bits": format!("0x{:08x}", header.target_bits),
                        "nonce": header.nonce,
                        "work": hex::encode(work.to_be_bytes()),
                        "tx_count": tx_count,
                        "bytes": bytes,
                    })
                })
                .collect();
            ok_resp(serde_json::json!({
                "tip_height": tip_height,
                "headers": headers,
            }))
        }

        "get_block" => {
            let height_param = match req.params.get("height") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(h) => Some(h),
                    None => return err_resp("'height' must be a non-negative integer"),
                },
            };
            let hash_param = match req.params.get("hash") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => match v.as_str() {
                    Some(s) => Some(s),
                    None => return err_resp("'hash' must be a 64-char hex string"),
                },
            };
            let verbose = match req.params.get("verbose") {
                None | Some(serde_json::Value::Null) => false,
                Some(v) => match v.as_bool() {
                    Some(b) => b,
                    None => return err_resp("'verbose' must be a boolean"),
                },
            };

            let c = ctx.chain.lock().unwrap();
            let (block, resolved_height) = if let Some(h) = height_param {
                match c.get_block_by_height(h) {
                    Some(b) => (b, Some(h)),
                    None => {
                        if h < c.pruned_below_height() && c.get_header_by_height(h).is_some() {
                            return err_resp(format!(
                                "block at height {h} has been pruned (pruned_below_height={})",
                                c.pruned_below_height()
                            ));
                        }
                        return err_resp(format!("block not found at height {h}"));
                    }
                }
            } else if let Some(hhex) = hash_param {
                let raw = match hex::decode(hhex) {
                    Ok(b) => b,
                    Err(e) => return err_resp(format!("bad block hash hex: {e}")),
                };
                let hash: Hash32 = match raw.try_into() {
                    Ok(a) => a,
                    Err(_) => return err_resp("block hash must be 32 bytes (64 hex chars)"),
                };
                match c.get_block(&hash) {
                    Some(b) => {
                        let bh = b.transactions.first().and_then(|t| t.coinbase_height);
                        (b, bh)
                    }
                    None => return err_resp(format!("block not found for hash {hhex}")),
                }
            } else {
                return err_resp("provide either 'height' or 'hash'");
            };

            let raw = block.to_bytes();
            let txids: Vec<String> = block
                .transactions
                .iter()
                .map(|t| hex::encode(t.txid()))
                .collect();
            let mut resp = serde_json::json!({
                "height": resolved_height,
                "hash": hex::encode(block.header.block_hash()),
                "prev_hash": hex::encode(block.header.prev_hash),
                "merkle_root": hex::encode(block.header.merkle_root),
                "timestamp": block.header.timestamp,
                "target_bits": format!("0x{:08x}", block.header.target_bits),
                "nonce": block.header.nonce,
                "tx_count": block.transactions.len(),
                "bytes": raw.len(),
                "txids": txids,
                "raw_hex": hex::encode(&raw),
            });
            if verbose {
                let prevouts = c.resolve_block_prevouts(&block);
                let txs: Vec<serde_json::Value> = block
                    .transactions
                    .iter()
                    .enumerate()
                    .map(|(idx, tx)| decode_block_tx_json(idx, tx, &prevouts))
                    .collect();
                resp.as_object_mut()
                    .unwrap()
                    .insert("txs".to_string(), serde_json::Value::Array(txs));
            }
            ok_resp(resp)
        }

        "get_block_template" => {
            let addr_str = match req.params.get("address").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => return err_resp("missing address"),
            };
            let active_net = ctx.chain.lock().unwrap().params.network;
            let (ver, reward_hash, _) = match parse_address_for_network(addr_str, active_net) {
                Ok(v) => v,
                Err(e) => return err_resp(e),
            };
            let (mut block, seed, height) = match ctx
                .chain
                .lock()
                .unwrap()
                .try_build_block_template_to(ver, reward_hash)
            {
                Ok(v) => v,
                Err(e) => return err_resp(e.to_string()),
            };
            // Randomize the 64-bit starting nonce per template so multiple LAN rigs calling
            // `get_block_template` (even with the same payout address) never duplicate work.
            block.header.nonce = random_start_nonce();
            let raw = block.to_bytes();
            ok_resp(serde_json::json!({
                "height": height,
                "prev_hash": hex::encode(block.header.prev_hash),
                "merkle_root": hex::encode(block.header.merkle_root),
                "timestamp": block.header.timestamp,
                "target_bits": format!("0x{:08x}", block.header.target_bits),
                "target_bits_u32": block.header.target_bits,
                "seed_hash": hex::encode(seed),
                "tx_count": block.transactions.len(),
                "header_hex": hex::encode(block.header.to_bytes()),
                "block_hex": hex::encode(&raw),
            }))
        }

        "submit_block" => {
            let block_hex = match req.params.get("block_hex").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => return err_resp("missing block_hex"),
            };
            if block_hex.len() > MAX_BLOCK_SIZE * 2 {
                return err_resp(format!(
                    "block_hex exceeds 1 MB hard limit ({} > {})",
                    block_hex.len(),
                    MAX_BLOCK_SIZE * 2
                ));
            }
            let raw = match hex::decode(block_hex) {
                Ok(b) => b,
                Err(e) => return err_resp(format!("bad block hex: {e}")),
            };
            if raw.len() > MAX_BLOCK_SIZE {
                return err_resp(format!(
                    "block exceeds 1 MB hard limit ({} > {MAX_BLOCK_SIZE})",
                    raw.len()
                ));
            }
            let block = match Block::from_bytes(&raw) {
                Ok(b) => b,
                Err(e) => return err_resp(format!("decode block failed: {e}")),
            };
            match ctx.submit_local_block(block.clone()) {
                Ok((height, became_tip)) => ok_resp(serde_json::json!({
                    "height": height,
                    "hash": hex::encode(block.header.block_hash()),
                    "became_tip": became_tip,
                })),
                Err(e) => err_resp(e.to_string()),
            }
        }

        "submit_tx" => {
            let tx_hex = match req.params.get("tx_hex").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => return err_resp("missing tx_hex"),
            };
            let fast_fluff = match req.params.get("fast_fluff") {
                None | Some(serde_json::Value::Null) => false,
                Some(v) => match v.as_bool() {
                    Some(b) => b,
                    None => return err_resp("'fast_fluff' must be a boolean"),
                },
            };
            if tx_hex.len() > MAX_TX_SIZE * 2 {
                return err_resp(format!("tx_hex exceeds MAX_TX_SIZE ({MAX_TX_SIZE} bytes)"));
            }
            let raw = match hex::decode(tx_hex) {
                Ok(b) => b,
                Err(e) => return err_resp(format!("bad tx hex: {e}")),
            };
            if raw.len() > MAX_TX_SIZE {
                return err_resp(format!(
                    "tx exceeds MAX_TX_SIZE ({} > {MAX_TX_SIZE})",
                    raw.len()
                ));
            }
            let tx = match Transaction::from_bytes(&raw) {
                Ok(t) => t,
                Err(e) => return err_resp(format!("decode tx failed: {e}")),
            };
            let (res, dsproofs) = {
                let mut c = ctx.chain.lock().unwrap();
                let res = c.add_to_mempool(tx.clone());
                let dsproofs = c.take_pending_dsproofs();
                (res, dsproofs)
            };
            for proof in dsproofs {
                ctx.broadcast_dsproof(&proof, None);
            }
            match res {
                Ok((txid, fee)) => {
                    // Originate in Dandelion++ stem phase by default, or immediate fluff for 0-conf POS.
                    ctx.relay_tx(&tx, !fast_fluff);
                    ok_resp(serde_json::json!({
                        "txid": hex::encode(txid),
                        "fee": fee,
                        "bytes": raw.len(),
                        "fast_fluff": fast_fluff,
                    }))
                }
                Err(e) => err_resp(e.to_string()),
            }
        }

        "bump_tx" => {
            let bump_hex = match req.params.get("bump_hex").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => return err_resp("missing bump_hex"),
            };
            if bump_hex.len() > MAX_TX_BUMP_LEN * 2 {
                return err_resp(format!(
                    "bump_hex exceeds MAX_TX_BUMP_LEN ({MAX_TX_BUMP_LEN} bytes)"
                ));
            }
            let raw = match hex::decode(bump_hex) {
                Ok(b) => b,
                Err(e) => return err_resp(format!("bad bump hex: {e}")),
            };
            if raw.len() > MAX_TX_BUMP_LEN {
                return err_resp(format!(
                    "bump exceeds MAX_TX_BUMP_LEN ({} > {MAX_TX_BUMP_LEN})",
                    raw.len()
                ));
            }
            let bump = match TxBump::from_bytes(&raw) {
                Ok(b) => b,
                Err(e) => return err_resp(format!("decode TxBump failed: {e}")),
            };
            let tx_bytes = bump.tx.to_bytes().len();
            let (res, dsproofs) = {
                let mut c = ctx.chain.lock().unwrap();
                let res = c.add_rbf_bump(bump.clone());
                let dsproofs = c.take_pending_dsproofs();
                (res, dsproofs)
            };
            for proof in dsproofs {
                ctx.broadcast_dsproof(&proof, None);
            }
            match res {
                Ok((txid, fee, replaced)) => {
                    ctx.relay_tx_bump(&bump, &replaced, None);
                    let replaced_hex: Vec<String> = replaced.into_iter().map(hex::encode).collect();
                    ok_resp(serde_json::json!({
                        "txid": hex::encode(txid),
                        "fee": fee,
                        "bytes": tx_bytes,
                        "replaced_txids": replaced_hex,
                    }))
                }
                Err(e) => err_resp(e.to_string()),
            }
        }

        "dsproofs" => {
            let proofs = ctx.chain.lock().unwrap().dsproofs();
            let list: Vec<serde_json::Value> = proofs
                .into_iter()
                .map(|p| {
                    serde_json::json!({
                        "outpoint": format!("{}:{}:{}", p.outpoint.height, p.outpoint.tx_index, p.outpoint.out_index),
                        "original_txid": hex::encode(p.original_txid),
                        "conflicting_txid": hex::encode(p.conflicting_tx.txid()),
                    })
                })
                .collect();
            ok_resp(serde_json::to_value(list).unwrap())
        }

        "mine" => {
            let addr_str = match req.params.get("address").and_then(|v| v.as_str()) {
                Some(s) => s,
                None => return err_resp("missing address"),
            };
            let active_net = ctx.chain.lock().unwrap().params.network;
            let (ver, reward_hash, _) = match parse_address_for_network(addr_str, active_net) {
                Ok(v) => v,
                Err(e) => return err_resp(e),
            };
            let count = match req.params.get("blocks") {
                None | Some(serde_json::Value::Null) => 1u64,
                Some(v) => match v.as_u64() {
                    Some(n) if (1..=100).contains(&n) => n,
                    _ => return err_resp("'blocks' must be an integer between 1 and 100"),
                },
            };
            let threads = match req.params.get("threads") {
                None | Some(serde_json::Value::Null) => 1usize,
                Some(v) => match v.as_u64() {
                    Some(n) if (1..=64).contains(&n) => n as usize,
                    _ => return err_resp("'threads' must be an integer between 1 and 64"),
                },
            };
            let full_mem = match req.params.get("full_mem") {
                None | Some(serde_json::Value::Null) => false,
                Some(v) => match v.as_bool() {
                    Some(b) => b,
                    None => return err_resp("'full_mem' must be a boolean"),
                },
            };
            let Ok(_mine_guard) = mine_lock.try_lock() else {
                return err_resp("another RPC mine operation is already in progress");
            };
            let mode = if full_mem {
                RandomXMode::FullMemory
            } else {
                RandomXMode::Light
            };

            let mut miner = RandomXMiner::new(mode);
            let mut mined = Vec::new();
            for _ in 0..count {
                if ctx.is_shutdown() {
                    return err_resp("node is shutting down");
                }
                // Build template under short lock, search nonce across worker threads without holding chain lock.
                let (mut block, seed, _next_h) = match ctx
                    .chain
                    .lock()
                    .unwrap()
                    .try_build_block_template_to(ver, reward_hash)
                {
                    Ok(v) => v,
                    Err(e) => return err_resp(e.to_string()),
                };
                let cancel = Arc::new(AtomicBool::new(false));
                let watcher_done = Arc::new(AtomicBool::new(false));
                let w_ctx = Arc::clone(ctx);
                let w_cancel = Arc::clone(&cancel);
                let w_done = Arc::clone(&watcher_done);
                let watcher = thread::spawn(move || {
                    while !w_done.load(Ordering::Relaxed) {
                        if w_ctx.is_shutdown() {
                            w_cancel.store(true, Ordering::Relaxed);
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                });
                let hash_counter = Arc::new(AtomicU64::new(0));
                let solved_res = miner.mine_header(
                    seed,
                    block.header.clone(),
                    threads,
                    Arc::clone(&cancel),
                    Arc::clone(&hash_counter),
                );
                watcher_done.store(true, Ordering::Relaxed);
                let _ = watcher.join();
                let solved = match solved_res {
                    Ok(Some((hdr, _hash))) => hdr,
                    Ok(None) => return err_resp("mining cancelled"),
                    Err(e) => return err_resp(e.to_string()),
                };
                block.header = solved;
                let hashes = hash_counter.load(Ordering::Relaxed);
                match ctx.submit_local_block(block.clone()) {
                    Ok((height, _became_tip)) => {
                        mined.push(serde_json::json!({
                            "height": height,
                            "hash": hex::encode(block.header.block_hash()),
                            "txs": block.transactions.len(),
                            "bytes": block.to_bytes().len(),
                            "hashes": hashes,
                            "threads": threads,
                            "full_mem": full_mem,
                        }));
                    }
                    Err(e) => return err_resp(e.to_string()),
                }
            }
            ok_resp(serde_json::json!({ "mined": mined }))
        }

        "add_peer" => {
            let peer = req
                .params
                .get("peer")
                .or_else(|| req.params.get("address"))
                .and_then(|v| v.as_str());
            let Some(peer_addr) = peer else {
                return err_resp("missing 'peer' address");
            };
            match ctx.add_peer(peer_addr) {
                Ok(()) => ok_resp(serde_json::json!({
                    "peer": peer_addr.trim(),
                    "added": true,
                })),
                Err(e) => err_resp(e),
            }
        }

        "peers" => ok_resp(serde_json::to_value(ctx.peer_infos()).unwrap()),

        "ban_list" => ok_resp(serde_json::to_value(ctx.ban_list()).unwrap()),

        other => err_resp(format!("unknown RPC method: {other}")),
    }
}

// ---------------------------------------------------------------------------
// Minimal std-only HTTP JSON-RPC client
// ---------------------------------------------------------------------------

/// Call a Scruple JSON-RPC endpoint with optional `.cookie` authentication token
/// using the default 300-second read timeout.
pub fn call_rpc(
    rpc_addr: &str,
    method: &str,
    params: serde_json::Value,
    cookie: Option<&str>,
) -> Result<serde_json::Value, String> {
    call_rpc_with_timeout(
        rpc_addr,
        method,
        params,
        cookie,
        Some(Duration::from_secs(300)),
    )
}

/// Call a Scruple JSON-RPC endpoint with optional `.cookie` authentication token and
/// an explicit read timeout (`None` disables the read timeout, useful for long-running
/// synchronous RPCs such as `mine` on high-difficulty networks).
pub fn call_rpc_with_timeout(
    rpc_addr: &str,
    method: &str,
    params: serde_json::Value,
    cookie: Option<&str>,
    timeout: Option<Duration>,
) -> Result<serde_json::Value, String> {
    let addr = rpc_addr
        .strip_prefix("http://")
        .unwrap_or(rpc_addr)
        .trim_end_matches('/');

    let mut stream = if let Ok(mut addrs) = addr.to_socket_addrs() {
        let sock = addrs
            .next()
            .ok_or_else(|| format!("failed to resolve RPC address {addr}"))?;
        TcpStream::connect_timeout(&sock, Duration::from_secs(5))
            .map_err(|e| format!("failed to connect to node at {addr}: {e}"))?
    } else {
        TcpStream::connect(addr).map_err(|e| format!("failed to connect to node at {addr}: {e}"))?
    };

    stream
        .set_read_timeout(timeout)
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;

    let req = RpcRequest {
        method: method.to_string(),
        params,
    };
    let body = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    let auth_line = match cookie {
        Some(c) => format!("X-Scruple-Cookie: {}\r\n", c.trim()),
        None => String::new(),
    };
    let http = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_line}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(http.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let (headers, json_body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status_line = headers.lines().next().unwrap_or("");
    let resp: RpcResponse = serde_json::from_str(json_body)
        .map_err(|e| format!("bad RPC response JSON ({status_line}): {e}"))?;
    if resp.ok {
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| format!("RPC error ({status_line})")))
    }
}

// ---------------------------------------------------------------------------
// Continuous headless solo miner client (get_block_template + submit_block)
// ---------------------------------------------------------------------------

/// Configuration for [`run_continuous_miner`].
#[derive(Debug, Clone)]
pub struct ContinuousMineConfig {
    pub rpc_addr: String,
    pub cookie: Option<String>,
    /// Optional path to a `.cookie`/token file that the miner automatically reloads if the node
    /// restarts and rotates its cookie (returning HTTP 401 `unauthorized`).
    pub cookie_path: Option<PathBuf>,
    pub reward_address: String,
    pub threads: usize,
    pub full_mem: bool,
    /// Optional cap on accepted blocks before stopping cleanly (`None` = run until `stop` is set).
    pub max_blocks: Option<u64>,
    /// How frequently the background tip watcher polls `info` to cancel stale templates (default 2s).
    pub poll_interval: Duration,
    /// How frequently live hashrate stats are printed to stderr (default 5s).
    pub stats_interval: Duration,
    pub idle_max_load_percent: Option<u8>,
}

/// Summary statistics returned when [`run_continuous_miner`] stops cleanly.
#[derive(Debug, Clone, Default)]
pub struct ContinuousMineStats {
    pub blocks_found: u64,
    pub total_hashes: u64,
    pub stale_restarts: u64,
}

fn sleep_interruptible(dur: Duration, stop: &AtomicBool, extra_stop: Option<&AtomicBool>) {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if stop.load(Ordering::Relaxed)
            || extra_stop
                .map(|b| b.load(Ordering::Relaxed))
                .unwrap_or(false)
        {
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        thread::sleep(rem.min(Duration::from_millis(100)));
    }
}

/// Run a continuous local multi-threaded RandomX solo miner against a Scruple node's JSON-RPC
/// (`get_block_template` + `submit_block`), with a background tip watcher polling `info` every
/// `poll_interval` (default 2s) to cancel stale templates immediately and live H/s reporting.
///
/// Shuts down cleanly as soon as `stop` becomes `true` (or `max_blocks` accepted blocks are found).
pub fn run_continuous_miner(
    config: &ContinuousMineConfig,
    stop: Arc<AtomicBool>,
) -> Result<ContinuousMineStats, String> {
    run_continuous_miner_with_payout(config, stop, |_height, _used_addr| Ok(None))
}

fn try_reload_cookie(
    cookie_path: Option<&Path>,
    active_cookie: &Mutex<Option<String>>,
) -> Result<bool, String> {
    let Some(path) = cookie_path else {
        return Ok(false);
    };
    let fresh = read_rpc_cookie_file(path)?;
    let mut guard = active_cookie.lock().unwrap();
    if guard.as_deref() != Some(fresh.as_str()) {
        *guard = Some(fresh);
        Ok(true)
    } else {
        Ok(false)
    }
}

fn current_cookie(active_cookie: &Mutex<Option<String>>) -> Option<String> {
    active_cookie.lock().unwrap().clone()
}

/// Run a continuous local multi-threaded RandomX solo miner with a per-block payout rotation
/// callback.
///
/// Each time a mined block is accepted via `submit_block`, `on_block_found(accepted_height,
/// used_address)` is called. Returning `Ok(Some(next_address))` switches subsequent block
/// templates immediately to `next_address`; returning `Ok(None)` keeps the current payout address.
///
/// `on_block_found` is NEVER called on stale-tip refreshes, rejected blocks, transient RPC errors,
/// or clean shutdown without a found block, so fresh wallet addresses are never burned unnecessarily.
pub fn run_continuous_miner_with_payout<F>(
    config: &ContinuousMineConfig,
    stop: Arc<AtomicBool>,
    mut on_block_found: F,
) -> Result<ContinuousMineStats, String>
where
    F: FnMut(u64, &str) -> Result<Option<String>, String>,
{
    parse_address(&config.reward_address)?;
    if config.max_blocks == Some(0) {
        return Err("max_blocks must be >= 1".into());
    }

    let threads = config.threads.clamp(1, 64);
    let mode = if config.full_mem {
        RandomXMode::FullMemory
    } else {
        RandomXMode::Light
    };
    let mode_label = if config.full_mem {
        "Full-Memory 2 GB"
    } else {
        "Light 256 MB"
    };
    let poll_interval = config.poll_interval.max(Duration::from_millis(200));
    let stats_interval = config.stats_interval.max(Duration::from_secs(1));

    let mut current_reward_address = config.reward_address.clone();
    let initial_cookie = match (&config.cookie, &config.cookie_path) {
        (Some(c), _) => Some(c.clone()),
        (None, Some(path)) => Some(read_rpc_cookie_file(path)?),
        (None, None) => None,
    };
    let active_cookie = Arc::new(Mutex::new(initial_cookie));

    eprintln!(
        "[miner] starting continuous solo miner -> rpc={} addr={} threads={} mode={mode_label}",
        config.rpc_addr, current_reward_address, threads
    );

    let mut miner = RandomXMiner::new(mode);
    miner.set_idle_gate(
        config
            .idle_max_load_percent
            .map(crate::idle::IdleGate::start),
    );
    let hash_counter = Arc::new(AtomicU64::new(0));
    let blocks_found = Arc::new(AtomicU64::new(0));
    let current_height = Arc::new(AtomicU64::new(0));
    let initializing = Arc::new(AtomicBool::new(false));
    let miner_done = Arc::new(AtomicBool::new(false));

    // Background live hashrate reporter (joined before returning).
    let stats_handle = {
        let stop_s = Arc::clone(&stop);
        let done_s = Arc::clone(&miner_done);
        let hc_s = Arc::clone(&hash_counter);
        let bf_s = Arc::clone(&blocks_found);
        let h_s = Arc::clone(&current_height);
        let init_s = Arc::clone(&initializing);
        thread::spawn(move || {
            let mut last_hashes = 0u64;
            let mut last_tick = Instant::now();
            while !stop_s.load(Ordering::Relaxed) && !done_s.load(Ordering::Relaxed) {
                sleep_interruptible(Duration::from_millis(200), &stop_s, Some(&done_s));
                if stop_s.load(Ordering::Relaxed) || done_s.load(Ordering::Relaxed) {
                    break;
                }
                let elapsed = last_tick.elapsed();
                if elapsed >= stats_interval {
                    let now_hashes = hc_s.load(Ordering::Relaxed);
                    let delta = now_hashes.saturating_sub(last_hashes);
                    let hps = (delta as f64) / elapsed.as_secs_f64();
                    let height = h_s.load(Ordering::Relaxed);
                    let found = bf_s.load(Ordering::Relaxed);
                    if init_s.load(Ordering::Relaxed) {
                        eprintln!(
                            "[miner] initializing RandomX dataset... (height={height}, blocks_found={found})"
                        );
                    } else {
                        eprintln!(
                            "[miner] height={height}  hashrate={hps:.1} H/s  total_hashes={now_hashes}  blocks_found={found}"
                        );
                    }
                    last_hashes = now_hashes;
                    last_tick = Instant::now();
                }
            }
        })
    };

    let mut stats = ContinuousMineStats::default();
    let mut last_seed: Option<Hash32> = None;
    let mut fatal_err: Option<String> = None;
    let mut unauth_retries: u32 = 0;

    while !stop.load(Ordering::Relaxed) {
        if let Some(max) = config.max_blocks {
            if stats.blocks_found >= max {
                break;
            }
        }

        let cookie_now = current_cookie(&active_cookie);
        let tpl = match call_rpc(
            &config.rpc_addr,
            "get_block_template",
            serde_json::json!({ "address": &current_reward_address }),
            cookie_now.as_deref(),
        ) {
            Ok(v) => {
                unauth_retries = 0;
                v
            }
            Err(e) => {
                if e.contains("unauthorized") {
                    if let Some(ref path) = config.cookie_path {
                        match try_reload_cookie(Some(path.as_path()), &active_cookie) {
                            Ok(true) => {
                                eprintln!(
                                    "[miner] reloaded updated RPC cookie from {}; retrying...",
                                    path.display()
                                );
                                unauth_retries = 0;
                                continue;
                            }
                            Ok(false) | Err(_) => {
                                unauth_retries += 1;
                                if unauth_retries <= MAX_COOKIE_RELOAD_RETRIES {
                                    let wait = poll_interval.min(Duration::from_secs(2));
                                    eprintln!(
                                        "[miner] RPC unauthorized (cookie reload {unauth_retries}/{MAX_COOKIE_RELOAD_RETRIES} from {}); retrying...",
                                        path.display()
                                    );
                                    sleep_interruptible(wait, &stop, None);
                                    continue;
                                }
                            }
                        }
                    }
                    fatal_err = Some(format!("get_block_template failed: {e}"));
                    break;
                }
                if e.contains("invalid") || e.contains("missing") {
                    fatal_err = Some(format!("get_block_template failed: {e}"));
                    break;
                }
                eprintln!("[miner] get_block_template error: {e}; retrying in 2s...");
                sleep_interruptible(Duration::from_secs(2), &stop, None);
                continue;
            }
        };

        let height = tpl["height"].as_u64().unwrap_or(0);
        let prev_hash_hex = tpl["prev_hash"].as_str().unwrap_or("").to_string();
        let seed_hex = tpl["seed_hash"].as_str().unwrap_or("");
        let block_hex = tpl["block_hex"].as_str().unwrap_or("");

        let seed_raw = match hex::decode(seed_hex) {
            Ok(b) => b,
            Err(e) => {
                fatal_err = Some(format!("invalid seed_hash in template: {e}"));
                break;
            }
        };
        let seed: Hash32 = match seed_raw.try_into() {
            Ok(s) => s,
            Err(_) => {
                fatal_err = Some("template seed_hash is not 32 bytes".into());
                break;
            }
        };
        let block_raw = match hex::decode(block_hex) {
            Ok(b) => b,
            Err(e) => {
                fatal_err = Some(format!("invalid block_hex in template: {e}"));
                break;
            }
        };
        let mut block = match Block::from_bytes(&block_raw) {
            Ok(b) => b,
            Err(e) => {
                fatal_err = Some(format!("failed to decode template block: {e}"));
                break;
            }
        };

        current_height.store(height, Ordering::Relaxed);

        if last_seed != Some(seed) {
            if config.full_mem {
                eprintln!(
                    "[miner] initializing RandomX Full-Memory dataset (~2 GB) for seed {}..",
                    &seed_hex[..seed_hex.len().min(12)]
                );
            }
            initializing.store(true, Ordering::Relaxed);
            if let Err(e) = miner.ensure_seed(seed) {
                initializing.store(false, Ordering::Relaxed);
                fatal_err = Some(format!("RandomX initialization failed: {e}"));
                break;
            }
            initializing.store(false, Ordering::Relaxed);
            last_seed = Some(seed);
        }

        if stop.load(Ordering::Relaxed) {
            break;
        }

        // Background tip & template-freshness watcher: polls `info` every `poll_interval`,
        // checks `stop` every 100ms, and refreshes templates every 45s to pick up new mempool fees
        // and keep block timestamps fresh during long mining rounds.
        let template_cancel = Arc::new(AtomicBool::new(false));
        let stale_flag = Arc::new(AtomicBool::new(false));
        let watcher_done = Arc::new(AtomicBool::new(false));
        let watcher_handle = {
            let cancel_w = Arc::clone(&template_cancel);
            let stale_w = Arc::clone(&stale_flag);
            let done_w = Arc::clone(&watcher_done);
            let stop_w = Arc::clone(&stop);
            let rpc_w = config.rpc_addr.clone();
            let cookie_w = Arc::clone(&active_cookie);
            let cookie_path_w = config.cookie_path.clone();
            let expected_tip = prev_hash_hex.clone();
            thread::spawn(move || {
                let template_started = Instant::now();
                let refresh_interval = Duration::from_secs(45);
                let mut last_poll = Instant::now();
                while !done_w.load(Ordering::Relaxed) {
                    if stop_w.load(Ordering::Relaxed) {
                        cancel_w.store(true, Ordering::SeqCst);
                        break;
                    }
                    if template_started.elapsed() >= refresh_interval {
                        cancel_w.store(true, Ordering::SeqCst);
                        break;
                    }
                    if last_poll.elapsed() >= poll_interval {
                        last_poll = Instant::now();
                        let cur_tok = current_cookie(&cookie_w);
                        match call_rpc(&rpc_w, "info", serde_json::json!({}), cur_tok.as_deref()) {
                            Ok(info_val) => {
                                if let Some(tip) = info_val.get("tip_hash").and_then(|v| v.as_str())
                                {
                                    if !expected_tip.is_empty() && tip != expected_tip {
                                        eprintln!(
                                            "[miner] tip changed ({}.. -> {}..); refreshing template for height {height}",
                                            &expected_tip[..expected_tip.len().min(12)],
                                            &tip[..tip.len().min(12)]
                                        );
                                        stale_w.store(true, Ordering::SeqCst);
                                        cancel_w.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                }
                            }
                            Err(e) if e.contains("unauthorized") => {
                                if let Some(ref p) = cookie_path_w {
                                    if matches!(
                                        try_reload_cookie(Some(p.as_path()), &cookie_w),
                                        Ok(true)
                                    ) {
                                        eprintln!(
                                            "[miner] watcher reloaded updated RPC cookie from {}",
                                            p.display()
                                        );
                                    }
                                }
                            }
                            Err(_) => {}
                        }
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            })
        };

        // Always draw a fresh random 64-bit starting nonce locally (in addition to
        // `get_block_template`) so multi-rig LAN mining never duplicates work even against
        // older nodes that return `nonce: 0`.
        block.header.nonce = random_start_nonce();

        let solved = miner.mine_header(
            seed,
            block.header.clone(),
            threads,
            Arc::clone(&template_cancel),
            Arc::clone(&hash_counter),
        );

        watcher_done.store(true, Ordering::SeqCst);
        let _ = watcher_handle.join();

        match solved {
            Ok(Some((solved_hdr, pow_hash))) => {
                block.header = solved_hdr;
                let block_hash_hex = hex::encode(block.header.block_hash());
                let block_hex_payload = hex::encode(block.to_bytes());
                let submit_cookie = current_cookie(&active_cookie);
                let submit_res = match call_rpc(
                    &config.rpc_addr,
                    "submit_block",
                    serde_json::json!({ "block_hex": &block_hex_payload }),
                    submit_cookie.as_deref(),
                ) {
                    Err(e) if e.contains("unauthorized") && config.cookie_path.is_some() => {
                        if let Some(ref path) = config.cookie_path {
                            if matches!(
                                try_reload_cookie(Some(path.as_path()), &active_cookie),
                                Ok(true)
                            ) {
                                eprintln!(
                                    "[miner] reloaded updated RPC cookie from {}; retrying submit_block...",
                                    path.display()
                                );
                                let fresh_cookie = current_cookie(&active_cookie);
                                call_rpc(
                                    &config.rpc_addr,
                                    "submit_block",
                                    serde_json::json!({ "block_hex": &block_hex_payload }),
                                    fresh_cookie.as_deref(),
                                )
                            } else {
                                Err(e)
                            }
                        } else {
                            Err(e)
                        }
                    }
                    other => other,
                };
                match submit_res {
                    Ok(resp) => {
                        stats.blocks_found += 1;
                        blocks_found.store(stats.blocks_found, Ordering::Relaxed);
                        let became_tip = resp
                            .get("became_tip")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let accepted_h = resp
                            .get("height")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(height);
                        eprintln!(
                            "[miner] FOUND BLOCK! height={accepted_h} hash={}.. pow={}.. payout={} became_tip={became_tip} (total_found={})",
                            &block_hash_hex[..16],
                            hex::encode(&pow_hash[..8]),
                            current_reward_address,
                            stats.blocks_found
                        );
                        match on_block_found(accepted_h, &current_reward_address) {
                            Ok(Some(next_addr)) => {
                                if let Err(e) = parse_address(&next_addr) {
                                    fatal_err = Some(format!(
                                        "invalid rotated payout address {next_addr:?}: {e}"
                                    ));
                                    break;
                                }
                                if next_addr != current_reward_address {
                                    eprintln!("[miner] rotated next payout address -> {next_addr}");
                                }
                                current_reward_address = next_addr;
                            }
                            Ok(None) => {}
                            Err(e) => {
                                fatal_err = Some(format!(
                                    "failed to rotate mining payout address after block #{accepted_h}: {e}"
                                ));
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("[miner] submit_block rejected (stale/orphan): {e}");
                    }
                }
            }
            Ok(None) => {
                if stale_flag.load(Ordering::Relaxed) {
                    stats.stale_restarts += 1;
                }
            }
            Err(e) => {
                fatal_err = Some(format!("RandomX mining error: {e}"));
                break;
            }
        }
    }

    miner_done.store(true, Ordering::SeqCst);
    let _ = stats_handle.join();

    if let Some(err) = fatal_err {
        return Err(err);
    }

    stats.total_hashes = hash_counter.load(Ordering::Relaxed);
    eprintln!(
        "[miner] stopped cleanly (blocks_found={}, total_hashes={}, stale_restarts={})",
        stats.blocks_found, stats.total_hashes, stats.stale_restarts
    );
    Ok(stats)
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::chain::ChainState;
    use crate::params::{Network, NetworkParams};

    fn temp_dir(label: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let rand_id: u64 = rand::random();
        p.push(format!("scruple_rpc_test_{label}_{rand_id:016x}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn encode_base64(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn cookie_auth_rejects_missing_or_wrong_and_accepts_valid() {
        let dir = temp_dir("cookie_auth");
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();

        assert_eq!(cookie.len(), 64);
        assert_eq!(read_rpc_cookie(&dir).unwrap(), cookie);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(RPC_COOKIE_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let addr_str = addr.to_string();

        // Missing cookie -> rejected.
        let err = call_rpc(&addr_str, "info", serde_json::json!({}), None).unwrap_err();
        assert!(err.contains("unauthorized"), "unexpected error: {err}");

        // Wrong cookie -> rejected.
        let err = call_rpc(
            &addr_str,
            "info",
            serde_json::json!({}),
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .unwrap_err();
        assert!(err.contains("unauthorized"), "unexpected error: {err}");

        // Valid X-Scruple-Cookie -> accepted!
        let info_val = call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap();
        let info: ChainInfo = serde_json::from_value(info_val).unwrap();
        assert_eq!(info.height, 0);
        assert_eq!(info.ban_count, 0);
        assert_eq!(info.mempool_bytes, 0);
        assert_eq!(info.pruned_below_height, 0);

        // Valid HTTP Basic auth (`__cookie__:<cookie>`) -> accepted!
        let basic = encode_base64(format!("__cookie__:{cookie}").as_bytes());
        let body = r#"{"method":"ban_list","params":{}}"#;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {addr_str}\r\nAuthorization: Basic {basic}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("\"ok\":true"), "resp={resp}");

        // Oversized Content-Length -> rejected with 413 without hanging!
        let big_req = format!(
            "POST / HTTP/1.1\r\nHost: {addr_str}\r\nX-Scruple-Cookie: {cookie}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_RPC_BODY_LEN + 1
        );
        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.write_all(big_req.as_bytes()).unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 413"), "resp2={resp2}");

        // Additional RPC endpoints smoke check.
        let mp = call_rpc(&addr_str, "mempool", serde_json::json!({}), Some(&cookie)).unwrap();
        assert_eq!(mp["count"], 0);
        let gb = call_rpc(
            &addr_str,
            "get_block",
            serde_json::json!({ "height": 0 }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(gb["height"], 0);
        let peers = call_rpc(&addr_str, "peers", serde_json::json!({}), Some(&cookie)).unwrap();
        assert!(peers.is_array());

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_block_template_and_submit_block_roundtrip() {
        let dir = temp_dir("gbt_submit");
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let addr_str = addr.to_string();

        let reward_addr = format!("xsl1:{}", hex::encode([0x42u8; 32]));
        let tpl = call_rpc(
            &addr_str,
            "get_block_template",
            serde_json::json!({ "address": reward_addr }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(tpl["height"], 1);
        let seed_bytes: Hash32 = hex::decode(tpl["seed_hash"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let raw_block = hex::decode(tpl["block_hex"].as_str().unwrap()).unwrap();
        let mut block = Block::from_bytes(&raw_block).unwrap();

        // Solve externally using RandomXMiner just like an external CPU miner / P2Pool!
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        let cancel = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let (solved_hdr, _) = miner
            .mine_header(seed_bytes, block.header.clone(), 1, cancel, counter)
            .unwrap()
            .unwrap();
        block.header = solved_hdr;

        let sub = call_rpc(
            &addr_str,
            "submit_block",
            serde_json::json!({ "block_hex": hex::encode(block.to_bytes()) }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(sub["height"], 1);
        assert_eq!(sub["became_tip"], true);

        let by_h = call_rpc(
            &addr_str,
            "get_block",
            serde_json::json!({ "height": 1 }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(by_h["hash"], sub["hash"]);

        let by_hash = call_rpc(
            &addr_str,
            "get_block",
            serde_json::json!({ "hash": sub["hash"] }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(by_hash["height"], 1);

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_parsing_early_auth_and_cookie_perms_atomic() {
        let dir = temp_dir("http_hardening");
        // Pre-create a permissive 0644 .cookie file; generate_rpc_cookie must replace it atomically with 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cookie_path = dir.join(RPC_COOKIE_FILENAME);
            fs::write(&cookie_path, "stale\n").unwrap();
            fs::set_permissions(&cookie_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(RPC_COOKIE_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 1) Unauthenticated request declaring large Content-Length must immediately get 401
        //    without waiting for or reading the body.
        let mut s1 = TcpStream::connect(addr).unwrap();
        s1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req1 = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n"
        );
        s1.write_all(req1.as_bytes()).unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).unwrap();
        assert!(resp1.starts_with("HTTP/1.1 401"), "resp1={resp1}");

        // 2) Signed Content-Length (+10) must be rejected with 400.
        let mut s2 = TcpStream::connect(addr).unwrap();
        let req2 = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Scruple-Cookie: {cookie}\r\nContent-Length: +10\r\nConnection: close\r\n\r\n0123456789"
        );
        s2.write_all(req2.as_bytes()).unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 400"), "resp2={resp2}");

        // 3) Duplicate Content-Length headers must be rejected with 400.
        let mut s3 = TcpStream::connect(addr).unwrap();
        let req3 = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nX-Scruple-Cookie: {cookie}\r\nContent-Length: 2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{{}}"
        );
        s3.write_all(req3.as_bytes()).unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).unwrap();
        assert!(resp3.starts_with("HTTP/1.1 400"), "resp3={resp3}");

        // 4) Truncated headers (EOF before blank line) must return 400, not proceed.
        let mut s4 = TcpStream::connect(addr).unwrap();
        let req4 = format!("POST / HTTP/1.1\r\nX-Scruple-Cookie: {cookie}\r\n");
        s4.write_all(req4.as_bytes()).unwrap();
        s4.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp4 = String::new();
        s4.read_to_string(&mut resp4).unwrap();
        assert!(resp4.starts_with("HTTP/1.1 400"), "resp4={resp4}");

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_param_validation_prevents_utxo_dump_and_bad_types() {
        let dir = temp_dir("json_validation");
        let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let mut pow = crate::pow::RandomXEngine::new();
        chain.mine_one_block([0x11; 32], &mut pow).unwrap();
        assert_eq!(chain.utxo_count(), 1);

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let addr_str = addr.to_string();

        // Invalid hex in addr_hashes must error rather than falling back to dumping all UTXOs.
        let err = call_rpc(
            &addr_str,
            "utxos",
            serde_json::json!({ "addr_hashes": ["not_hex"] }),
            Some(&cookie),
        )
        .unwrap_err();
        assert!(err.contains("invalid hex"), "err={err}");

        // Explicit empty addr_hashes array returns empty [], NOT all UTXOs.
        let empty = call_rpc(
            &addr_str,
            "utxos",
            serde_json::json!({ "addr_hashes": [] }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(empty.as_array().unwrap().len(), 0);

        // Omitting addr_hashes (or passing null) must error instead of dumping the full UTXO set (M-4).
        let missing_err =
            call_rpc(&addr_str, "utxos", serde_json::json!({}), Some(&cookie)).unwrap_err();
        assert!(missing_err.contains("addr_hashes"), "err={missing_err}");
        let null_err = call_rpc(
            &addr_str,
            "utxos",
            serde_json::json!({ "addr_hashes": null }),
            Some(&cookie),
        )
        .unwrap_err();
        assert!(null_err.contains("addr_hashes"), "err={null_err}");

        // Overlong addr_hashes array (> MAX_ADDR_HASH_FILTER) must error cleanly (L-7).
        let huge_filter: Vec<String> = (0..=MAX_ADDR_HASH_FILTER)
            .map(|_| hex::encode([0x11u8; 32]))
            .collect();
        let cap_err = call_rpc(
            &addr_str,
            "utxos",
            serde_json::json!({ "addr_hashes": huge_filter }),
            Some(&cookie),
        )
        .unwrap_err();
        assert!(cap_err.contains("maximum length"), "err={cap_err}");

        // Invalid types in address_history, get_block, and mine are rejected cleanly.
        assert!(call_rpc(
            &addr_str,
            "address_history",
            serde_json::json!({ "addr_hashes": ["bad"] }),
            Some(&cookie),
        )
        .is_err());

        assert!(call_rpc(
            &addr_str,
            "get_block",
            serde_json::json!({ "height": -1 }),
            Some(&cookie),
        )
        .is_err());

        let reward_addr = format!("xsl1:{}", hex::encode([0x42u8; 32]));
        assert!(call_rpc(
            &addr_str,
            "mine",
            serde_json::json!({ "address": reward_addr, "blocks": 0 }),
            Some(&cookie),
        )
        .is_err());
        assert!(call_rpc(
            &addr_str,
            "mine",
            serde_json::json!({ "address": reward_addr, "threads": "two" }),
            Some(&cookie),
        )
        .is_err());

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explorer_rpcs_get_tx_verbose_block_and_get_headers() {
        let dir = temp_dir("explorer_rpcs");
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = crate::pow::RandomXEngine::new();

        let mut alice = crate::wallet::Wallet::default();
        let alice_rec = alice.new_address();
        let alice_hash = alice_rec.addr_hash().unwrap();
        let bob_hash = [0x99; 32];
        let bob_addr = format_address(1, &bob_hash);

        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let b1_cb_txid_hex =
            hex::encode(chain.get_block_by_height(1).unwrap().transactions[0].txid());

        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        let tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let txid_hex = hex::encode(tx.txid());
        let wtxid_hex = hex::encode(tx.wtxid());
        chain.add_to_mempool(tx).unwrap();

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let addr_str = addr.to_string();

        // 1) txindex disabled initially -> info.txindex == false.
        let info: ChainInfo = serde_json::from_value(
            call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
        )
        .unwrap();
        assert!(!info.txindex);

        // Confirmed tx lookup fails with clear --txindex message when disabled.
        let err = call_rpc(
            &addr_str,
            "get_tx",
            serde_json::json!({ "txid": b1_cb_txid_hex }),
            Some(&cookie),
        )
        .unwrap_err();
        assert!(err.contains("--txindex"), "err={err}");

        // Mempool tx lookup STILL succeeds even when --txindex is disabled!
        let mp_tx = call_rpc(
            &addr_str,
            "get_tx",
            serde_json::json!({ "txid": txid_hex }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(mp_tx["status"], "mempool");
        assert_eq!(mp_tx["confirmations"], 0);
        assert!(mp_tx["block_height"].is_null());
        assert_eq!(mp_tx["txid"], txid_hex);
        assert_eq!(mp_tx["wtxid"], wtxid_hex);
        assert_eq!(mp_tx["fee"], 100_000);
        assert_eq!(mp_tx["is_coinbase"], false);
        assert_eq!(mp_tx["inputs"][0]["address"], alice_rec.address);
        assert_eq!(mp_tx["inputs"][0]["amount"], BLOCK_REWARD);

        // 2) Enable txindex (backfills blocks 0..=3) and mine block 4 confirming the spend tx.
        {
            let mut c = ctx.chain.lock().unwrap();
            c.set_txindex(true).unwrap();
            c.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let info2: ChainInfo = serde_json::from_value(
            call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
        )
        .unwrap();
        assert!(info2.txindex);

        // Confirmed spend tx lookup now succeeds with resolved input, fee, and confirmations=1.
        let conf_tx = call_rpc(
            &addr_str,
            "get_tx",
            serde_json::json!({ "txid": txid_hex }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(conf_tx["status"], "confirmed");
        assert_eq!(conf_tx["confirmations"], 1);
        assert_eq!(conf_tx["block_height"], 4);
        assert_eq!(conf_tx["fee"], 100_000);
        assert_eq!(conf_tx["inputs"][0]["address"], alice_rec.address);
        assert_eq!(conf_tx["inputs"][0]["amount"], BLOCK_REWARD);
        assert!(conf_tx["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["address"] == bob_addr && o["amount"] == 40_000_000));

        // 3) get_block default (verbose: false) omits `txs`; verbose: true includes decoded `txs`.
        let b4_compact = call_rpc(
            &addr_str,
            "get_block",
            serde_json::json!({ "height": 4 }),
            Some(&cookie),
        )
        .unwrap();
        assert!(b4_compact.get("txs").is_none());
        assert_eq!(b4_compact["tx_count"], 2);

        let b4_verbose = call_rpc(
            &addr_str,
            "get_block",
            serde_json::json!({ "height": 4, "verbose": true }),
            Some(&cookie),
        )
        .unwrap();
        let txs = b4_verbose["txs"].as_array().unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0]["is_coinbase"], true);
        assert_eq!(txs[0]["fee"], 0);
        assert_eq!(txs[1]["txid"], txid_hex);
        assert_eq!(txs[1]["fee"], 100_000);
        assert_eq!(txs[1]["inputs"][0]["address"], alice_rec.address);

        // 4) get_headers with explicit range, omitted from_height, and invalid params.
        let h_all = call_rpc(
            &addr_str,
            "get_headers",
            serde_json::json!({ "from_height": 0, "count": 5000 }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(h_all["tip_height"], 4);
        assert_eq!(h_all["headers"].as_array().unwrap().len(), 5);
        assert_eq!(h_all["headers"][4]["tx_count"], 2);
        assert_eq!(h_all["headers"][4]["work"].as_str().unwrap().len(), 64);

        let h_recent = call_rpc(
            &addr_str,
            "get_headers",
            serde_json::json!({ "count": 2 }),
            Some(&cookie),
        )
        .unwrap();
        assert_eq!(h_recent["headers"].as_array().unwrap().len(), 2);
        assert_eq!(h_recent["headers"][0]["height"], 3);
        assert_eq!(h_recent["headers"][1]["height"], 4);

        assert!(call_rpc(
            &addr_str,
            "get_headers",
            serde_json::json!({ "count": 0 }),
            Some(&cookie),
        )
        .is_err());
        assert!(call_rpc(
            &addr_str,
            "get_block",
            serde_json::json!({ "height": 4, "verbose": "yes" }),
            Some(&cookie),
        )
        .is_err());

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn call_rpc_with_timeout_respects_short_and_none_timeouts() {
        // Spawn a slow mock HTTP JSON-RPC server that delays 250ms before responding.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                thread::sleep(Duration::from_millis(250));
                let body = r#"{"ok":true,"result":{"pong":1}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });

        let addr_str = addr.to_string();
        // Short timeout (50ms) must fail before the 250ms server delay finishes.
        let timed_out = call_rpc_with_timeout(
            &addr_str,
            "info",
            serde_json::json!({}),
            None,
            Some(Duration::from_millis(50)),
        );
        assert!(timed_out.is_err(), "expected short timeout to error");

        // `None` timeout disables read timeout and waits for the slow response cleanly.
        let ok = call_rpc_with_timeout(&addr_str, "info", serde_json::json!({}), None, None)
            .expect("None timeout should wait for slow RPC response");
        assert_eq!(ok["pong"], 1);

        server.join().unwrap();
    }

    #[test]
    fn address_history_pagination_and_validation() {
        let dir = temp_dir("addr_history_pagination");
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = crate::pow::RandomXEngine::new();

        let mut alice = crate::wallet::Wallet::default();
        let alice_rec = alice.new_address();
        let alice_hash = alice_rec.addr_hash().unwrap();
        let alice_hex = hex::encode(alice_hash);
        let bob_hash = [0x77; 32];

        // Mine 5 blocks to Alice so we have 5 mined entries + 1 unconfirmed mempool spend = 6 entries.
        for _ in 0..5 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        let tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 30_000_000, 100_000)
            .unwrap();
        let mempool_txid = hex::encode(tx.txid());
        chain.add_to_mempool(tx).unwrap();

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let addr_str = addr.to_string();

        // 1) Default (omitted limit/offset) returns all 6 entries, mempool first then heights 5..=1.
        let full: Vec<AddressHistoryEntry> = serde_json::from_value(
            call_rpc(
                &addr_str,
                "address_history",
                serde_json::json!({ "addr_hashes": [&alice_hex] }),
                Some(&cookie),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(full.len(), 6);
        assert_eq!(full[0].txid, mempool_txid);
        assert_eq!(full[0].block_height, None);
        assert_eq!(full[0].direction, "sent");
        assert_eq!(full[0].fee, 100_000);
        assert_eq!(full[1].block_height, Some(5));
        assert_eq!(full[5].block_height, Some(1));

        // 2) Paginate in slices of 2 and verify exact reconstruction.
        let mut stitched = Vec::new();
        for offset in [0usize, 2, 4] {
            let page: Vec<AddressHistoryEntry> = serde_json::from_value(
                call_rpc(
                    &addr_str,
                    "address_history",
                    serde_json::json!({
                        "addr_hashes": [&alice_hex],
                        "limit": 2,
                        "offset": offset,
                    }),
                    Some(&cookie),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(page.len(), 2);
            stitched.extend(page);
        }
        let full_txids: Vec<&str> = full.iter().map(|e| e.txid.as_str()).collect();
        let stitched_txids: Vec<&str> = stitched.iter().map(|e| e.txid.as_str()).collect();
        assert_eq!(stitched_txids, full_txids);

        // 3) Offset past end returns empty array; huge limit clamps cleanly.
        let past: Vec<AddressHistoryEntry> = serde_json::from_value(
            call_rpc(
                &addr_str,
                "address_history",
                serde_json::json!({
                    "addr_hashes": [&alice_hex],
                    "limit": 5000,
                    "offset": 100,
                }),
                Some(&cookie),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(past.is_empty());

        let clamped: Vec<AddressHistoryEntry> = serde_json::from_value(
            call_rpc(
                &addr_str,
                "address_history",
                serde_json::json!({
                    "addr_hashes": [&alice_hex],
                    "limit": u64::MAX,
                }),
                Some(&cookie),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(clamped.len(), 6);

        // 4) Invalid limit / offset types and limit == 0 are rejected cleanly.
        for bad in [
            serde_json::json!({ "addr_hashes": [&alice_hex], "limit": 0 }),
            serde_json::json!({ "addr_hashes": [&alice_hex], "limit": -1 }),
            serde_json::json!({ "addr_hashes": [&alice_hex], "limit": "10" }),
            serde_json::json!({ "addr_hashes": [&alice_hex], "offset": -1 }),
            serde_json::json!({ "addr_hashes": [&alice_hex], "offset": "0" }),
        ] {
            assert!(
                call_rpc(&addr_str, "address_history", bad.clone(), Some(&cookie)).is_err(),
                "expected error for params {bad}"
            );
        }

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn continuous_miner_with_payout_rotates_address_per_found_block() {
        let dir = temp_dir("rotating_payout");
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let addr_str = addr.to_string();

        let (mut wallet, _) = crate::wallet::Wallet::create_new();
        let initial_addr = wallet.keys[0].address.clone();
        let mut rotated_addrs = vec![initial_addr.clone()];

        let cfg = ContinuousMineConfig {
            rpc_addr: addr_str,
            cookie: Some(cookie),
            cookie_path: None,
            reward_address: initial_addr,
            threads: 1,
            full_mem: false,
            max_blocks: Some(3),
            poll_interval: Duration::from_millis(200),
            stats_interval: Duration::from_secs(60),
            idle_max_load_percent: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stats = run_continuous_miner_with_payout(&cfg, stop, |_height, _used| {
            let next = wallet
                .try_next_receive_address()
                .map_err(|e| e.to_string())?;
            rotated_addrs.push(next.address.clone());
            Ok(Some(next.address.clone()))
        })
        .expect("mine 3 blocks with rotating payout");

        assert_eq!(stats.blocks_found, 3);
        // Initial + 3 rotations = 4 distinct even receive addresses (0, 2, 4, 6).
        assert_eq!(rotated_addrs.len(), 4);
        let uniq: HashSet<&String> = rotated_addrs.iter().collect();
        assert_eq!(uniq.len(), 4);

        // Verify blocks 1, 2, 3 paid out to addresses 0, 2, 4 respectively (distinct coinbase outputs).
        let c = ctx.chain.lock().unwrap();
        for h in 1..=3u64 {
            let b = c.get_block_by_height(h).expect("mined block exists");
            let cb_out = &b.transactions[0].outputs[0];
            let paid = format_address(cb_out.addr_version, &cb_out.addr_hash);
            assert_eq!(paid, rotated_addrs[(h - 1) as usize]);
        }
        drop(c);

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn static_rpc_token_validation_and_resolution() {
        assert!(validate_static_rpc_token("short").is_err());
        assert!(validate_static_rpc_token(&"a".repeat(MIN_STATIC_RPC_TOKEN_LEN - 1)).is_err());
        assert!(validate_static_rpc_token(&"a".repeat(MAX_STATIC_RPC_TOKEN_LEN + 1)).is_err());
        assert!(
            validate_static_rpc_token(&format!("{} {}", "a".repeat(20), "b".repeat(20))).is_err()
        );
        assert!(
            validate_static_rpc_token(&format!("{}\r\nX-Injected: 1", "a".repeat(32))).is_err()
        );

        let valid = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4";
        assert_eq!(
            validate_static_rpc_token(&format!("  {valid}\n")).unwrap(),
            valid
        );

        // Neither CLI nor env -> None (use ephemeral random .cookie).
        assert_eq!(resolve_static_rpc_token(None, None).unwrap(), None);
        assert_eq!(resolve_static_rpc_token(None, Some("   ")).unwrap(), None);

        // Inline CLI token marks passed_inline = true; env token marks passed_inline = false.
        let tok_cli = "c".repeat(64);
        let tok_env = "d".repeat(64);
        assert_eq!(
            resolve_static_rpc_token(Some(&tok_cli), Some(&tok_env)).unwrap(),
            Some((tok_cli.clone(), true))
        );
        assert_eq!(
            resolve_static_rpc_token(None, Some(&tok_env)).unwrap(),
            Some((tok_env.clone(), false))
        );

        // Base64 tokens (e.g. `openssl rand -base64 32`) containing `/` are accepted as literals.
        let b64_tok = "Ab3/9xK+2mN4pQ7/rS8tU1vW5yZ0aB3cD6eF9gH2iJ4=";
        assert!(!looks_like_file_path(b64_tok));
        assert_eq!(
            resolve_static_rpc_token(Some(b64_tok), None).unwrap(),
            Some((b64_tok.to_string(), true))
        );
        assert_eq!(
            resolve_static_rpc_token(None, Some(b64_tok)).unwrap(),
            Some((b64_tok.to_string(), false))
        );

        // Missing file paths fail loudly instead of being treated as literal secrets.
        assert!(resolve_static_rpc_token(Some("./nonexistent-rpc-token-file.txt"), None).is_err());
        assert!(resolve_static_rpc_token(Some("~/nonexistent-rpc-token"), None).is_err());
        assert!(resolve_static_rpc_token(None, Some("/nonexistent/scruple/rpc.token")).is_err());
        assert!(resolve_static_rpc_token(
            Some("/etc/scruple/very-long-missing-lan-rpc-token"),
            None
        )
        .is_err());
        assert!(resolve_static_rpc_token(Some(r"C:\scruple\missing.token"), None).is_err());

        // Existing token file is loaded cleanly and marks passed_inline = false;
        // files with internal whitespace/newlines are rejected.
        let dir = temp_dir("static_token_file");
        let tok_path = dir.join("lan.token");
        write_rpc_cookie_file(&tok_path, &tok_env).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(
            resolve_static_rpc_token(Some(tok_path.to_str().unwrap()), None).unwrap(),
            Some((tok_env.clone(), false))
        );
        assert_eq!(
            resolve_static_rpc_token(None, Some(tok_path.to_str().unwrap())).unwrap(),
            Some((tok_env, false))
        );

        let bad_file = dir.join("bad.token");
        fs::write(&bad_file, "abc\r\nX-Injected: 1\n").unwrap();
        assert!(read_rpc_cookie_file(&bad_file).is_err());
        assert!(resolve_rpc_client_auth(Some("abc\r\nX-Injected: 1"), None, &dir).is_err());
        assert_eq!(
            resolve_rpc_client_auth(Some(b64_tok), None, &dir).unwrap(),
            ResolvedRpcAuth {
                token: b64_tok.to_string(),
                cookie_path: None,
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_rpc_with_static_token_persists_across_restarts_and_writes_0600_cookie() {
        let dir = temp_dir("static_rpc_persist");
        let token = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

        // Rejects weak static token before binding.
        let chain0 = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx0 = NodeContext::new(chain0, "127.0.0.1:0".into(), vec![]);
        let err =
            start_rpc_with_addr_and_token(Arc::clone(&ctx0), "127.0.0.1:0", &dir, Some("weak"))
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        ctx0.shutdown();

        // First node start with static token.
        let chain1 = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx1 = NodeContext::new(chain1, "127.0.0.1:0".into(), vec![]);
        let (addr1, returned1) =
            start_rpc_with_addr_and_token(Arc::clone(&ctx1), "127.0.0.1:0", &dir, Some(token))
                .unwrap();
        assert_eq!(returned1, token);
        assert_eq!(read_rpc_cookie(&dir).unwrap(), token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(RPC_COOKIE_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(call_rpc(
            &addr1.to_string(),
            "info",
            serde_json::json!({}),
            Some(token)
        )
        .is_ok());
        assert!(call_rpc(
            &addr1.to_string(),
            "info",
            serde_json::json!({}),
            Some(&"0".repeat(64))
        )
        .is_err());
        ctx1.shutdown();

        // Second node start with same static token keeps working with the exact same credential.
        let chain2 = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx2 = NodeContext::new(chain2, "127.0.0.1:0".into(), vec![]);
        let (addr2, returned2) =
            start_rpc_with_addr_and_token(Arc::clone(&ctx2), "127.0.0.1:0", &dir, Some(token))
                .unwrap();
        assert_eq!(returned2, token);
        assert_eq!(read_rpc_cookie(&dir).unwrap(), token);
        assert!(call_rpc(
            &addr2.to_string(),
            "info",
            serde_json::json!({}),
            Some(token)
        )
        .is_ok());
        ctx2.shutdown();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_block_template_randomizes_starting_nonce() {
        let dir = temp_dir("gbt_random_nonce");
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let addr_str = addr.to_string();
        let payout = format_address(crate::params::ADDR_VERSION_SQISIGN_L1, &[0x42; 32]);

        let mut nonces = HashSet::new();
        for _ in 0..8 {
            let tpl = call_rpc(
                &addr_str,
                "get_block_template",
                serde_json::json!({ "address": &payout }),
                Some(&cookie),
            )
            .unwrap();
            let raw = hex::decode(tpl["block_hex"].as_str().unwrap()).unwrap();
            let block = Block::from_bytes(&raw).unwrap();
            nonces.insert(block.header.nonce);
        }
        assert!(
            nonces.len() >= 7,
            "expected distinct random 64-bit starting nonces across templates, got {nonces:?}"
        );

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn continuous_miner_reloads_rotated_cookie_file_and_fails_fast_without_path() {
        let dir = temp_dir("miner_cookie_reload");
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, fresh_cookie) =
            start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let addr_str = addr.to_string();
        let payout = format_address(crate::params::ADDR_VERSION_SQISIGN_L1, &[0x55; 32]);
        let stale_cookie = "0".repeat(64);
        assert_ne!(stale_cookie, fresh_cookie);

        // Without cookie_path: stale cookie fails immediately with unauthorized.
        let cfg_no_path = ContinuousMineConfig {
            rpc_addr: addr_str.clone(),
            cookie: Some(stale_cookie.clone()),
            cookie_path: None,
            reward_address: payout.clone(),
            threads: 1,
            full_mem: false,
            max_blocks: Some(1),
            poll_interval: Duration::from_millis(200),
            stats_interval: Duration::from_secs(60),
            idle_max_load_percent: None,
        };
        let err = run_continuous_miner(&cfg_no_path, Arc::new(AtomicBool::new(false))).unwrap_err();
        assert!(
            err.contains("unauthorized"),
            "expected unauthorized error, got: {err}"
        );

        // With cookie_path pointing to the updated `.cookie`: miner reloads automatically and mines 1 block!
        let cfg_reload = ContinuousMineConfig {
            rpc_addr: addr_str,
            cookie: Some(stale_cookie),
            cookie_path: Some(dir.join(RPC_COOKIE_FILENAME)),
            reward_address: payout,
            threads: 1,
            full_mem: false,
            max_blocks: Some(1),
            poll_interval: Duration::from_millis(200),
            stats_interval: Duration::from_secs(60),
            idle_max_load_percent: None,
        };
        let stats = run_continuous_miner(&cfg_reload, Arc::new(AtomicBool::new(false)))
            .expect("miner should reload rotated .cookie and mine 1 block");
        assert_eq!(stats.blocks_found, 1);

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}

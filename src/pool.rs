//! Open `scruple-pool-v1` JSON-over-WebSocket pooled mining protocol and continuous pool miner.
//!
//! Designed so any `scruple` CLI user, `scruple-gui` wallet, or community pool implementation can
//! interoperate over TLS `wss://` (recommended) or plain `ws://` without proprietary extensions.

use std::collections::{HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tungstenite::http::Uri;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Connector, Error as WsError, Message, WebSocket};

use crate::codec::Decoder;
use crate::crypto::{parse_address, parse_address_for_network, Hash32};
use crate::params::Network;
use crate::pow::{
    bits_to_target, effective_share_target, hash_difficulty_approx, PoolShareHit, RandomXMiner,
    RandomXMode, U256,
};
use crate::types::BlockHeader;

/// Wire protocol version identifier exchanged in `Hello` / `Welcome`.
pub const PROTOCOL_VERSION: &str = "scruple-pool-v1";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WELCOME_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(45);
const PING_INTERVAL: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const MAX_WS_FRAME_BYTES: usize = 256 * 1024;
const BOUNDED_SHARE_QUEUE_CAP: usize = 256;
const PRIORITY_BLOCK_QUEUE_CAP: usize = 16;

/// Client-to-pool JSON-over-WebSocket message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PoolClientMsg {
    Hello {
        protocol: String,
        address: String,
        worker: String,
        agent: String,
        reported_hps: u64,
    },
    Submit {
        req_id: u64,
        job_id: String,
        nonce: u64,
        hash_hex: String,
        reported_hps: u64,
    },
    Ping {
        ts: u64,
        reported_hps: u64,
    },
}

/// Pool-to-client JSON-over-WebSocket message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PoolServerMsg {
    Welcome {
        protocol: String,
        #[serde(default)]
        pool_name: String,
        network: String,
        #[serde(default)]
        fee_bps: u16,
        #[serde(default)]
        maturity: u64,
        #[serde(default)]
        min_payout_grains: u64,
        #[serde(default)]
        worker_id: String,
        share_difficulty: u64,
    },
    Job {
        job_id: String,
        height: u64,
        header_hex: String,
        seed_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_target_bits: Option<u32>,
        #[serde(default)]
        share_target_hex: String,
        share_difficulty: u64,
        nonce_start: u64,
        nonce_end: u64,
        #[serde(default)]
        clean_jobs: bool,
    },
    SetDifficulty {
        share_difficulty: u64,
    },
    ShareAck {
        req_id: u64,
        accepted: bool,
        #[serde(default)]
        block_found: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_difficulty: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_grains: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paid_grains: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accepted_shares: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rejected_shares: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Pong {
        ts: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_hps: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workers: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_grains: Option<u64>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Live UI/logging telemetry snapshot exposed by a running pool miner session.
#[derive(Debug, Clone, Default)]
pub struct PoolStatusSnapshot {
    pub connected: bool,
    pub plaintext_ws: bool,
    pub pool_name: String,
    pub pool_url: String,
    pub network: String,
    pub fee_bps: u16,
    pub maturity: u64,
    pub share_difficulty: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub blocks_found: u64,
    pub pending_grains: u64,
    pub paid_grains: u64,
    pub min_payout_grains: u64,
    pub pool_hps: u64,
    pub pool_workers: usize,
    pub height: u64,
    pub best_difficulty: u64,
    pub last_error: Option<String>,
}

/// Thread-safe telemetry handle updated by [`run_pool_miner_with_telemetry`].
#[derive(Debug, Default)]
pub struct PoolLiveTelemetry {
    pub initializing_dataset: AtomicBool,
    pub hashrate: AtomicU64,
    pub total_hashes: AtomicU64,
    pub best_difficulty: Arc<AtomicU64>,
    state: Mutex<PoolStatusSnapshot>,
}

impl PoolLiveTelemetry {
    pub fn new(pool_url: impl Into<String>) -> Self {
        Self {
            initializing_dataset: AtomicBool::new(false),
            hashrate: AtomicU64::new(0),
            total_hashes: AtomicU64::new(0),
            best_difficulty: Arc::new(AtomicU64::new(0)),
            state: Mutex::new(PoolStatusSnapshot {
                pool_url: pool_url.into(),
                ..PoolStatusSnapshot::default()
            }),
        }
    }

    pub fn snapshot(&self) -> PoolStatusSnapshot {
        let mut s = self.state.lock().unwrap().clone();
        s.best_difficulty = self.best_difficulty.load(Ordering::Relaxed);
        s
    }

    fn update<F: FnOnce(&mut PoolStatusSnapshot)>(&self, f: F) {
        let mut guard = self.state.lock().unwrap();
        f(&mut guard);
    }
}

/// Configuration for connecting to a `scruple-pool-v1` server (`ws://` or `wss://`).
#[derive(Debug, Clone)]
pub struct PoolMineConfig {
    pub pool_url: String,
    pub reward_address: String,
    pub worker_name: String,
    pub threads: usize,
    pub full_mem: bool,
    pub reconnect_delay: Duration,
    pub expected_network: Option<Network>,
    pub idle_max_load_percent: Option<u8>,
}

impl PoolMineConfig {
    pub fn new(
        pool_url: impl Into<String>,
        reward_address: impl Into<String>,
        worker_name: impl Into<String>,
        threads: usize,
        full_mem: bool,
    ) -> Self {
        Self {
            pool_url: pool_url.into(),
            reward_address: reward_address.into(),
            worker_name: worker_name.into(),
            threads: threads.max(1),
            full_mem,
            reconnect_delay: Duration::from_secs(2),
            expected_network: None,
            idle_max_load_percent: None,
        }
    }

    pub fn with_idle_max_load(mut self, percent: Option<u8>) -> Self {
        self.idle_max_load_percent = percent;
        self
    }

    pub fn with_network(mut self, network: Network) -> Self {
        self.expected_network = Some(network);
        self
    }
}

/// Summary statistics returned when a pooled miner session stops cleanly.
#[derive(Debug, Clone, Default)]
pub struct PoolMineStats {
    pub total_hashes: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub blocks_found: u64,
}

#[derive(Debug, Clone)]
struct WorkerJob {
    job_id: String,
    header_hex: String,
    header: BlockHeader,
    seed: Hash32,
    net_target: U256,
    share_target: U256,
    share_difficulty: u64,
    nonce_start: u64,
    nonce_end: u64,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
struct WorkerShareEvent {
    job_id: String,
    hit: PoolShareHit,
}

static POOL_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(deprecated)]
fn install_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn pool_tls_client_config() -> Arc<ClientConfig> {
    Arc::clone(POOL_TLS_CONFIG.get_or_init(|| {
        install_rustls_provider();
        let mut roots = RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

/// Normalize a user-supplied pool URL, validating `ws://` or `wss://` scheme, ASCII characters,
/// and non-empty host authority via [`tungstenite::http::Uri`].
pub fn validate_pool_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("pool URL cannot be empty".into());
    }
    if trimmed.chars().any(char::is_whitespace) || !trimmed.is_ascii() {
        return Err(format!(
            "invalid pool URL {trimmed:?}: whitespace and non-ASCII characters are not allowed"
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| format!("invalid pool URL {trimmed:?}: {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| format!("missing URL scheme in {trimmed:?}: expected ws:// or wss://"))?
        .to_ascii_lowercase();
    if scheme != "ws" && scheme != "wss" {
        return Err(format!(
            "unsupported pool URL scheme in {trimmed:?}: expected ws:// or wss://"
        ));
    }
    let auth = uri
        .authority()
        .ok_or_else(|| format!("pool URL {trimmed:?} is missing a host"))?;
    let host = auth.host().trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return Err(format!("pool URL {trimmed:?} host cannot be empty"));
    }
    // Catch malformed ports like `wss://pool.example:abc/ws` if `Authority` left a `:suffix` unparsed.
    if let Some(after_host) = auth.as_str().rsplit_once(']').map(|(_, tail)| tail) {
        if let Some(port_s) = after_host.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| format!("invalid port in pool URL {trimmed:?}"))?;
        } else if !after_host.is_empty() {
            return Err(format!("malformed IPv6 authority in pool URL {trimmed:?}"));
        }
    }
    Ok(trimmed.to_string())
}

/// Returns `true` when `url` uses plaintext `ws://` targeting a non-loopback remote host.
pub fn is_unencrypted_remote_pool_url(url: &str) -> bool {
    let Ok(uri) = url.trim().parse::<Uri>() else {
        return false;
    };
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("ws") {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    !(bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1")
}

fn network_name(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

fn parse_network_name(raw: &str) -> Option<Network> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Some(Network::Mainnet),
        "testnet" => Some(Network::Testnet),
        "devnet" => Some(Network::Devnet),
        _ => None,
    }
}

fn infer_network_from_address(addr: &str) -> Option<Network> {
    let lower = addr.trim().to_ascii_lowercase();
    if lower.contains(':') {
        // Legacy `xsl1:<hex>` / `xsl2:<hex>` addresses do not carry network HRPs.
        None
    } else if lower.starts_with("txsl1") {
        Some(Network::Testnet)
    } else if lower.starts_with("dxsl1") {
        Some(Network::Devnet)
    } else if lower.starts_with("xsl1") {
        Some(Network::Mainnet)
    } else {
        None
    }
}

fn decode_hex_array<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly {N} bytes"))
}

fn parse_job(msg: &PoolServerMsg) -> Result<WorkerJob, String> {
    match msg {
        PoolServerMsg::Job {
            job_id,
            height: _,
            header_hex,
            seed_hash,
            network_target_bits,
            share_target_hex,
            share_difficulty,
            nonce_start,
            nonce_end,
            ..
        } => {
            if job_id.trim().is_empty() {
                return Err("job_id cannot be empty".into());
            }
            if *nonce_start > *nonce_end {
                return Err(format!("invalid nonce range {nonce_start}..={nonce_end}"));
            }
            if *share_difficulty == 0 {
                return Err("share_difficulty must be >= 1".into());
            }
            let hdr_bytes =
                decode_hex_array::<{ BlockHeader::BYTE_LEN }>(header_hex, "header_hex")?;
            let mut dec = Decoder::new(&hdr_bytes);
            let header = BlockHeader::decode(&mut dec)
                .map_err(|e| format!("invalid job header bytes: {e}"))?;
            if let Some(ntb) = network_target_bits {
                if *ntb != header.target_bits {
                    return Err(format!(
                        "job network_target_bits 0x{ntb:08x} mismatches header target_bits 0x{:08x}",
                        header.target_bits
                    ));
                }
            }
            let net_target = bits_to_target(header.target_bits).map_err(|e| e.to_string())?;
            let seed = decode_hex_array::<32>(seed_hash, "seed_hash")?;

            let normative_target = effective_share_target(*share_difficulty, header.target_bits)
                .map_err(|e| e.to_string())?;
            if !share_target_hex.trim().is_empty() {
                let raw_t = decode_hex_array::<32>(share_target_hex, "share_target_hex")?;
                // `share_difficulty` is the single normative source of truth; an explicit
                // `share_target_hex` is advisory and must agree after clamping to `net_target`.
                let declared = U256::from_be_bytes(&raw_t).max(net_target);
                if declared != normative_target {
                    return Err(format!(
                        "job share_target_hex ({}) mismatches effective_share_target(share_difficulty={}, target_bits=0x{:08x}) ({})",
                        hex::encode(declared.to_be_bytes()),
                        share_difficulty,
                        header.target_bits,
                        hex::encode(normative_target.to_be_bytes()),
                    ));
                }
            }

            Ok(WorkerJob {
                job_id: job_id.clone(),
                header_hex: header_hex.clone(),
                header,
                seed,
                net_target,
                share_target: normative_target,
                share_difficulty: *share_difficulty,
                nonce_start: *nonce_start,
                nonce_end: *nonce_end,
                cancel: Arc::new(AtomicBool::new(false)),
            })
        }
        _ => Err("expected Job message".into()),
    }
}

fn set_ws_timeouts(
    ws: &mut WebSocket<MaybeTlsStream<TcpStream>>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
) {
    match ws.get_mut() {
        MaybeTlsStream::Plain(tcp) => {
            let _ = tcp.set_read_timeout(read_timeout);
            let _ = tcp.set_write_timeout(write_timeout);
        }
        MaybeTlsStream::Rustls(tls_stream) => {
            let _ = tls_stream.get_ref().set_read_timeout(read_timeout);
            let _ = tls_stream.get_ref().set_write_timeout(write_timeout);
        }
        _ => {}
    }
}

fn connect_pool_ws(
    pool_url: &str,
    stop: &AtomicBool,
) -> Result<WebSocket<MaybeTlsStream<TcpStream>>, String> {
    let uri: Uri = pool_url
        .parse()
        .map_err(|e| format!("invalid pool URL {pool_url:?}: {e}"))?;
    let use_tls = uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("wss"));
    let host = uri
        .host()
        .ok_or_else(|| format!("missing host in {pool_url:?}"))?
        .trim_matches(|c| c == '[' || c == ']');
    let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let addr_spec = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let addrs: Vec<_> = addr_spec
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution for {addr_spec} failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no socket addresses resolved for {addr_spec}"));
    }

    let mut tcp_opt = None;
    let mut last_err = None;
    for sa in addrs {
        if stop.load(Ordering::Relaxed) {
            return Err("stopped during connect".into());
        }
        match TcpStream::connect_timeout(&sa, CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        format!(
            "connect to {addr_spec} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unreachable".into())
        )
    })?;
    let _ = tcp.set_read_timeout(Some(CONNECT_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(WRITE_TIMEOUT));

    let ws_cfg = WebSocketConfig {
        max_message_size: Some(MAX_WS_FRAME_BYTES),
        max_frame_size: Some(MAX_WS_FRAME_BYTES),
        ..WebSocketConfig::default()
    };
    let connector = if use_tls {
        Connector::Rustls(pool_tls_client_config())
    } else {
        Connector::Plain
    };
    let (mut ws, _resp) =
        tungstenite::client_tls_with_config(pool_url, tcp, Some(ws_cfg), Some(connector))
            .map_err(|e| format!("WebSocket handshake to {pool_url} failed: {e}"))?;
    set_ws_timeouts(
        &mut ws,
        Some(Duration::from_millis(25)),
        Some(WRITE_TIMEOUT),
    );
    Ok(ws)
}

fn is_would_block_ws(err: &WsError) -> bool {
    match err {
        WsError::Io(ioe) => matches!(
            ioe.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        ),
        _ => false,
    }
}

fn next_backoff(current: Duration, max_backoff: Duration) -> Duration {
    current.saturating_mul(2).min(max_backoff)
}

fn jittered_delay(base: Duration) -> Duration {
    let pct: u64 = rand::thread_rng().gen_range(80..=120);
    let ms = ((base.as_millis() * pct as u128) / 100).max(50);
    Duration::from_millis(ms as u64)
}

fn sleep_backoff_with_jitter(stop: &AtomicBool, backoff: &mut Duration) {
    let wait = jittered_delay(*backoff);
    let slept = Instant::now();
    while !stop.load(Ordering::Relaxed) && slept.elapsed() < wait {
        thread::sleep(Duration::from_millis(50));
    }
    *backoff = next_backoff(*backoff, MAX_BACKOFF);
}

fn drain_stale_events(
    share_rx: &mpsc::Receiver<WorkerShareEvent>,
    priority_blocks: &Arc<Mutex<VecDeque<WorkerShareEvent>>>,
) {
    priority_blocks.lock().unwrap().clear();
    while share_rx.try_recv().is_ok() {}
}

/// Run a continuous headless RandomX pool miner against a `scruple-pool-v1` endpoint.
pub fn run_pool_miner(
    config: &PoolMineConfig,
    stop: Arc<AtomicBool>,
) -> Result<PoolMineStats, String> {
    let tel = Arc::new(PoolLiveTelemetry::new(config.pool_url.clone()));
    run_pool_miner_with_telemetry(config, stop, tel)
}

/// Run a continuous RandomX pool miner while streaming live metrics into `telemetry`.
///
/// A dedicated worker-owner thread holds a single [`RandomXMiner`] instance across all jobs and
/// reconnects so the 256 MB RandomX cache (or 2 GB Full-Memory dataset) is only rebuilt when the
/// 2,048-block RandomX epoch seed rotates.
pub fn run_pool_miner_with_telemetry(
    config: &PoolMineConfig,
    stop: Arc<AtomicBool>,
    telemetry: Arc<PoolLiveTelemetry>,
) -> Result<PoolMineStats, String> {
    install_rustls_provider();
    let pool_url = validate_pool_url(&config.pool_url)?;
    let expected_net = match config.expected_network {
        Some(net) => {
            parse_address_for_network(&config.reward_address, net)?;
            Some(net)
        }
        None => {
            parse_address(&config.reward_address)?;
            infer_network_from_address(&config.reward_address)
        }
    };
    let plaintext_ws = is_unencrypted_remote_pool_url(&pool_url);
    telemetry.update(|s| s.plaintext_ws = plaintext_ws);
    if plaintext_ws {
        eprintln!(
            "[pool-miner] WARN: connecting to remote pool over unencrypted ws:// ({pool_url}); a network attacker could swap templates or hijack payouts — prefer wss://"
        );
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
    let worker_name = if config.worker_name.trim().is_empty() {
        "default".to_string()
    } else {
        config.worker_name.trim().to_string()
    };

    eprintln!(
        "[pool-miner] starting -> url={} addr={} worker={} threads={} mode={mode_label}",
        pool_url, config.reward_address, worker_name, threads
    );

    let hash_counter = Arc::new(AtomicU64::new(0));
    let miner_done = Arc::new(AtomicBool::new(false));
    let live_share_diff = Arc::new(AtomicU64::new(0));
    let (job_tx, job_rx) = mpsc::channel::<WorkerJob>();
    let (share_tx, share_rx) = mpsc::sync_channel::<WorkerShareEvent>(BOUNDED_SHARE_QUEUE_CAP);
    let priority_blocks: Arc<Mutex<VecDeque<WorkerShareEvent>>> = Arc::new(Mutex::new(
        VecDeque::with_capacity(PRIORITY_BLOCK_QUEUE_CAP),
    ));
    let active_job_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));

    // Persistent RandomX worker owner thread: reuses its 256 MB cache / 2 GB dataset across jobs!
    let worker_thread = {
        let stop_w = Arc::clone(&stop);
        let done_w = Arc::clone(&miner_done);
        let hc_w = Arc::clone(&hash_counter);
        let tel_w = Arc::clone(&telemetry);
        let best_w = Arc::clone(&telemetry.best_difficulty);
        let live_diff_w = Arc::clone(&live_share_diff);
        let share_out = share_tx;
        let idle_max_load = config.idle_max_load_percent;
        let prio_out = Arc::clone(&priority_blocks);
        thread::spawn(move || {
            let mut rx_miner = RandomXMiner::new(mode);
            rx_miner.set_idle_gate(idle_max_load.map(crate::idle::IdleGate::start));
            let mut last_seed: Option<Hash32> = None;
            while !stop_w.load(Ordering::Relaxed) && !done_w.load(Ordering::Relaxed) {
                let first_job = match job_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(j) => j,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                // If multiple jobs queued while preparing, skip straight to the newest one.
                let mut job = first_job;
                while let Ok(newer) = job_rx.try_recv() {
                    job.cancel.store(true, Ordering::SeqCst);
                    job = newer;
                }
                if job.cancel.load(Ordering::Acquire) || stop_w.load(Ordering::Relaxed) {
                    continue;
                }

                if last_seed != Some(job.seed) {
                    if mode == RandomXMode::FullMemory {
                        tel_w.initializing_dataset.store(true, Ordering::Relaxed);
                        eprintln!(
                            "[pool-miner] initializing RandomX dataset (~2 GB) for seed {}..",
                            hex::encode(&job.seed[..6])
                        );
                    }
                    if let Err(e) = rx_miner.ensure_seed(job.seed) {
                        tel_w.initializing_dataset.store(false, Ordering::Relaxed);
                        tel_w.update(|s| s.last_error = Some(format!("RandomX init failed: {e}")));
                        eprintln!("[pool-miner] RandomX init failed: {e}");
                        thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                    tel_w.initializing_dataset.store(false, Ordering::Relaxed);
                    last_seed = Some(job.seed);
                }

                let job_id_hit = job.job_id.clone();
                let net_target = job.net_target;
                let share_out_c = share_out.clone();
                let prio_c = Arc::clone(&prio_out);
                let mine_res = rx_miner.mine_pool_range_with_sink(
                    job.seed,
                    job.header,
                    job.nonce_start,
                    job.nonce_end,
                    job.share_target,
                    job.share_difficulty,
                    threads,
                    Arc::clone(&job.cancel),
                    Arc::clone(&hc_w),
                    Some(Arc::clone(&best_w)),
                    Some(Arc::clone(&live_diff_w)),
                    move |hit| {
                        let ev = WorkerShareEvent {
                            job_id: job_id_hit.clone(),
                            hit,
                        };
                        if U256::from_be_bytes(&hit.hash) <= net_target {
                            let mut q = prio_c.lock().unwrap();
                            if q.len() >= PRIORITY_BLOCK_QUEUE_CAP {
                                let _ = q.pop_front();
                            }
                            q.push_back(ev);
                        } else {
                            // Never block workers on a saturated share queue; drop excess non-block shares.
                            let _ = share_out_c.try_send(ev);
                        }
                    },
                );
                match mine_res {
                    Ok(true)
                        if !stop_w.load(Ordering::Relaxed)
                            && !done_w.load(Ordering::Relaxed)
                            && !job.cancel.load(Ordering::Acquire) =>
                    {
                        eprintln!(
                            "[pool-miner] warning: worker exhausted assigned nonce slice {}..={} on job {} before a new job arrived",
                            job.nonce_start, job.nonce_end, job.job_id
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tel_w.update(|s| s.last_error = Some(format!("RandomX hash error: {e}")));
                        eprintln!("[pool-miner] RandomX error: {e}");
                        thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            tel_w.initializing_dataset.store(false, Ordering::Relaxed);
        })
    };

    // Hashrate sampler thread (1s cadence) shared across WS reconnects.
    let sampler_thread = {
        let stop_s = Arc::clone(&stop);
        let done_s = Arc::clone(&miner_done);
        let hc_s = Arc::clone(&hash_counter);
        let tel_s = Arc::clone(&telemetry);
        thread::spawn(move || {
            let mut last_hashes = 0u64;
            let mut last_tick = Instant::now();
            let mut last_log = Instant::now();
            while !stop_s.load(Ordering::Relaxed) && !done_s.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(250));
                let elapsed = last_tick.elapsed();
                if elapsed >= Duration::from_secs(1) {
                    let now_h = hc_s.load(Ordering::Relaxed);
                    let delta = now_h.saturating_sub(last_hashes);
                    let hps = (delta as f64 / elapsed.as_secs_f64()) as u64;
                    tel_s.hashrate.store(hps, Ordering::Relaxed);
                    tel_s.total_hashes.store(now_h, Ordering::Relaxed);
                    last_hashes = now_h;
                    last_tick = Instant::now();

                    if last_log.elapsed() >= Duration::from_secs(10) {
                        last_log = Instant::now();
                        let snap = tel_s.snapshot();
                        if !tel_s.initializing_dataset.load(Ordering::Relaxed) {
                            eprintln!(
                                "[pool-miner] conn={} h={} hashrate={} H/s accepted={} rejected={} blocks={} pending={} gr",
                                snap.connected,
                                snap.height,
                                hps,
                                snap.accepted_shares,
                                snap.rejected_shares,
                                snap.blocks_found,
                                snap.pending_grains
                            );
                        }
                    }
                }
            }
            tel_s.hashrate.store(0, Ordering::Relaxed);
        })
    };

    let mut req_id: u64 = 1;
    let base_backoff = config.reconnect_delay.max(Duration::from_millis(50));
    let mut backoff = base_backoff;
    let mut fatal_err: Option<String> = None;

    while !stop.load(Ordering::Relaxed) {
        telemetry.update(|s| {
            s.connected = false;
        });
        live_share_diff.store(0, Ordering::Relaxed);
        drain_stale_events(&share_rx, &priority_blocks);

        let mut ws = match connect_pool_ws(&pool_url, &stop) {
            Ok(ws) => ws,
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                telemetry.update(|s| s.last_error = Some(e.clone()));
                eprintln!("[pool-miner] {e}; retrying in {}ms...", backoff.as_millis());
                sleep_backoff_with_jitter(&stop, &mut backoff);
                continue;
            }
        };

        let hello = PoolClientMsg::Hello {
            protocol: PROTOCOL_VERSION.to_string(),
            address: config.reward_address.clone(),
            worker: worker_name.clone(),
            agent: format!("scruple/{}", env!("CARGO_PKG_VERSION")),
            reported_hps: telemetry.hashrate.load(Ordering::Relaxed),
        };
        if let Err(e) = ws.send(Message::Text(serde_json::to_string(&hello).unwrap())) {
            let _ = ws.close(None);
            telemetry.update(|s| s.last_error = Some(format!("WS Hello send failed: {e}")));
            sleep_backoff_with_jitter(&stop, &mut backoff);
            continue;
        }

        let connected_at = Instant::now();
        let mut last_rx = Instant::now();
        let mut welcomed = false;
        let mut sent_initial_ping = false;
        let mut last_ping = Instant::now();
        let mut active_job_ids: HashSet<String> = HashSet::new();
        let mut current_mining_key: Option<(String, Hash32, u64, u64)> = None;
        let mut current_target_bits: u32 = 0;

        'session: while !stop.load(Ordering::Relaxed) {
            // 1. Read incoming server frames first (non-blocking 25ms) so Job cancellations and
            //    VarDiff updates take effect before flushing queued shares.
            for _ in 0..32 {
                match ws.read() {
                    Ok(Message::Text(txt)) => {
                        last_rx = Instant::now();
                        match serde_json::from_str::<PoolServerMsg>(&txt) {
                            Ok(PoolServerMsg::Welcome {
                                protocol,
                                pool_name,
                                network,
                                fee_bps,
                                maturity,
                                min_payout_grains,
                                worker_id,
                                share_difficulty,
                            }) => {
                                if protocol != PROTOCOL_VERSION {
                                    let err = format!(
                                        "unsupported pool protocol {protocol:?} (expected {PROTOCOL_VERSION:?})"
                                    );
                                    telemetry.update(|s| s.last_error = Some(err.clone()));
                                    fatal_err = Some(err);
                                    break 'session;
                                }
                                let remote_net = parse_network_name(&network);
                                match (expected_net, remote_net) {
                                    (_, None) => {
                                        let err =
                                            format!("unknown pool network {network:?} in Welcome");
                                        telemetry.update(|s| s.last_error = Some(err.clone()));
                                        fatal_err = Some(err);
                                        break 'session;
                                    }
                                    (Some(exp), Some(rem)) if exp != rem => {
                                        let err = format!(
                                            "pool network mismatch: pool is on {}, miner expects {}",
                                            network_name(rem),
                                            network_name(exp)
                                        );
                                        telemetry.update(|s| s.last_error = Some(err.clone()));
                                        fatal_err = Some(err);
                                        break 'session;
                                    }
                                    _ => {}
                                }
                                welcomed = true;
                                backoff = base_backoff;
                                live_share_diff.store(share_difficulty.max(1), Ordering::Relaxed);
                                eprintln!(
                                    "[pool-miner] connected to {pool_name} ({network}, {protocol}) worker_id={worker_id} fee={fee_bps}bps maturity={maturity} min_payout={min_payout_grains} share_diff={share_difficulty}"
                                );
                                telemetry.update(|s| {
                                    s.connected = true;
                                    s.pool_name = pool_name;
                                    s.network = network;
                                    s.fee_bps = fee_bps;
                                    s.maturity = maturity;
                                    s.min_payout_grains = min_payout_grains;
                                    s.share_difficulty = share_difficulty.max(1);
                                    s.last_error = None;
                                });
                            }
                            Ok(msg @ PoolServerMsg::Job { .. }) => {
                                if !welcomed {
                                    eprintln!(
                                        "[pool-miner] ignoring Job received before Welcome handshake"
                                    );
                                    continue;
                                }
                                let clean = matches!(
                                    msg,
                                    PoolServerMsg::Job {
                                        clean_jobs: true,
                                        ..
                                    }
                                );
                                match parse_job(&msg) {
                                    Ok(job) => {
                                        let diff = job.share_difficulty;
                                        let target_bits = job.header.target_bits;
                                        let height = if let PoolServerMsg::Job { height, .. } = &msg
                                        {
                                            *height
                                        } else {
                                            0
                                        };
                                        live_share_diff.store(diff.max(1), Ordering::Relaxed);
                                        current_target_bits = target_bits;
                                        telemetry.update(|s| {
                                            s.height = height;
                                            s.share_difficulty = diff.max(1);
                                            s.last_error = None;
                                        });
                                        if clean {
                                            active_job_ids.clear();
                                            current_mining_key = None;
                                        }
                                        active_job_ids.insert(job.job_id.clone());

                                        let key = (
                                            job.header_hex.clone(),
                                            job.seed,
                                            job.nonce_start,
                                            job.nonce_end,
                                        );
                                        if current_mining_key.as_ref() != Some(&key) {
                                            current_mining_key = Some(key);
                                            let mut guard = active_job_cancel.lock().unwrap();
                                            if let Some(prev) = guard.take() {
                                                prev.store(true, Ordering::SeqCst);
                                            }
                                            *guard = Some(Arc::clone(&job.cancel));
                                            drop(guard);
                                            let _ = job_tx.send(job);
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!(
                                            "[pool-miner] ignoring invalid job from pool: {e}"
                                        );
                                        telemetry.update(|s| s.last_error = Some(e));
                                    }
                                }
                            }
                            Ok(PoolServerMsg::SetDifficulty { share_difficulty }) => {
                                if !welcomed {
                                    continue;
                                }
                                if share_difficulty > 0 {
                                    live_share_diff.store(share_difficulty, Ordering::Relaxed);
                                    telemetry.update(|s| s.share_difficulty = share_difficulty);
                                }
                            }
                            Ok(PoolServerMsg::ShareAck {
                                accepted,
                                block_found,
                                share_difficulty,
                                pending_grains,
                                paid_grains,
                                accepted_shares,
                                rejected_shares,
                                reason,
                                ..
                            }) => {
                                if !welcomed {
                                    continue;
                                }
                                if let Some(sd) = share_difficulty.filter(|&d| d > 0) {
                                    live_share_diff.store(sd, Ordering::Relaxed);
                                }
                                if block_found {
                                    eprintln!(
                                        "[pool-miner] BLOCK FOUND BY POOL! awaiting maturity"
                                    );
                                }
                                if !accepted {
                                    eprintln!(
                                        "[pool-miner] share rejected: {}",
                                        reason.as_deref().unwrap_or("unknown")
                                    );
                                }
                                telemetry.update(|s| {
                                    if let Some(sd) = share_difficulty.filter(|&d| d > 0) {
                                        s.share_difficulty = sd;
                                    }
                                    if let Some(p) = pending_grains {
                                        s.pending_grains = p;
                                    }
                                    if let Some(pd) = paid_grains {
                                        s.paid_grains = pd;
                                    }
                                    match accepted_shares {
                                        Some(acc) => s.accepted_shares = acc,
                                        None if accepted => {
                                            s.accepted_shares = s.accepted_shares.saturating_add(1)
                                        }
                                        None => {}
                                    }
                                    match rejected_shares {
                                        Some(rej) => s.rejected_shares = rej,
                                        None if !accepted => {
                                            s.rejected_shares = s.rejected_shares.saturating_add(1)
                                        }
                                        None => {}
                                    }
                                    if block_found {
                                        s.blocks_found = s.blocks_found.saturating_add(1);
                                    }
                                    if !accepted {
                                        s.last_error = reason;
                                    }
                                });
                            }
                            Ok(PoolServerMsg::Pong {
                                pool_hps,
                                workers,
                                pending_grains,
                                ..
                            }) => {
                                if !welcomed {
                                    continue;
                                }
                                telemetry.update(|s| {
                                    if let Some(hps) = pool_hps {
                                        s.pool_hps = hps;
                                    }
                                    if let Some(w) = workers {
                                        s.pool_workers = w;
                                    }
                                    if let Some(p) = pending_grains {
                                        s.pending_grains = p;
                                    }
                                });
                            }
                            Ok(PoolServerMsg::Error { code, message }) => {
                                eprintln!("[pool-miner] server error ({code}): {message}");
                                telemetry
                                    .update(|s| s.last_error = Some(format!("{code}: {message}")));
                            }
                            Err(e) => {
                                eprintln!("[pool-miner] malformed pool frame: {e}");
                            }
                        }
                    }
                    Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                        // `tungstenite` automatically queues Pong replies on Ping; flush when needed.
                        last_rx = Instant::now();
                        let _ = ws.flush();
                    }
                    Ok(Message::Close(_)) => {
                        telemetry.update(|s| s.last_error = Some("pool closed connection".into()));
                        break 'session;
                    }
                    Ok(_) => {
                        last_rx = Instant::now();
                    }
                    Err(ref e) if is_would_block_ws(e) => break,
                    Err(e) => {
                        telemetry.update(|s| s.last_error = Some(format!("WS read error: {e}")));
                        break 'session;
                    }
                }
            }

            if !welcomed && connected_at.elapsed() >= WELCOME_TIMEOUT {
                telemetry.update(|s| s.last_error = Some("Welcome handshake timed out".into()));
                break 'session;
            }
            if last_rx.elapsed() >= IDLE_READ_TIMEOUT {
                telemetry
                    .update(|s| s.last_error = Some("pool connection timed out (idle)".into()));
                break 'session;
            }

            // 2. Fast-track any full block solutions before ordinary pool shares.
            loop {
                let maybe_block = priority_blocks.lock().unwrap().pop_front();
                let Some(ev) = maybe_block else {
                    break;
                };
                if !active_job_ids.contains(&ev.job_id) {
                    continue;
                }
                let diff = hash_difficulty_approx(&ev.hit.hash);
                let submit = PoolClientMsg::Submit {
                    req_id,
                    job_id: ev.job_id,
                    nonce: ev.hit.nonce,
                    hash_hex: hex::encode(ev.hit.hash),
                    reported_hps: telemetry.hashrate.load(Ordering::Relaxed),
                };
                req_id = req_id.wrapping_add(1);
                eprintln!(
                    "[pool-miner] submitting BLOCK CANDIDATE diff≈{} nonce={} hash={}..",
                    diff,
                    ev.hit.nonce,
                    hex::encode(&ev.hit.hash[..6])
                );
                if let Err(e) = ws.send(Message::Text(serde_json::to_string(&submit).unwrap())) {
                    telemetry.update(|s| s.last_error = Some(format!("WS submit failed: {e}")));
                    break 'session;
                }
            }

            // 3. Drain up to 8 qualified non-stale shares per tick; skipped stale/low-diff shares
            //    do NOT consume the per-tick budget.
            let mut sent_this_tick: usize = 0;
            while sent_this_tick < 8 {
                let Ok(ev) = share_rx.try_recv() else {
                    break;
                };
                if !active_job_ids.contains(&ev.job_id) {
                    continue;
                }
                let cur_d = live_share_diff.load(Ordering::Relaxed);
                if cur_d >= 16 && current_target_bits != 0 {
                    if let Ok(min_grace_target) =
                        effective_share_target((cur_d / 4).max(1), current_target_bits)
                    {
                        if U256::from_be_bytes(&ev.hit.hash) > min_grace_target {
                            continue;
                        }
                    }
                }
                let diff = hash_difficulty_approx(&ev.hit.hash);
                let submit = PoolClientMsg::Submit {
                    req_id,
                    job_id: ev.job_id,
                    nonce: ev.hit.nonce,
                    hash_hex: hex::encode(ev.hit.hash),
                    reported_hps: telemetry.hashrate.load(Ordering::Relaxed),
                };
                req_id = req_id.wrapping_add(1);
                sent_this_tick += 1;
                eprintln!(
                    "[pool-miner] submitting share diff≈{} nonce={} hash={}..",
                    diff,
                    ev.hit.nonce,
                    hex::encode(&ev.hit.hash[..6])
                );
                if let Err(e) = ws.send(Message::Text(serde_json::to_string(&submit).unwrap())) {
                    telemetry.update(|s| s.last_error = Some(format!("WS submit failed: {e}")));
                    break 'session;
                }
            }

            // 4. Send an early Ping after 3s (so pool learns initial hashrate fast), then every 15s.
            let ping_due = welcomed
                && ((!sent_initial_ping && connected_at.elapsed() >= Duration::from_secs(3))
                    || last_ping.elapsed() >= PING_INTERVAL);
            if ping_due {
                sent_initial_ping = true;
                last_ping = Instant::now();
                let ping = PoolClientMsg::Ping {
                    ts: now_unix_secs(),
                    reported_hps: telemetry.hashrate.load(Ordering::Relaxed),
                };
                if let Err(e) = ws.send(Message::Text(serde_json::to_string(&ping).unwrap())) {
                    telemetry.update(|s| s.last_error = Some(format!("WS ping failed: {e}")));
                    break 'session;
                }
            }
        }

        // Pause hashing while disconnected before attempting reconnect, and discard stale shares.
        if let Some(prev) = active_job_cancel.lock().unwrap().take() {
            prev.store(true, Ordering::SeqCst);
        }
        live_share_diff.store(0, Ordering::Relaxed);
        drain_stale_events(&share_rx, &priority_blocks);
        let _ = ws.close(None);
        telemetry.update(|s| s.connected = false);

        if fatal_err.is_some() || stop.load(Ordering::Relaxed) {
            break;
        }
        sleep_backoff_with_jitter(&stop, &mut backoff);
    }

    if let Some(prev) = active_job_cancel.lock().unwrap().take() {
        prev.store(true, Ordering::SeqCst);
    }
    miner_done.store(true, Ordering::SeqCst);
    telemetry.update(|s| s.connected = false);
    drop(job_tx);
    let _ = worker_thread.join();
    let _ = sampler_thread.join();

    if let Some(err) = fatal_err {
        return Err(err);
    }

    let snap = telemetry.snapshot();
    Ok(PoolMineStats {
        total_hashes: telemetry.total_hashes.load(Ordering::Relaxed),
        accepted_shares: snap.accepted_shares,
        rejected_shares: snap.rejected_shares,
        blocks_found: snap.blocks_found,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc::TrySendError;

    use crate::params::{Network, NetworkParams};
    use crate::pow::genesis_randomx_seed;

    #[test]
    fn validate_pool_url_and_plaintext_warning() {
        assert_eq!(
            validate_pool_url("  wss://pool.example.com:8443/ws  ").unwrap(),
            "wss://pool.example.com:8443/ws"
        );
        assert_eq!(
            validate_pool_url("ws://127.0.0.1:8334/ws").unwrap(),
            "ws://127.0.0.1:8334/ws"
        );
        assert!(validate_pool_url("wss://[::1]:8334/ws").is_ok());
        assert!(validate_pool_url("").is_err());
        assert!(validate_pool_url("ws://").is_err());
        assert!(validate_pool_url("wss://").is_err());
        assert!(validate_pool_url("wss://pool.example/ws with space").is_err());
        assert!(validate_pool_url("wss://pöol.example/ws").is_err());
        assert!(validate_pool_url("https://pool.example/ws").is_err());

        assert!(!is_unencrypted_remote_pool_url("wss://pool.example/ws"));
        assert!(!is_unencrypted_remote_pool_url("ws://127.0.0.1:8334/ws"));
        assert!(!is_unencrypted_remote_pool_url("ws://localhost:8334/ws"));
        assert!(!is_unencrypted_remote_pool_url("ws://[::1]:8334/ws"));
        assert!(is_unencrypted_remote_pool_url("ws://pool.example:8334/ws"));
    }

    #[test]
    fn server_messages_tolerate_omitted_optional_accounting_fields() {
        let welcome: PoolServerMsg = serde_json::from_str(
            r#"{"type":"welcome","protocol":"scruple-pool-v1","network":"mainnet","share_difficulty":8}"#,
        )
        .unwrap();
        match welcome {
            PoolServerMsg::Welcome {
                pool_name,
                fee_bps,
                maturity,
                min_payout_grains,
                worker_id,
                share_difficulty,
                ..
            } => {
                assert_eq!(pool_name, "");
                assert_eq!(fee_bps, 0);
                assert_eq!(maturity, 0);
                assert_eq!(min_payout_grains, 0);
                assert_eq!(worker_id, "");
                assert_eq!(share_difficulty, 8);
            }
            _ => panic!("expected Welcome"),
        }

        let ack: PoolServerMsg =
            serde_json::from_str(r#"{"type":"share_ack","req_id":7,"accepted":true}"#).unwrap();
        assert_eq!(
            ack,
            PoolServerMsg::ShareAck {
                req_id: 7,
                accepted: true,
                block_found: false,
                share_difficulty: None,
                pending_grains: None,
                paid_grains: None,
                accepted_shares: None,
                rejected_shares: None,
                reason: None,
            }
        );

        let pong: PoolServerMsg = serde_json::from_str(r#"{"type":"pong","ts":42}"#).unwrap();
        assert_eq!(
            pong,
            PoolServerMsg::Pong {
                ts: 42,
                pool_hps: None,
                workers: None,
                pending_grains: None,
            }
        );

        let set_diff: PoolServerMsg =
            serde_json::from_str(r#"{"type":"set_difficulty","share_difficulty":512}"#).unwrap();
        assert_eq!(
            set_diff,
            PoolServerMsg::SetDifficulty {
                share_difficulty: 512
            }
        );
    }

    #[test]
    fn parse_job_enforces_normative_share_difficulty_and_target_consistency() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let hdr = BlockHeader {
            version: 1,
            prev_hash: [0x11; 32],
            merkle_root: [0x22; 32],
            timestamp: 1_796_256_000,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let hdr_hex = hex::encode(hdr.to_bytes());
        let seed_hex = hex::encode(seed);

        let mismatched_bits = PoolServerMsg::Job {
            job_id: "j1".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: Some(params.initial_target_bits ^ 1),
            share_target_hex: String::new(),
            share_difficulty: 4,
            nonce_start: 10,
            nonce_end: 20,
            clean_jobs: true,
        };
        assert!(parse_job(&mismatched_bits).is_err());

        let bad_range = PoolServerMsg::Job {
            job_id: "j1".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: None,
            share_target_hex: String::new(),
            share_difficulty: 4,
            nonce_start: 30,
            nonce_end: 20,
            clean_jobs: true,
        };
        assert!(parse_job(&bad_range).is_err());

        // Advisory `share_target_hex` disagreeing with normative `share_difficulty` must fail.
        let wrong_target = effective_share_target(16, hdr.target_bits).unwrap();
        let mismatched_target = PoolServerMsg::Job {
            job_id: "j2".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: Some(hdr.target_bits),
            share_target_hex: hex::encode(wrong_target.to_be_bytes()),
            share_difficulty: 1,
            nonce_start: 1u64 << 40,
            nonce_end: (1u64 << 40) + 15,
            clean_jobs: true,
        };
        assert!(parse_job(&mismatched_target).is_err());

        // Consistent advisory `share_target_hex` and omitted `share_target_hex` both resolve to
        // `effective_share_target(share_difficulty, header.target_bits)`.
        let expected_target = effective_share_target(16, hdr.target_bits).unwrap();
        let consistent_msg = PoolServerMsg::Job {
            job_id: "j3".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: Some(hdr.target_bits),
            share_target_hex: hex::encode(expected_target.to_be_bytes()),
            share_difficulty: 16,
            nonce_start: 1u64 << 40,
            nonce_end: (1u64 << 40) + 15,
            clean_jobs: true,
        };
        let parsed = parse_job(&consistent_msg).unwrap();
        assert_eq!(parsed.share_target, expected_target);
        assert_eq!(parsed.share_difficulty, 16);

        let omitted_hex_msg = PoolServerMsg::Job {
            job_id: "j4".into(),
            height: 1,
            header_hex: hdr_hex,
            seed_hash: seed_hex,
            network_target_bits: None,
            share_target_hex: String::new(),
            share_difficulty: 16,
            nonce_start: 1u64 << 40,
            nonce_end: (1u64 << 40) + 15,
            clean_jobs: true,
        };
        let parsed_omitted = parse_job(&omitted_hex_msg).unwrap();
        assert_eq!(parsed_omitted.share_target, expected_target);
        assert_eq!(parsed_omitted.share_difficulty, 16);
    }

    #[test]
    fn pool_protocol_roundtrip_and_share_range_mining() {
        let client_msg = PoolClientMsg::Hello {
            protocol: PROTOCOL_VERSION.into(),
            address: "xsl1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqp9f5qf".into(),
            worker: "rig-1".into(),
            agent: "scruple/test".into(),
            reported_hps: 1200,
        };
        let encoded = serde_json::to_string(&client_msg).unwrap();
        let decoded: PoolClientMsg = serde_json::from_str(&encoded).unwrap();
        assert_eq!(client_msg, decoded);

        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let header = BlockHeader {
            version: 1,
            prev_hash: [0x11; 32],
            merkle_root: [0x22; 32],
            timestamp: 1_796_256_000,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let share_target = effective_share_target(2, params.initial_target_bits).unwrap();
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        let cancel = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel();
        let slice_start = 1u64 << 40;
        let slice_end = slice_start + 31;
        miner
            .mine_pool_range(
                seed,
                header,
                slice_start,
                slice_end,
                share_target,
                2,
                cancel,
                counter.clone(),
                None,
                tx,
            )
            .unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), 32);
        for hit in rx.try_iter() {
            assert!(hit.nonce >= slice_start && hit.nonce <= slice_end);
            assert!(U256::from_be_bytes(&hit.hash) <= share_target);
        }
    }

    #[test]
    fn dynamic_share_difficulty_tightens_live_without_restart() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let header = BlockHeader {
            version: 1,
            prev_hash: [0x33; 32],
            merkle_root: [0x44; 32],
            timestamp: 1_796_256_100,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        let cancel = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let live_diff = Arc::new(AtomicU64::new(100_000));
        let init_target = effective_share_target(100_000, params.initial_target_bits).unwrap();
        let (tx, rx) = mpsc::channel();
        miner
            .mine_pool_range_dynamic(
                seed,
                header,
                1u64 << 40,
                (1u64 << 40) + 19,
                init_target,
                1,
                cancel,
                counter.clone(),
                None,
                Some(Arc::clone(&live_diff)),
                tx,
            )
            .unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), 20);
        for hit in rx.try_iter() {
            assert!(U256::from_be_bytes(&hit.hash) <= init_target);
        }

        // Verify next_backoff doubles safely with MAX_BACKOFF ceiling.
        assert_eq!(
            next_backoff(Duration::from_secs(2), MAX_BACKOFF),
            Duration::from_secs(4)
        );
        assert_eq!(
            next_backoff(Duration::from_secs(20), MAX_BACKOFF),
            MAX_BACKOFF
        );
    }

    #[test]
    fn stale_share_channel_drain_and_sync_capacity_bound() {
        let (tx, rx) = mpsc::sync_channel::<WorkerShareEvent>(2);
        let prio = Arc::new(Mutex::new(VecDeque::new()));
        let hit = PoolShareHit {
            nonce: 1,
            hash: [0xff; 32],
        };
        tx.try_send(WorkerShareEvent {
            job_id: "old".into(),
            hit,
        })
        .unwrap();
        tx.try_send(WorkerShareEvent {
            job_id: "old".into(),
            hit,
        })
        .unwrap();
        assert!(matches!(
            tx.try_send(WorkerShareEvent {
                job_id: "overflow".into(),
                hit
            }),
            Err(TrySendError::Full(_))
        ));
        prio.lock().unwrap().push_back(WorkerShareEvent {
            job_id: "old".into(),
            hit,
        });
        drain_stale_events(&rx, &prio);
        assert!(prio.lock().unwrap().is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn mock_ws_pool_exercises_handshake_vardiff_clean_jobs_reconnect_and_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");

        let params = NetworkParams::for_network(Network::Devnet);
        let seed_hex = hex::encode(genesis_randomx_seed(&params));
        let hdr = BlockHeader {
            version: 1,
            prev_hash: [0x55; 32],
            merkle_root: [0x66; 32],
            timestamp: 1_796_256_200,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let hdr_hex = hex::encode(hdr.to_bytes());
        let (dx_v, dx_h, _) = parse_address_for_network(
            "xsl1:0101010101010101010101010101010101010101010101010101010101010101",
            Network::Devnet,
        )
        .unwrap();
        let test_addr = crate::crypto::format_address_bech32m(Network::Devnet, dx_v, &dx_h);

        let submitted_jobs = Arc::new(Mutex::new(Vec::<(usize, String)>::new()));
        let submitted_c = Arc::clone(&submitted_jobs);
        let server_handle = thread::spawn(move || {
            // Connection 0: drop immediately before sending Welcome to exercise pre-Welcome reconnect.
            {
                let (tcp0, _) = listener.accept().unwrap();
                let mut ws0 = tungstenite::accept(tcp0).unwrap();
                let _ = ws0.read();
                let _ = ws0.close(None);
            }

            // Connection 1: full session: Welcome -> Job j1 -> ShareAck -> SetDifficulty -> clean_jobs j2 -> Submit -> disconnect
            let (tcp1, _) = listener.accept().unwrap();
            tcp1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut ws1 = tungstenite::accept(tcp1).unwrap();
            let hello_txt = match ws1.read().unwrap() {
                Message::Text(t) => t,
                other => panic!("expected Hello text, got {other:?}"),
            };
            let hello: PoolClientMsg = serde_json::from_str(&hello_txt).unwrap();
            assert!(matches!(hello, PoolClientMsg::Hello { .. }));

            ws1.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Mock Pool".into(),
                    network: "devnet".into(),
                    fee_bps: 100,
                    maturity: 2,
                    min_payout_grains: 50_000,
                    worker_id: "w-mock-1".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ))
            .unwrap();

            ws1.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Job {
                    job_id: "j1".into(),
                    height: 10,
                    header_hex: hdr_hex.clone(),
                    seed_hash: seed_hex.clone(),
                    network_target_bits: Some(params.initial_target_bits),
                    share_target_hex: String::new(),
                    share_difficulty: 1,
                    nonce_start: 1,
                    nonce_end: 100_000,
                    clean_jobs: true,
                })
                .unwrap(),
            ))
            .unwrap();

            // Receive at least 1 Submit for j1, ack it, tighten difficulty, and send clean_jobs=true j2.
            let mut got_j1_share = false;
            while let Ok(msg) = ws1.read() {
                if let Message::Text(t) = msg {
                    if let Ok(PoolClientMsg::Submit { req_id, job_id, .. }) =
                        serde_json::from_str(&t)
                    {
                        submitted_c.lock().unwrap().push((1, job_id.clone()));
                        assert_eq!(job_id, "j1");
                        got_j1_share = true;
                        ws1.send(Message::Text(
                            serde_json::to_string(&PoolServerMsg::ShareAck {
                                req_id,
                                accepted: true,
                                block_found: false,
                                share_difficulty: Some(2),
                                pending_grains: Some(12_345),
                                paid_grains: Some(0),
                                accepted_shares: Some(1),
                                rejected_shares: Some(0),
                                reason: None,
                            })
                            .unwrap(),
                        ))
                        .unwrap();
                        ws1.send(Message::Text(
                            serde_json::to_string(&PoolServerMsg::SetDifficulty {
                                share_difficulty: 4,
                            })
                            .unwrap(),
                        ))
                        .unwrap();
                        break;
                    }
                }
            }
            assert!(got_j1_share);

            let mut hdr2 = hdr.clone();
            hdr2.timestamp += 1;
            ws1.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Job {
                    job_id: "j2".into(),
                    height: 11,
                    header_hex: hex::encode(hdr2.to_bytes()),
                    seed_hash: seed_hex.clone(),
                    network_target_bits: Some(params.initial_target_bits),
                    share_target_hex: String::new(),
                    share_difficulty: 1,
                    nonce_start: 10_000_000,
                    nonce_end: 20_000_000,
                    clean_jobs: true,
                })
                .unwrap(),
            ))
            .unwrap();

            while let Ok(msg) = ws1.read() {
                if let Message::Text(t) = msg {
                    if let Ok(PoolClientMsg::Submit { req_id, job_id, .. }) =
                        serde_json::from_str(&t)
                    {
                        submitted_c.lock().unwrap().push((1, job_id.clone()));
                        if job_id == "j2" {
                            ws1.send(Message::Text(
                                serde_json::to_string(&PoolServerMsg::ShareAck {
                                    req_id,
                                    accepted: true,
                                    block_found: false,
                                    share_difficulty: None,
                                    pending_grains: None,
                                    paid_grains: None,
                                    accepted_shares: None,
                                    rejected_shares: None,
                                    reason: None,
                                })
                                .unwrap(),
                            ))
                            .unwrap();
                            // Close conn 1 to verify conn 2 does NOT receive leftover j1/j2 shares!
                            let _ = ws1.close(None);
                            break;
                        }
                    }
                }
            }

            // Connection 2: wait briefly after Hello before sending Job j3; any Submit before j3
            // would be a stale-share leak bug.
            let (tcp2, _) = listener.accept().unwrap();
            tcp2.set_read_timeout(Some(Duration::from_millis(250)))
                .unwrap();
            let mut ws2 = tungstenite::accept(tcp2).unwrap();
            let _ = ws2.read(); // Hello
            ws2.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Mock Pool".into(),
                    network: "devnet".into(),
                    fee_bps: 100,
                    maturity: 2,
                    min_payout_grains: 50_000,
                    worker_id: "w-mock-2".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ))
            .unwrap();
            // Drain 150ms before issuing j3: nothing stale may arrive.
            if let Ok(Message::Text(unexpected)) = ws2.read() {
                if let Ok(PoolClientMsg::Submit { job_id, .. }) = serde_json::from_str(&unexpected)
                {
                    panic!("stale share leaked across reconnect for job {job_id}");
                }
            }
            let _ = ws2.close(None);
        });

        let stop = Arc::new(AtomicBool::new(false));
        let tel = Arc::new(PoolLiveTelemetry::new(ws_url.clone()));
        let mut cfg = PoolMineConfig::new(ws_url, test_addr, "mock-rig", 1, false)
            .with_network(Network::Devnet);
        cfg.reconnect_delay = Duration::from_millis(60);

        let tel_watch = Arc::clone(&tel);
        let stop_watch = Arc::clone(&stop);
        let stopper = thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(12) {
                let s = tel_watch.snapshot();
                if s.height >= 11 && s.accepted_shares >= 2 {
                    thread::sleep(Duration::from_millis(220));
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            stop_watch.store(true, Ordering::SeqCst);
        });

        let stats =
            run_pool_miner_with_telemetry(&cfg, Arc::clone(&stop), Arc::clone(&tel)).unwrap();
        let _ = stopper.join();
        server_handle.join().unwrap();

        assert!(stats.accepted_shares >= 2);
        let subs = submitted_jobs.lock().unwrap();
        assert!(subs.iter().any(|(c, j)| *c == 1 && j == "j1"));
        assert!(subs.iter().any(|(c, j)| *c == 1 && j == "j2"));
    }

    #[test]
    fn welcome_network_mismatch_fails_cleanly_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");
        let (dx_v, dx_h, _) = parse_address_for_network(
            "xsl1:0101010101010101010101010101010101010101010101010101010101010101",
            Network::Mainnet,
        )
        .unwrap();
        let mainnet_addr = crate::crypto::format_address_bech32m(Network::Mainnet, dx_v, &dx_h);

        thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut ws = tungstenite::accept(tcp).unwrap();
            let _ = ws.read();
            ws.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Testnet Pool".into(),
                    network: "testnet".into(),
                    fee_bps: 0,
                    maturity: 6,
                    min_payout_grains: 0,
                    worker_id: "w-1".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ))
            .unwrap();
        });

        let mut cfg = PoolMineConfig::new(ws_url, mainnet_addr, "rig", 1, false)
            .with_network(Network::Mainnet);
        cfg.reconnect_delay = Duration::from_millis(50);
        let stop = Arc::new(AtomicBool::new(false));
        let err = run_pool_miner(&cfg, stop).unwrap_err();
        assert!(err.contains("network mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn job_sent_before_welcome_is_ignored_until_handshake_validates() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");
        let params = NetworkParams::for_network(Network::Devnet);
        let seed_hex = hex::encode(genesis_randomx_seed(&params));
        let hdr = BlockHeader {
            version: 1,
            prev_hash: [0x77; 32],
            merkle_root: [0x88; 32],
            timestamp: 1_796_256_300,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let hdr_hex = hex::encode(hdr.to_bytes());
        let (dx_v, dx_h, _) = parse_address_for_network(
            "xsl1:0101010101010101010101010101010101010101010101010101010101010101",
            Network::Devnet,
        )
        .unwrap();
        let devnet_addr = crate::crypto::format_address_bech32m(Network::Devnet, dx_v, &dx_h);

        let leaked_submit = Arc::new(AtomicBool::new(false));
        let leaked_c = Arc::clone(&leaked_submit);
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let mut ws = tungstenite::accept(tcp).unwrap();
            let _ = ws.read(); // Hello

            // Send a Job BEFORE Welcome — client must ignore it and not hash/submit.
            ws.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Job {
                    job_id: "pre-welcome".into(),
                    height: 1,
                    header_hex: hdr_hex,
                    seed_hash: seed_hex,
                    network_target_bits: Some(params.initial_target_bits),
                    share_target_hex: String::new(),
                    share_difficulty: 1,
                    nonce_start: 1,
                    nonce_end: 100_000,
                    clean_jobs: true,
                })
                .unwrap(),
            ))
            .unwrap();

            if let Ok(Message::Text(txt)) = ws.read() {
                if matches!(serde_json::from_str(&txt), Ok(PoolClientMsg::Submit { .. })) {
                    leaked_c.store(true, Ordering::SeqCst);
                }
            }

            // Now send a mismatched Welcome so the miner terminates cleanly.
            let _ = ws.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Wrong Net Pool".into(),
                    network: "mainnet".into(),
                    fee_bps: 0,
                    maturity: 24,
                    min_payout_grains: 0,
                    worker_id: "w-1".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ));
        });

        let mut cfg =
            PoolMineConfig::new(ws_url, devnet_addr, "rig", 1, false).with_network(Network::Devnet);
        cfg.reconnect_delay = Duration::from_millis(50);
        let stop = Arc::new(AtomicBool::new(false));
        let err = run_pool_miner(&cfg, stop).unwrap_err();
        server.join().unwrap();
        assert!(err.contains("network mismatch"), "unexpected error: {err}");
        assert!(
            !leaked_submit.load(Ordering::SeqCst),
            "client must not submit shares for a Job received before Welcome"
        );
    }
}

//! ℈ Scruple (`scruple-gui`) — Sparrow-grade desktop wallet, embedded full node, and
//! rotating-address RandomX solo miner for the Scruple (`XSL` / `℈`) UTXO chain.

mod byoe;
mod dialogs;
mod explorer;
mod fees;
mod icons;
mod miner;
mod multisig;
mod multisig_view;
mod pairing;
mod power;
mod snapshot;
mod theme;
mod ui_kit;
mod views;
mod visualizer;
mod wallet_store;
mod webcam_qr;

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
#[cfg(test)]
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clap::Parser;
use eframe::egui::{self, Margin, Ui};
use zeroize::{Zeroize, Zeroizing};

use scruple::chain::{ChainConfig, ChainState};
use scruple::crypto::{format_address_bech32m, Hash32};
use scruple::p2p::{start_p2p, NodeContext, NodeContextConfig, PEERS_FILENAME};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, DUST_FLOOR, GRAINS_PER_SCRUPLE,
    MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::pow::{genesis_randomx_seed, RandomXEngine};
use scruple::rpc::{
    resolve_static_rpc_token, start_rpc_with_token, write_rpc_cookie_file, RPC_COOKIE_FILENAME,
    RPC_TOKEN_ENV,
};
use scruple::types::{OutPoint, Utxo};
use scruple::wallet::{KeyRecord, TxBuildPreview, Wallet, DEFAULT_GAP_LIMIT};

use byoe::ByoeWizardState;
use miner::{
    load_saved_pools, save_pools_atomic, spawn_continuous_miner, spawn_gui_pool_miner,
    spawn_single_block_miner, MinerControl, MinerSettings, SavedPoolEntry,
};
use multisig::MultisigState;
use power::ActivityGuard;
use snapshot::{spawn_snapshot_worker, ChainTxHistoryRow, UiSnapshot};
use theme::{Palette, ThemeMode};
use wallet_store::{ActiveWallet, WalletFileInfo};

// ---------------------------------------------------------------- constants

const MIN_PRUNE_KEEP: u64 = 288;
const DEFAULT_SEND_AMOUNT: &str = "";
const HASHRATE_HISTORY_CAP: usize = 48;
const TOAST_LIFETIME_SECS: u64 = 7;

// ---------------------------------------------------------------- CLI args

#[derive(Parser, Debug)]
#[command(
    name = "scruple-gui",
    version,
    about = "Scruple (XSL / ℈) — Sparrow-grade desktop wallet, embedded full node, and solo miner"
)]
struct Args {
    /// Network preset (mainnet, testnet, or devnet)
    #[arg(long, default_value = "mainnet")]
    network: Network,
    /// Node data directory (redb chainstate, peers.json, .cookie, and default wallets/ dir;
    /// defaults to the OS application data directory, e.g. ~/Library/Application Support/Scruple on macOS)
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Direct wallet file path to open/create (e.g. --wallet ./home1.json)
    #[arg(long)]
    wallet: Option<PathBuf>,
    /// Multi-wallet directory for Sparrow-style wallet management (defaults to <data-dir>/wallets)
    #[arg(long)]
    wallets: Option<PathBuf>,
    /// Open this wallet (by name) from --wallets on startup
    #[arg(long)]
    open: Option<String>,
    /// Initial tab: overview, activity, addresses, coins, send, receive, multisig, node
    #[arg(long, default_value = "overview")]
    tab: String,
    /// TCP P2P bind address (defaults to 0.0.0.0:<network default_p2p_port>; use --no-listen for outbound-only mode)
    #[arg(long)]
    p2p: Option<String>,
    /// HTTP JSON-RPC bind address (defaults to 127.0.0.1:<network default_rpc_port>)
    #[arg(long)]
    rpc: Option<String>,
    /// Optional explicit public numeric IP:port advertised in P2P HELLO instead of auto-discovery
    #[arg(long)]
    external_addr: Option<String>,
    /// Disable inbound P2P listening and peer discovery announcement (outbound-only private mode)
    #[arg(long, default_value_t = false)]
    no_listen: bool,
    /// Initial explicit peer addresses (repeatable; bypasses /16 subnet diversity for LAN clusters)
    #[arg(long = "peer")]
    peers: Vec<String>,
    /// Extra DNS/bootstrap seed addresses (repeatable, host:port)
    #[arg(long = "seed")]
    seeds: Vec<String>,
    /// Disable built-in network DNS seed resolution
    #[arg(long, default_value_t = false)]
    no_dns_seeds: bool,
    /// Maximum concurrent inbound P2P peer connections (default 128, max 1024)
    #[arg(long)]
    max_inbound: Option<usize>,
    /// Optional block pruning: keep only the most recent N (>= 288) full blocks
    #[arg(long)]
    prune: Option<u64>,
    /// Maintain a persistent txid -> (height, tx_index) index in redb for `get_tx` RPC queries (mutually exclusive with --prune)
    #[arg(long, default_value_t = false)]
    txindex: bool,
    /// Optional extra path to mirror the generated RPC .cookie file (mode 0600); <data-dir>/.cookie is always written
    #[arg(long)]
    rpc_cookie: Option<PathBuf>,
    /// Optional persistent RPC auth token (or path to a 0600 token file) instead of rotating `.cookie` on restart; must be >= 32 non-whitespace ASCII chars (prefer a file path or $SCRUPLE_RPC_TOKEN)
    #[arg(long)]
    rpc_token: Option<String>,
}

// ---------------------------------------------------------------- formatting & helpers

pub(crate) fn fmt_grains(grains: u64) -> String {
    let digits = grains.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub(crate) fn fmt_xsl(grains: u64) -> String {
    let whole = grains / GRAINS_PER_SCRUPLE;
    let frac = grains % GRAINS_PER_SCRUPLE;
    if frac == 0 {
        format!("{whole}.00")
    } else {
        format!("{whole}.{frac:08}")
            .trim_end_matches('0')
            .to_string()
    }
}

pub(crate) fn fmt_xsl_sym(grains: u64) -> String {
    format!("{SYMBOL} {} {TICKER}", fmt_xsl(grains))
}

pub(crate) fn fmt_xsl_signed(grains: i64) -> String {
    if grains < 0 {
        format!("-{SYMBOL} {}", fmt_xsl(grains.unsigned_abs()))
    } else {
        format!("+{SYMBOL} {}", fmt_xsl(grains as u64))
    }
}

pub(crate) fn parse_scruples(input: &str) -> Result<u64, String> {
    let s = input.trim().trim_start_matches(SYMBOL).trim();
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let all_digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if (int_part.is_empty() && frac_part.is_empty())
        || !all_digits(int_part)
        || !all_digits(frac_part)
    {
        return Err(format!(
            "invalid amount {input:?}: expected a plain decimal XSL value like 0.5"
        ));
    }
    if frac_part.len() > 8 {
        return Err(format!(
            "invalid amount {input:?}: at most 8 decimal places (1 grain = 0.00000001 XSL)"
        ));
    }
    let too_large = || format!("invalid amount {input:?}: too large");
    let whole: u64 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().map_err(|_| too_large())?
    };
    let mut frac: u64 = 0;
    for i in 0..8 {
        let digit = frac_part
            .as_bytes()
            .get(i)
            .map_or(0, |b| u64::from(b - b'0'));
        frac = frac * 10 + digit;
    }
    whole
        .checked_mul(GRAINS_PER_SCRUPLE)
        .and_then(|g| g.checked_add(frac))
        .ok_or_else(too_large)
}

pub(crate) fn outpoint_key(op: &OutPoint) -> String {
    format!("{}:{}:{}", op.height, op.tx_index, op.out_index)
}

pub(crate) fn short(s: &str, keep: usize) -> String {
    let char_count = s.chars().count();
    if char_count <= keep.saturating_mul(2).saturating_add(1) {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(keep).collect();
        let suffix: String = s.chars().skip(char_count - keep).collect();
        format!("{prefix}…{suffix}")
    }
}

#[allow(dead_code)]
pub(crate) fn short_path(p: &Path) -> String {
    let s = p.display().to_string();
    let count = s.chars().count();
    if count > 42 {
        let tail: String = s.chars().skip(count - 41).collect();
        format!("…{tail}")
    } else {
        s
    }
}

pub(crate) fn fmt_time(secs: u64) -> String {
    if secs == 0 {
        return "—".into();
    }
    use chrono::{Local, TimeZone, Utc};
    Utc.timestamp_opt(secs as i64, 0)
        .single()
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "—".into())
}

fn write_cookie_file_0600(path: &Path, cookie: &str) -> Result<(), String> {
    write_rpc_cookie_file(path, cookie)
        .map_err(|e| format!("failed to write RPC cookie {}: {e}", path.display()))
}

pub(crate) trait AddrHashLookup {
    fn addr_hash_or_zero(&self) -> Hash32;
}
impl AddrHashLookup for KeyRecord {
    fn addr_hash_or_zero(&self) -> Hash32 {
        self.addr_hash().unwrap_or([0u8; 32])
    }
}

// ---------------------------------------------------------------- types & state

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    Activity,
    Addresses,
    Coins,
    Send,
    Receive,
    Multisig,
    Visualizer,
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddrFilter {
    All,
    Receive,
    Change,
}

#[derive(Clone)]
pub(crate) struct StaticChainInfo {
    pub(crate) genesis_hash: String,
    pub(crate) genesis_ts: u64,
    pub(crate) epoch0_seed: String,
    pub(crate) prune_keep: Option<u64>,
}

/// UI-only form & view state tied to the currently opened wallet (reset on wallet switch).
pub(crate) struct WalletViewState {
    pub(crate) selected_coins: HashSet<OutPoint>,
    pub(crate) label_drafts: HashMap<String, String>,
    pub(crate) send_to: String,
    pub(crate) send_amount: String,
    pub(crate) send_max: bool,
    pub(crate) send_fee_rate: u64,
    pub(crate) send_fee_rate_text: String,
    pub(crate) use_selected_coins: bool,
    pub(crate) addr_query: String,
    pub(crate) addr_unused_only: bool,
    pub(crate) addr_filter: AddrFilter,
    pub(crate) recv_show_change: bool,
    pub(crate) hist_query: String,
    pub(crate) hist_dir: usize,
}

impl Default for WalletViewState {
    fn default() -> Self {
        Self {
            selected_coins: HashSet::new(),
            label_drafts: HashMap::new(),
            send_to: String::new(),
            send_amount: DEFAULT_SEND_AMOUNT.to_string(),
            send_max: false,
            send_fee_rate: MIN_RELAY_FEE_PER_BYTE,
            send_fee_rate_text: MIN_RELAY_FEE_PER_BYTE.to_string(),
            use_selected_coins: false,
            addr_query: String::new(),
            addr_unused_only: false,
            addr_filter: AddrFilter::All,
            recv_show_change: false,
            hist_query: String::new(),
            hist_dir: 0,
        }
    }
}

pub(crate) enum Dialog {
    Create {
        name: String,
        target_path: Option<PathBuf>,
        passphrase: String,
        confirm: String,
        byoe: ByoeWizardState,
        error: Option<String>,
    },
    Backup {
        name: String,
        mnemonic: Zeroizing<String>,
    },
    BackupSeed {
        name: String,
        path: PathBuf,
        requires_passphrase: bool,
        passphrase_input: String,
        confirmed: bool,
        revealed_mnemonic: Option<Zeroizing<String>>,
        revealed_master_seed_hex: Option<Zeroizing<String>>,
        show_master_seed_hex: bool,
        is_hd: bool,
        has_mnemonic: bool,
        error: Option<String>,
    },
    Import {
        name: String,
        target_path: Option<PathBuf>,
        mnemonic: String,
        passphrase: String,
        confirm: String,
        error: Option<String>,
    },
    Unlock {
        name: String,
        path: PathBuf,
        passphrase: String,
        error: Option<String>,
    },
    Encrypt {
        passphrase: String,
        confirm: String,
        error: Option<String>,
    },
    ConfirmSend {
        to: String,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        preview: TxBuildPreview,
        send_max: bool,
        fee_rate: u64,
        coin_control: bool,
        verified_step: bool,
    },
    DeleteWallet {
        name: String,
        path: PathBuf,
    },
    Qr {
        address: String,
    },
    MultisigSyncQr {
        title: String,
        subtitle: String,
        payload: String,
        security_code: Option<String>,
    },
    TxDetail {
        entry: Box<ChainTxHistoryRow>,
    },
}

impl Dialog {
    pub(crate) fn zeroize_secrets(&mut self) {
        match self {
            Dialog::Create {
                passphrase,
                confirm,
                byoe,
                ..
            } => {
                passphrase.zeroize();
                confirm.zeroize();
                byoe.clear_input();
            }
            Dialog::Import {
                mnemonic,
                passphrase,
                confirm,
                ..
            } => {
                mnemonic.zeroize();
                passphrase.zeroize();
                confirm.zeroize();
            }
            Dialog::Unlock { passphrase, .. } => {
                passphrase.zeroize();
            }
            Dialog::Encrypt {
                passphrase,
                confirm,
                ..
            } => {
                passphrase.zeroize();
                confirm.zeroize();
            }
            Dialog::BackupSeed {
                passphrase_input,
                revealed_mnemonic,
                revealed_master_seed_hex,
                ..
            } => {
                passphrase_input.zeroize();
                if let Some(mut m) = revealed_mnemonic.take() {
                    m.zeroize();
                }
                if let Some(mut s) = revealed_master_seed_hex.take() {
                    s.zeroize();
                }
            }
            Dialog::Backup { .. }
            | Dialog::ConfirmSend { .. }
            | Dialog::DeleteWallet { .. }
            | Dialog::Qr { .. }
            | Dialog::MultisigSyncQr { .. }
            | Dialog::TxDetail { .. } => {}
        }
    }
}

pub(crate) struct ScrupleApp {
    // Embedded full node & snapshot worker
    pub(crate) ctx: Arc<NodeContext>,
    pub(crate) network: Network,
    pub(crate) data_dir: PathBuf,
    pub(crate) rpc_addr: String,
    pub(crate) static_info: StaticChainInfo,
    pub(crate) snapshot: Arc<Mutex<UiSnapshot>>,
    pub(crate) wallet_dirty: Arc<AtomicBool>,
    pub(crate) visualizer_active: Arc<AtomicBool>,
    pub(crate) snapshot_stop: Arc<AtomicBool>,
    pub(crate) snapshot_handle: Option<JoinHandle<()>>,
    /// Keeps macOS App Nap from throttling the embedded P2P/RPC node when backgrounded.
    _node_activity_guard: ActivityGuard,

    // Multi-wallet management
    pub(crate) wallets_dir: PathBuf,
    pub(crate) explicit_wallet_path: Option<PathBuf>,
    pub(crate) wallets: Vec<WalletFileInfo>,
    pub(crate) active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    pub(crate) view: WalletViewState,
    pub(crate) last_reconciled_height: u64,

    // Embedded RandomX solo & pool miner
    pub(crate) miner: Arc<MinerControl>,
    pub(crate) miner_handle: Option<JoinHandle<()>>,
    pub(crate) single_handle: Option<JoinHandle<()>>,
    pub(crate) max_threads: usize,
    pub(crate) miner_threads: usize,
    pub(crate) miner_full_mem: bool,
    pub(crate) miner_idle_only: bool,
    pub(crate) miner_idle_max_load: u8,
    pub(crate) miner_pool_mode: bool,
    pub(crate) saved_pools: Vec<SavedPoolEntry>,
    pub(crate) selected_pool_idx: usize,
    pub(crate) adding_pool: bool,
    pub(crate) new_pool_name: String,
    pub(crate) new_pool_url: String,
    pub(crate) new_pool_worker: String,
    pub(crate) new_pool_addr: String,
    pub(crate) hashrate_history: VecDeque<u64>,
    last_hashrate_sample: Instant,

    // Multisig & UI navigation / dialogs / visual polish
    pub(crate) multisig: MultisigState,
    pub(crate) tab: Tab,
    pub(crate) dialog: Option<Dialog>,
    pub(crate) new_peer: String,
    pub(crate) status_msg: Option<(bool, String, Instant)>,
    pub(crate) theme: ThemeMode,
    theme_applied: Option<ThemeMode>,
    copied_feedback: Option<(String, Instant)>,
}

impl ScrupleApp {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ctx: Arc<NodeContext>,
        data_dir: PathBuf,
        wallets_dir: PathBuf,
        explicit_wallet_path: Option<PathBuf>,
        initial_wallet: Option<ActiveWallet>,
        initial_unlock_dialog: Option<(String, PathBuf)>,
        network: Network,
        rpc_addr: String,
        initial_tab: Tab,
    ) -> Self {
        let static_info = {
            let c = ctx.chain.lock().unwrap();
            StaticChainInfo {
                genesis_hash: hex::encode(c.genesis_hash()),
                genesis_ts: c.params.genesis_timestamp,
                epoch0_seed: hex::encode(genesis_randomx_seed(&c.params)),
                prune_keep: c.prune_keep_blocks(),
            }
        };
        let wallets = wallet_store::list_wallets(&wallets_dir, explicit_wallet_path.as_deref());
        let active_wallet = Arc::new(Mutex::new(initial_wallet));
        let snapshot = Arc::new(Mutex::new(UiSnapshot {
            effective_listen_addr: ctx.effective_listen_addr(),
            ..UiSnapshot::default()
        }));
        let wallet_dirty = Arc::new(AtomicBool::new(true));
        let visualizer_active = Arc::new(AtomicBool::new(initial_tab == Tab::Visualizer));
        let snapshot_stop = Arc::new(AtomicBool::new(false));
        let snapshot_handle = spawn_snapshot_worker(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&snapshot),
            Arc::clone(&wallet_dirty),
            Arc::clone(&visualizer_active),
            Arc::clone(&snapshot_stop),
        );
        let max_threads = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 64);
        let default_threads = (max_threads / 2).max(1);

        let dialog = initial_unlock_dialog.map(|(name, path)| Dialog::Unlock {
            name,
            path,
            passphrase: String::new(),
            error: None,
        });

        let saved_pools = load_saved_pools(&data_dir);

        Self {
            ctx,
            network,
            data_dir,
            rpc_addr,
            static_info,
            snapshot,
            wallet_dirty,
            visualizer_active,
            snapshot_stop,
            snapshot_handle: Some(snapshot_handle),
            _node_activity_guard: ActivityGuard::begin_node(),
            wallets_dir,
            explicit_wallet_path,
            wallets,
            active_wallet,
            view: WalletViewState::default(),
            last_reconciled_height: u64::MAX,
            miner: Arc::new(MinerControl::new()),
            miner_handle: None,
            single_handle: None,
            max_threads,
            miner_threads: default_threads,
            miner_full_mem: false,
            miner_idle_only: false,
            miner_idle_max_load: scruple::idle::DEFAULT_IDLE_MAX_LOAD_PERCENT,
            miner_pool_mode: !saved_pools.is_empty(),
            saved_pools,
            selected_pool_idx: 0,
            adding_pool: false,
            new_pool_name: String::new(),
            new_pool_url: String::new(),
            new_pool_worker: "desktop".into(),
            new_pool_addr: String::new(),
            hashrate_history: VecDeque::with_capacity(HASHRATE_HISTORY_CAP),
            last_hashrate_sample: Instant::now(),
            multisig: MultisigState::default(),
            tab: initial_tab,
            dialog,
            new_peer: String::new(),
            status_msg: None,
            theme: ThemeMode::Dark,
            theme_applied: None,
            copied_feedback: None,
        }
    }

    pub(crate) fn set_ok(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((false, msg.into(), Instant::now()));
    }

    pub(crate) fn set_err(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((true, msg.into(), Instant::now()));
    }

    pub(crate) fn open_explorer_url(&mut self, url: &str) {
        if let Err(e) = explorer::open_explorer_url(url) {
            self.set_err(e);
        }
    }

    pub(crate) fn open_backup_seed_dialog(&mut self) {
        let info = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                (
                    aw.name.clone(),
                    aw.path.clone(),
                    aw.encrypted,
                    aw.wallet.is_hd(),
                    aw.wallet.has_recovery_mnemonic(),
                )
            })
        };
        match info {
            Some((name, path, encrypted, is_hd, has_mnemonic)) => {
                self.dialog = Some(Dialog::BackupSeed {
                    name,
                    path,
                    requires_passphrase: encrypted,
                    passphrase_input: String::new(),
                    confirmed: false,
                    revealed_mnemonic: None,
                    revealed_master_seed_hex: None,
                    show_master_seed_hex: false,
                    is_hd,
                    has_mnemonic,
                    error: None,
                });
            }
            None => self.set_err("Open or unlock a wallet first."),
        }
    }

    pub(crate) fn mark_copied(&mut self, key: &str) {
        self.copied_feedback = Some((key.to_owned(), Instant::now()));
    }

    pub(crate) fn was_just_copied(&self, key: &str) -> bool {
        self.copied_feedback
            .as_ref()
            .is_some_and(|(k, ts)| k == key && ts.elapsed() < Duration::from_secs(2))
    }

    pub(crate) fn mark_wallet_dirty(&self) {
        self.wallet_dirty.store(true, Ordering::Release);
    }

    pub(crate) fn refresh_wallet_list(&mut self) {
        self.wallets =
            wallet_store::list_wallets(&self.wallets_dir, self.explicit_wallet_path.as_deref());
    }

    pub(crate) fn is_wallet_open(&self) -> bool {
        self.active_wallet.lock().unwrap().is_some()
    }

    fn stop_and_join_miners(&mut self) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }
        self.miner.clear_active_payout();
    }

    pub(crate) fn stop_background_miner(&mut self) {
        let was_pool = self.miner.pool_active.load(Ordering::Relaxed);
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        self.set_ok(if was_pool {
            "Stopping RandomX CPU pool miner…"
        } else {
            "Stopping RandomX CPU solo miner…"
        });
    }

    fn zeroize_all_secrets(&mut self) {
        if let Some(mut d) = self.dialog.take() {
            d.zeroize_secrets();
        }
        self.multisig.reset_wizard_and_secrets();
        let mut guard = self.active_wallet.lock().unwrap();
        if let Some(mut aw) = guard.take() {
            aw.zeroize_passphrase();
        }
    }

    pub(crate) fn save_active_wallet(&mut self) {
        let res = {
            let guard = self.active_wallet.lock().unwrap();
            match guard.as_ref() {
                Some(aw) => aw.save_locked(),
                None => Ok(()),
            }
        };
        if let Err(e) = res {
            self.set_err(format!("Save failed: {e}"));
        }
    }

    pub(crate) fn set_active_wallet(&mut self, aw: ActiveWallet) {
        self.stop_and_join_miners();
        {
            let mut guard = self.active_wallet.lock().unwrap();
            if let Some(mut prev) = guard.take() {
                let _ = prev.save_locked();
                prev.zeroize_passphrase();
            }
            *guard = Some(aw);
        }
        self.multisig.reset_wizard_and_secrets();
        self.view = WalletViewState::default();
        self.last_reconciled_height = u64::MAX;
        self.mark_wallet_dirty();
    }

    pub(crate) fn open_wallet_file(
        &mut self,
        info: &WalletFileInfo,
        passphrase: Option<Zeroizing<String>>,
    ) {
        {
            let guard = self.active_wallet.lock().unwrap();
            if guard.as_ref().is_some_and(|aw| aw.path == info.path) {
                return;
            }
        }
        self.stop_and_join_miners();
        self.save_active_wallet();
        match wallet_store::open_wallet_locked(
            &info.path,
            passphrase.as_deref().map(String::as_str),
        ) {
            Ok((wallet, encrypted, lock)) => {
                self.set_active_wallet(ActiveWallet {
                    name: info.name.clone(),
                    path: info.path.clone(),
                    encrypted,
                    passphrase,
                    wallet,
                    _lock: lock,
                });
                self.set_ok(format!(
                    "Opened wallet '{}' (exclusive file lock held).",
                    info.name
                ));
            }
            Err(e) => self.set_err(format!("Failed to open wallet: {e}")),
        }
    }

    pub(crate) fn close_active_wallet(&mut self, lock_message: bool) {
        self.stop_and_join_miners();
        let closed_name = {
            let mut guard = self.active_wallet.lock().unwrap();
            if let Some(mut aw) = guard.take() {
                let _ = aw.save_locked();
                aw.zeroize_passphrase();
                Some(aw.name.clone())
            } else {
                None
            }
        };
        self.multisig.reset_wizard_and_secrets();
        self.view = WalletViewState::default();
        self.last_reconciled_height = u64::MAX;
        self.mark_wallet_dirty();
        if let Some(name) = closed_name {
            if lock_message {
                self.set_ok(format!("Locked wallet '{name}' (lock released)."));
            } else {
                self.set_ok(format!("Closed wallet '{name}' (lock released)."));
            }
        }
    }

    pub(crate) fn open_create_dialog(&mut self, direct_path: Option<PathBuf>) {
        let default_name = direct_path
            .as_deref()
            .map(wallet_store::wallet_name_from_path)
            .unwrap_or_default();
        self.dialog = Some(Dialog::Create {
            name: default_name,
            target_path: direct_path,
            passphrase: String::new(),
            confirm: String::new(),
            byoe: ByoeWizardState::default(),
            error: None,
        });
    }

    pub(crate) fn open_import_dialog(&mut self, direct_path: Option<PathBuf>) {
        let default_name = direct_path
            .as_deref()
            .map(wallet_store::wallet_name_from_path)
            .unwrap_or_default();
        self.dialog = Some(Dialog::Import {
            name: default_name,
            target_path: direct_path,
            mnemonic: String::new(),
            passphrase: String::new(),
            confirm: String::new(),
            error: None,
        });
    }

    fn maybe_reconcile_wallet(
        &mut self,
        snap_height: u64,
        snap_wallet_path: &Option<PathBuf>,
        owned: &Option<(u64, HashSet<OutPoint>)>,
    ) {
        let Some((owned_height, live_outpoints)) = owned else {
            return;
        };
        if *owned_height != snap_height || self.last_reconciled_height == snap_height {
            return;
        }
        let changed = {
            let mut guard = self.active_wallet.lock().unwrap();
            let Some(aw) = guard.as_mut() else {
                return;
            };
            if snap_wallet_path.as_ref() != Some(&aw.path) {
                return;
            }
            if !aw.wallet.pending_spent.is_empty()
                || aw.wallet.tx_history.iter().any(|e| !e.confirmed)
            {
                let before_pending = aw.wallet.pending_spent.len();
                let before_unconfirmed =
                    aw.wallet.tx_history.iter().filter(|e| !e.confirmed).count();
                aw.wallet.reconcile_with_owned_outpoints(live_outpoints);
                let after_unconfirmed =
                    aw.wallet.tx_history.iter().filter(|e| !e.confirmed).count();
                if aw.wallet.pending_spent.len() != before_pending
                    || after_unconfirmed != before_unconfirmed
                {
                    let _ = aw.save_locked();
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        self.last_reconciled_height = snap_height;
        if changed {
            self.mark_wallet_dirty();
        }
    }

    pub(crate) fn rescan_active_wallet(&mut self) {
        let res = {
            let mut guard = self.active_wallet.lock().unwrap();
            let Some(aw) = guard.as_mut() else {
                return;
            };
            match wallet_store::rescan_wallet_local(&self.ctx, &mut aw.wallet, DEFAULT_GAP_LIMIT) {
                Ok(outcome) => aw.save_locked().map(|()| outcome),
                Err(e) => Err(e),
            }
        };
        match res {
            Ok(outcome) => {
                self.mark_wallet_dirty();
                self.set_ok(format!(
                    "Rescan done: +{} derived keys, {} UTXOs, {} total{}.",
                    outcome.summary.derived_keys,
                    outcome.summary.matched_utxos,
                    fmt_xsl_sym(outcome.summary.total_balance),
                    outcome.sync_suffix()
                ));
            }
            Err(e) => self.set_err(e),
        }
    }

    pub(crate) fn derive_next_receive(&mut self, known_used: &HashSet<Hash32>) {
        let res = {
            let mut guard = self.active_wallet.lock().unwrap();
            match guard.as_mut() {
                Some(aw) => match self.ctx.chain.try_lock() {
                    Ok(chain) => {
                        let mp_hashes: HashSet<Hash32> = chain
                            .mempool_txs()
                            .into_iter()
                            .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                            .collect();
                        let derived = aw
                            .wallet
                            .try_next_unused_receive_address(|hash: &Hash32| {
                                known_used.contains(hash)
                                    || mp_hashes.contains(hash)
                                    || !chain.utxos_for_addresses(&[*hash]).is_empty()
                                    || !chain.seen_addresses(&[*hash]).is_empty()
                            })
                            .map_err(|e| e.to_string());
                        drop(chain);
                        derived.and_then(|rec| aw.save_locked().map(|()| rec))
                    }
                    Err(_) => Err(
                        "Node is busy validating blocks; try deriving a new address again in a moment."
                            .into(),
                    ),
                },
                None => Err("Open or unlock a wallet first.".into()),
            }
        };
        match res {
            Ok(rec) => {
                self.mark_wallet_dirty();
                self.set_ok(format!(
                    "Derived receive address #{} ({})",
                    rec.index.unwrap_or(0),
                    short(&rec.address, 10)
                ));
            }
            Err(e) => self.set_err(e),
        }
    }

    // ------------------------------------------------------------ mining

    pub(crate) fn start_background_miner(&mut self, known_used: &HashSet<Hash32>) {
        if !self.is_wallet_open() {
            self.set_err("Open or unlock a wallet before mining.");
            return;
        }
        if self.miner.single_running.load(Ordering::SeqCst) {
            self.set_err("A single-block mine is currently running.");
            return;
        }
        if self.miner.running.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }

        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;

        self.miner_handle = Some(spawn_continuous_miner(
            Arc::clone(&self.ctx),
            Arc::clone(&self.active_wallet),
            Arc::clone(&self.miner),
            Arc::clone(&self.wallet_dirty),
            known_used.clone(),
            MinerSettings {
                threads,
                full_mem,
                idle: self.idle_config(),
            },
        ));

        let mode_label = if full_mem {
            "Full-Memory 2 GB"
        } else {
            "Light 256 MB"
        };
        self.set_ok(format!(
            "RandomX solo miner started ({threads} threads, {mode_label}; payout rotates per found block)."
        ));
    }

    pub(crate) fn idle_config(&self) -> Option<scruple::idle::IdleConfig> {
        self.miner_idle_only.then(|| {
            scruple::idle::IdleConfig::default().with_max_load(Some(self.miner_idle_max_load))
        })
    }

    pub(crate) fn mine_single_block(&mut self, known_used: &HashSet<Hash32>) {
        if !self.is_wallet_open() {
            self.set_err("Open or unlock a wallet before mining.");
            return;
        }
        if self.miner.running.load(Ordering::SeqCst)
            || self.miner.single_running.swap(true, Ordering::SeqCst)
        {
            self.set_err("Miner is already running.");
            return;
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }

        self.miner.single_cancel.store(false, Ordering::SeqCst);
        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;

        self.single_handle = Some(spawn_single_block_miner(
            Arc::clone(&self.ctx),
            Arc::clone(&self.active_wallet),
            Arc::clone(&self.miner),
            Arc::clone(&self.wallet_dirty),
            known_used.clone(),
            MinerSettings {
                threads,
                full_mem,
                idle: self.idle_config(),
            },
        ));

        self.set_ok(format!(
            "Mining 1 RandomX block ({threads} threads, {}; payout rotates on accept)…",
            if full_mem { "Full-Memory" } else { "Light" }
        ));
    }

    pub(crate) fn add_saved_pool(&mut self) {
        let name = self.new_pool_name.trim().to_string();
        let url = match scruple::pool::validate_pool_url(&self.new_pool_url) {
            Ok(u) => u,
            Err(e) => {
                self.set_err(e);
                return;
            }
        };
        let label = if name.is_empty() {
            "Custom Pool".to_string()
        } else {
            name
        };
        let worker = {
            let t = self.new_pool_worker.trim();
            if t.is_empty() {
                "desktop".to_string()
            } else {
                t.to_string()
            }
        };
        let custom_addr = self.new_pool_addr.trim().to_string();
        if !custom_addr.is_empty() {
            if let Err(e) = scruple::crypto::parse_address_for_network(&custom_addr, self.network) {
                self.set_err(format!(
                    "Invalid payout address for {:?}: {e}",
                    self.network
                ));
                return;
            }
        }
        self.saved_pools.push(SavedPoolEntry {
            name: label.clone(),
            url,
            worker,
            custom_address: custom_addr,
        });
        self.selected_pool_idx = self.saved_pools.len() - 1;
        if let Err(e) = save_pools_atomic(&self.data_dir, &self.saved_pools) {
            self.set_err(e);
            return;
        }
        self.adding_pool = false;
        self.new_pool_name.clear();
        self.new_pool_url.clear();
        self.new_pool_addr.clear();
        self.set_ok(format!("Saved pool profile `{label}`."));
    }

    pub(crate) fn remove_selected_pool(&mut self) {
        if self.selected_pool_idx < self.saved_pools.len() {
            let removed = self.saved_pools.remove(self.selected_pool_idx);
            if self.selected_pool_idx >= self.saved_pools.len() && !self.saved_pools.is_empty() {
                self.selected_pool_idx = self.saved_pools.len() - 1;
            } else if self.saved_pools.is_empty() {
                self.selected_pool_idx = 0;
            }
            if let Err(e) = save_pools_atomic(&self.data_dir, &self.saved_pools) {
                self.set_err(e);
                return;
            }
            self.set_ok(format!("Removed pool profile `{}`.", removed.name));
        }
    }

    pub(crate) fn start_pool_miner(&mut self) {
        if self.miner.single_running.load(Ordering::SeqCst) {
            self.set_err("A single-block mine is currently running.");
            return;
        }
        let Some(entry) = self.saved_pools.get(self.selected_pool_idx).cloned() else {
            self.set_err("Add or select a mining pool before starting Pool Mining.");
            return;
        };
        let reward_address = if !entry.custom_address.trim().is_empty() {
            entry.custom_address.trim().to_string()
        } else {
            let net = self.network;
            let found_addr = {
                let guard = self.active_wallet.lock().unwrap();
                guard.as_ref().and_then(|aw| {
                    let k = aw
                        .wallet
                        .keys
                        .iter()
                        .find(|k| !k.is_change())
                        .or_else(|| aw.wallet.keys.first())?;
                    k.addr_hash()
                        .ok()
                        .map(|h| format_address_bech32m(net, ADDR_VERSION_SQISIGN_L1, &h))
                })
            };
            match found_addr {
                Some(addr) => addr,
                None => {
                    self.set_err(
                        "Open a wallet or set a custom payout address on the pool profile.",
                    );
                    return;
                }
            }
        };
        if let Err(e) = scruple::crypto::parse_address_for_network(&reward_address, self.network) {
            self.set_err(format!(
                "Invalid payout address for {:?}: {e}",
                self.network
            ));
            return;
        }
        if self.miner.running.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;
        let worker = if entry.worker.trim().is_empty() {
            "desktop".to_string()
        } else {
            entry.worker.trim().to_string()
        };
        self.miner_handle = Some(spawn_gui_pool_miner(
            entry.url.clone(),
            reward_address,
            worker,
            self.network,
            Arc::clone(&self.miner),
            MinerSettings {
                threads,
                full_mem,
                idle: self.idle_config(),
            },
        ));
        let mode_label = if full_mem {
            "Full-Memory 2 GB"
        } else {
            "Light 256 MB"
        };
        self.set_ok(format!(
            "Pool miner started -> {} ({threads} threads, {mode_label}).",
            entry.name
        ));
    }

    // ------------------------------------------------------------ sending

    pub(crate) fn build_send_preview(
        &self,
        snap: &UiSnapshot,
        recipient_version: u8,
        recipient_hash: Hash32,
    ) -> Result<(Vec<(OutPoint, Utxo)>, TxBuildPreview), String> {
        let rate = self.view.send_fee_rate.max(MIN_RELAY_FEE_PER_BYTE);
        let amount_opt = if self.view.send_max {
            None
        } else if self.view.send_amount.trim().is_empty() {
            return Err("Enter a send amount or click Send Max".into());
        } else {
            let amt = parse_scruples(&self.view.send_amount)?;
            if amt == 0 {
                return Err("Enter a send amount or click Send Max".into());
            }
            if amt < DUST_FLOOR {
                return Err(format!(
                    "Amount {} is below dust floor ({} grains / {})",
                    fmt_xsl_sym(amt),
                    fmt_grains(DUST_FLOOR),
                    fmt_xsl_sym(DUST_FLOOR),
                ));
            }
            Some(amt)
        };

        let guard = self.active_wallet.lock().unwrap();
        let aw = guard
            .as_ref()
            .ok_or_else(|| "Open or unlock a wallet before sending.".to_string())?;

        if self.view.use_selected_coins {
            let selected: Vec<(OutPoint, Utxo)> = snap
                .utxos
                .iter()
                .filter(|s| self.view.selected_coins.contains(&s.outpoint) && s.mature)
                .map(|s| (s.outpoint, s.utxo.clone()))
                .collect();
            if selected.is_empty() {
                return Err("No mature coins selected in the Coins tab".into());
            }
            let preview = aw
                .wallet
                .preview_coin_control_tx(
                    &selected,
                    recipient_version,
                    recipient_hash,
                    amount_opt,
                    rate,
                    None,
                )
                .map_err(|e| e.to_string())?;
            Ok((selected, preview))
        } else {
            aw.wallet
                .select_coins_for_fee_rate(
                    &snap.mature_utxos,
                    recipient_version,
                    recipient_hash,
                    amount_opt,
                    rate,
                    None,
                )
                .map_err(|e| e.to_string())
        }
    }

    pub(crate) fn do_send_coin_control(
        &mut self,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        amount_opt: Option<u64>,
        fee_rate: u64,
        known_used: &HashSet<Hash32>,
    ) {
        let submit_res = {
            let mut guard = self.active_wallet.lock().unwrap();
            match guard.as_mut() {
                Some(aw) => match self.ctx.chain.try_lock() {
                    Ok(mut chain) => {
                        let mp_hashes: HashSet<Hash32> = chain
                            .mempool_txs()
                            .into_iter()
                            .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                            .collect();
                        let built = aw
                            .wallet
                            .build_and_sign_tx_coin_control(
                                &selected_utxos,
                                recipient_version,
                                recipient_hash,
                                amount_opt,
                                fee_rate.max(MIN_RELAY_FEE_PER_BYTE),
                                None,
                                |hash: &Hash32| {
                                    known_used.contains(hash)
                                        || mp_hashes.contains(hash)
                                        || !chain.utxos_for_addresses(&[*hash]).is_empty()
                                        || !chain.seen_addresses(&[*hash]).is_empty()
                                },
                            )
                            .map_err(|e| format!("Build failed: {e}"));
                        match built {
                            Ok((tx, built_preview)) => {
                                let size = tx.to_bytes().len();
                                let add_res = chain.add_to_mempool(tx.clone());
                                drop(chain);
                                match add_res {
                                    Ok((txid, paid_fee)) => {
                                        aw.wallet.record_pending_tx_to(
                                            &tx,
                                            recipient_version,
                                            recipient_hash,
                                            built_preview.send_amount,
                                            paid_fee,
                                        );
                                        let save_res = aw.save_locked();
                                        Ok((tx, txid, paid_fee, size, built_preview, save_res))
                                    }
                                    Err(e) => Err(format!("Broadcast failed: {e}")),
                                }
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(_) => {
                        Err("Node is busy validating blocks; try sending again in a moment.".into())
                    }
                },
                None => Err("Open or unlock a wallet before sending.".into()),
            }
        };

        match submit_res {
            Ok((tx, txid, paid_fee, size, built_preview, save_res)) => {
                for (op, _) in &selected_utxos {
                    self.view.selected_coins.remove(op);
                }
                self.view.send_to.clear();
                self.view.send_amount.clear();
                self.view.send_max = false;
                self.mark_wallet_dirty();
                self.ctx.relay_tx(&tx, true);
                if let Err(e) = save_res {
                    self.set_err(format!("Broadcasted tx, but wallet save failed: {e}"));
                } else {
                    self.set_ok(format!(
                        "Broadcasted SQIsign tx {} ({size} B, sent {}, fee {} gr / {:.2} gr/B)",
                        short(&hex::encode(txid), 10),
                        fmt_xsl_sym(built_preview.send_amount),
                        fmt_grains(paid_fee),
                        paid_fee as f64 / size.max(1) as f64
                    ));
                }
                self.tab = Tab::Activity;
            }
            Err(e) => self.set_err(e),
        }
    }

    // ------------------------------------------------------------ wallet helpers

    pub(crate) fn next_unused_receive_preview(
        &self,
        snap: &UiSnapshot,
    ) -> Option<(Option<u32>, String, Option<String>)> {
        let guard = self.active_wallet.lock().unwrap();
        let aw = guard.as_ref()?;
        let mut recv_keys: Vec<&KeyRecord> =
            aw.wallet.keys.iter().filter(|k| !k.is_change()).collect();
        recv_keys.sort_by_key(|k| match k.index {
            Some(i) => (0u8, i),
            None => (1u8, u32::MAX),
        });
        let highest_used = recv_keys
            .iter()
            .filter_map(|k| {
                let h = k.addr_hash_or_zero();
                if snap.used_addr_hashes.contains(&h) {
                    k.index
                } else {
                    None
                }
            })
            .max();
        let picked = recv_keys
            .iter()
            .find(|k| {
                let h = k.addr_hash_or_zero();
                if snap.used_addr_hashes.contains(&h) {
                    return false;
                }
                if let Some(i) = k.index {
                    if highest_used.is_some_and(|hi| i <= hi) {
                        return false;
                    }
                }
                true
            })
            .copied()
            .or_else(|| recv_keys.last().copied())
            .or_else(|| aw.wallet.keys.last())?;
        let lbl = aw.wallet.get_label(&picked.address).map(ToOwned::to_owned);
        Some((picked.index, picked.address.clone(), lbl))
    }

    pub(crate) fn inline_label_cell(
        &mut self,
        ui: &mut Ui,
        key: &str,
        hint: &str,
        width: f32,
    ) -> bool {
        let existing_in_wallet = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .and_then(|aw| aw.wallet.get_label(key).map(ToOwned::to_owned))
                .unwrap_or_default()
        };
        let id = ui.make_persistent_id(("label_cell", key));
        let had_focus = ui.ctx().memory(|m| m.has_focus(id));
        let draft = self
            .view
            .label_drafts
            .entry(key.to_string())
            .or_insert_with(|| existing_in_wallet.clone());
        if !had_focus && *draft != existing_in_wallet {
            *draft = existing_in_wallet.clone();
        }
        let resp = ui.add(
            egui::TextEdit::singleline(draft)
                .id(id)
                .hint_text(hint)
                .desired_width(width),
        );
        let committed = resp.lost_focus()
            || (resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if committed {
            let trimmed = draft.trim().to_string();
            if trimmed != existing_in_wallet {
                let mut guard = self.active_wallet.lock().unwrap();
                if let Some(aw) = guard.as_mut() {
                    if trimmed.is_empty() {
                        aw.wallet.remove_label(key);
                    } else {
                        aw.wallet.set_label(key.to_string(), trimmed.clone());
                    }
                }
                *draft = trimmed;
                return true;
            }
        }
        false
    }

    fn sample_miner_hashrate(&mut self) {
        let active = self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed);
        if self.last_hashrate_sample.elapsed() < Duration::from_millis(500) {
            return;
        }
        self.last_hashrate_sample = Instant::now();
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        if active || !self.hashrate_history.is_empty() {
            if self.hashrate_history.len() >= HASHRATE_HISTORY_CAP {
                self.hashrate_history.pop_front();
            }
            self.hashrate_history
                .push_back(if active { hps } else { 0 });
        }
    }
}

impl eframe::App for ScrupleApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        self.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.snapshot_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }
        self.ctx.shutdown();
        self.zeroize_all_secrets();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Apply custom design system whenever theme mode changes
        if self.theme_applied != Some(self.theme) {
            theme::apply_theme(&ctx, self.theme);
            self.theme_applied = Some(self.theme);
        }
        let palette = Palette::for_mode(self.theme);

        // Smooth animation tick when mining/syncing, calm 500ms tick otherwise
        let is_animating = self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed)
            || self.miner.initializing_dataset.load(Ordering::Relaxed);
        ctx.request_repaint_after(Duration::from_millis(if is_animating { 60 } else { 500 }));

        self.sample_miner_hashrate();

        if let Some((is_err, msg)) = self.miner.take_event() {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }

        // Auto-expire info toasts cleanly after TOAST_LIFETIME_SECS
        if let Some((is_err, _, ts)) = &self.status_msg {
            let ttl = if *is_err {
                TOAST_LIFETIME_SECS * 2
            } else {
                TOAST_LIFETIME_SECS
            };
            if ts.elapsed() > Duration::from_secs(ttl) {
                self.status_msg = None;
            }
        }

        let snap = self.snapshot.lock().unwrap().clone();
        self.maybe_reconcile_wallet(snap.height, &snap.wallet_path, &snap.owned_outpoints);

        // Left navigation & wallet rail
        self.render_sidebar(ui, &snap, &palette);
        self.visualizer_active
            .store(self.tab == Tab::Visualizer, Ordering::Release);

        // Main content canvas with generous margins
        let central_frame = egui::Frame::new()
            .fill(palette.bg_canvas)
            .inner_margin(Margin::symmetric(26, 20));

        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ui, |ui| {
                self.render_page_header(ui, &snap, &palette);
                match self.tab {
                    Tab::Overview => self.tab_overview(ui, &snap, &palette),
                    Tab::Activity => self.tab_activity(ui, &snap, &palette),
                    Tab::Addresses => self.tab_addresses(ui, &snap, &palette),
                    Tab::Coins => self.tab_coins(ui, &snap, &palette),
                    Tab::Send => self.tab_send(ui, &snap, &palette),
                    Tab::Receive => self.tab_receive(ui, &snap, &palette),
                    Tab::Multisig => self.tab_multisig(ui, &snap, &palette),
                    Tab::Visualizer => self.tab_visualizer(ui, &snap, &palette),
                    Tab::Node => self.tab_node(ui, &snap, &palette),
                }
            });

        // Floating toast notification
        if let Some((is_err, msg, _)) = self.status_msg.clone() {
            if ui_kit::show_toast(&ctx, &palette, is_err, &msg) {
                self.status_msg = None;
            }
        }

        // Dimmed-scrim elevated modals
        self.render_dialogs(&ctx, &snap.used_addr_hashes, &palette);
    }
}

// ---------------------------------------------------------------- launch & CLI helpers

fn resolve_p2p_addr(arg: Option<String>, params: &NetworkParams, no_listen: bool) -> String {
    arg.unwrap_or_else(|| {
        if no_listen {
            "127.0.0.1:0".to_string()
        } else {
            format!("0.0.0.0:{}", params.default_p2p_port)
        }
    })
}

fn resolve_rpc_addr(arg: Option<String>, params: &NetworkParams) -> String {
    arg.unwrap_or_else(|| format!("127.0.0.1:{}", params.default_rpc_port))
}

fn collect_dns_seeds(
    cli_seeds: Vec<String>,
    params: &NetworkParams,
    no_dns_seeds: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in cli_seeds {
        let trimmed = s.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    if !no_dns_seeds {
        for &seed in params.default_dns_seeds {
            if seen.insert(seed.to_string()) {
                out.push(seed.to_string());
            }
        }
    }
    out
}

fn check_prune(prune: Option<u64>) -> Result<(), String> {
    match prune {
        Some(n) if n < MIN_PRUNE_KEEP => Err(format!(
            "--prune {n} is too small: must be >= {MIN_PRUNE_KEEP} blocks (deeper reorgs would be impossible)"
        )),
        _ => Ok(()),
    }
}

fn check_storage_flags(prune: Option<u64>, txindex: bool) -> Result<(), String> {
    check_prune(prune)?;
    if txindex && prune.is_some() {
        return Err(
            "--txindex cannot be combined with --prune (pruned nodes discard historical block bodies needed by get_tx)"
                .into(),
        );
    }
    Ok(())
}

fn parse_tab(tab_str: &str) -> Tab {
    match tab_str.trim().to_ascii_lowercase().as_str() {
        "activity" => Tab::Activity,
        "addresses" => Tab::Addresses,
        "coins" => Tab::Coins,
        "send" => Tab::Send,
        "receive" => Tab::Receive,
        "multisig" | "cosign" => Tab::Multisig,
        "visualizer" | "charts" | "richlist" => Tab::Visualizer,
        "node" | "blocks" | "peers" => Tab::Node,
        _ => Tab::Overview,
    }
}

fn default_data_dir_from_env(
    network: Network,
    target_os: &str,
    home: Option<&str>,
    xdg_data_home: Option<&str>,
    appdata: Option<&str>,
    userprofile: Option<&str>,
) -> PathBuf {
    let base = match target_os {
        "macos" => home
            .filter(|s| !s.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("Scruple")
            })
            .unwrap_or_else(|| PathBuf::from("./data")),
        "windows" => appdata
            .filter(|s| !s.is_empty())
            .map(|d| PathBuf::from(d).join("Scruple"))
            .or_else(|| {
                userprofile.filter(|s| !s.is_empty()).map(|u| {
                    PathBuf::from(u)
                        .join("AppData")
                        .join("Roaming")
                        .join("Scruple")
                })
            })
            .unwrap_or_else(|| PathBuf::from("./data")),
        _ => xdg_data_home
            .filter(|s| s.starts_with('/'))
            .map(PathBuf::from)
            .map(|p| p.join("scruple"))
            .or_else(|| {
                home.filter(|s| !s.is_empty()).map(|h| {
                    PathBuf::from(h)
                        .join(".local")
                        .join("share")
                        .join("scruple")
                })
            })
            .unwrap_or_else(|| PathBuf::from("./data")),
    };

    match network {
        Network::Mainnet => base,
        Network::Testnet => base.join("testnet"),
        Network::Devnet => base.join("devnet"),
    }
}

fn dir_has_existing_scruple_data(dir: &Path) -> bool {
    dir.join("wallets").is_dir() || dir.join("chain.redb").is_file()
}

fn legacy_cwd_data_dir(cwd: &Path, network: Network) -> PathBuf {
    let base = cwd.join("data");
    match network {
        Network::Mainnet => base,
        Network::Testnet => base.join("testnet"),
        Network::Devnet => base.join("devnet"),
    }
}

fn choose_data_dir(
    explicit: Option<PathBuf>,
    os_default: PathBuf,
    cwd: Option<&Path>,
    network: Network,
) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    // Preserve seamless upgrades from v0.0.1/v0.0.2 where the default data directory was `./data`:
    // if the new OS application data directory has no `wallets/` yet and a legacy `./data` in the
    // current working directory already contains `wallets/` or `chain.redb`, continue using it.
    // macOS Finder launches (`cwd = /`) have no `/data` and therefore always use `os_default`.
    if !os_default.join("wallets").is_dir() {
        if let Some(cwd) = cwd {
            let legacy = legacy_cwd_data_dir(cwd, network);
            if legacy != os_default && dir_has_existing_scruple_data(&legacy) {
                return legacy;
            }
        }
    }
    os_default
}

fn resolve_data_dir(explicit: Option<PathBuf>, network: Network) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    let home = std::env::var("HOME").ok();
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let appdata = std::env::var("APPDATA").ok();
    let userprofile = std::env::var("USERPROFILE").ok();
    let os_default = default_data_dir_from_env(
        network,
        std::env::consts::OS,
        home.as_deref(),
        xdg.as_deref(),
        appdata.as_deref(),
        userprofile.as_deref(),
    );
    let cwd = std::env::current_dir().ok();
    choose_data_dir(None, os_default, cwd.as_deref(), network)
}

/// Filter out legacy macOS LaunchServices `-psn_*` process-serial-number arguments
/// so `clap` never rejects Finder launches with an unknown-flag error.
fn filter_launch_args<I>(raw: I) -> Vec<OsString>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = raw.into_iter();
    let mut out = Vec::new();
    if let Some(bin) = iter.next() {
        out.push(bin);
    }
    for arg in iter {
        if arg.to_str().is_some_and(|s| s.starts_with("-psn_")) {
            continue;
        }
        out.push(arg);
    }
    out
}

fn run_gui() -> Result<(), String> {
    let args = match Args::try_parse_from(filter_launch_args(std::env::args_os())) {
        Ok(a) => a,
        Err(e) => {
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                e.exit();
            }
            return Err(e.to_string().trim().to_string());
        }
    };
    let params = NetworkParams::for_network(args.network);
    check_storage_flags(args.prune, args.txindex)?;
    let data_dir = resolve_data_dir(args.data_dir, args.network);
    let p2p_addr = resolve_p2p_addr(args.p2p, &params, args.no_listen);
    let rpc_addr = resolve_rpc_addr(args.rpc, &params);
    let wallets_dir = args
        .wallets
        .clone()
        .unwrap_or_else(|| data_dir.join("wallets"));
    let initial_tab = parse_tab(&args.tab);

    if let Ok(addr) = rpc_addr.parse::<std::net::SocketAddr>() {
        if !addr.ip().is_loopback() {
            eprintln!(
                "[warn] JSON-RPC is bound to non-loopback address {addr}; RPC traffic is plaintext HTTP"
            );
        }
    }

    // Resolve startup wallet (either explicit `--wallet <file>` or `--open <name>` from `--wallets`).
    let mut initial_wallet: Option<ActiveWallet> = None;
    let mut initial_unlock: Option<(String, PathBuf)> = None;
    if let Some(ref wpath) = args.wallet {
        if wpath.exists() {
            let is_enc = Wallet::is_encrypted_file(wpath)
                .map_err(|e| format!("failed to inspect wallet {}: {e}", wpath.display()))?;
            let name = wallet_store::wallet_name_from_path(wpath);
            if is_enc {
                initial_unlock = Some((name, wpath.clone()));
            } else {
                let (wallet, encrypted, lock) = wallet_store::open_wallet_locked(wpath, None)
                    .map_err(|e| format!("failed to open wallet {}: {e}", wpath.display()))?;
                initial_wallet = Some(ActiveWallet {
                    name,
                    path: wpath.clone(),
                    encrypted,
                    passphrase: None,
                    wallet,
                    _lock: lock,
                });
            }
        }
    } else if let Some(ref open_name) = args.open {
        let list = wallet_store::list_wallets(&wallets_dir, None);
        if let Some(info) = list.into_iter().find(|f| f.name == *open_name) {
            if info.encrypted {
                initial_unlock = Some((info.name, info.path));
            } else if let Ok((wallet, encrypted, lock)) =
                wallet_store::open_wallet_locked(&info.path, None)
            {
                initial_wallet = Some(ActiveWallet {
                    name: info.name,
                    path: info.path,
                    encrypted,
                    passphrase: None,
                    wallet,
                    _lock: lock,
                });
            }
        }
    }

    let env_rpc_token = std::env::var(RPC_TOKEN_ENV).ok();
    let resolved_rpc_token =
        resolve_static_rpc_token(args.rpc_token.as_deref(), env_rpc_token.as_deref())?;
    if let Some((_, true)) = resolved_rpc_token {
        eprintln!(
            "[warn] passing --rpc-token inline exposes the secret in `ps`/shell history; prefer passing a 0600 file path or setting ${RPC_TOKEN_ENV}"
        );
    }
    let static_rpc_token = resolved_rpc_token.map(|(tok, _)| tok);

    let mut pow = RandomXEngine::new();
    let chain = ChainState::open_with_config(
        params,
        &data_dir,
        ChainConfig {
            prune_keep_blocks: args.prune,
            txindex: args.txindex,
        },
        &mut pow,
    )
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("Database already open") {
            format!(
                "data directory {} is already locked by another running scruple/scruple-gui process ({msg})",
                data_dir.display()
            )
        } else {
            format!(
                "failed to open chain state in {}: {msg}",
                data_dir.display()
            )
        }
    })?;

    let mut initial_peers = Vec::new();
    let mut seen_peers = HashSet::new();
    for p in args.peers {
        let trimmed = p.trim().to_string();
        if !trimmed.is_empty() && seen_peers.insert(trimmed.clone()) {
            initial_peers.push(trimmed);
        }
    }
    let dns_seeds = collect_dns_seeds(args.seeds, &params, args.no_dns_seeds);

    let ctx = NodeContext::new_with_config(
        chain,
        NodeContextConfig {
            listen_addr: p2p_addr,
            initial_peers,
            external_addr: args.external_addr,
            dns_seeds,
            peers_file: Some(data_dir.join(PEERS_FILENAME)),
            max_inbound: if args.no_listen {
                Some(0)
            } else {
                args.max_inbound
            },
            no_announce: args.no_listen,
            seed_mode: false,
        },
    );
    if let Err(e) = start_p2p(ctx.clone()) {
        ctx.shutdown();
        return Err(format!("failed to start P2P listener: {e}"));
    }
    let cookie = match start_rpc_with_token(
        ctx.clone(),
        rpc_addr.clone(),
        &data_dir,
        static_rpc_token.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            ctx.shutdown();
            return Err(format!("failed to start RPC server: {e}"));
        }
    };
    if let Some(extra_cookie_path) = args.rpc_cookie {
        let default_cookie_path = data_dir.join(RPC_COOKIE_FILENAME);
        if extra_cookie_path != default_cookie_path {
            if let Err(e) = write_cookie_file_0600(&extra_cookie_path, &cookie) {
                ctx.shutdown();
                return Err(e);
            }
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "{SYMBOL} Scruple ({TICKER}) — Post-Quantum Node & Wallet"
            ))
            .with_icon(Arc::new(icons::build_window_icon()))
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([940.0, 620.0]),
        ..Default::default()
    };

    let explicit_wallet_path = args.wallet;
    let network = args.network;

    eframe::run_native(
        "scruple-gui",
        options,
        Box::new(move |cc| {
            theme::install_modern_fonts(&cc.egui_ctx);
            theme::apply_theme(&cc.egui_ctx, ThemeMode::Dark);
            Ok(Box::new(ScrupleApp::new(
                ctx,
                data_dir,
                wallets_dir,
                explicit_wallet_path,
                initial_wallet,
                initial_unlock,
                network,
                rpc_addr,
                initial_tab,
            )))
        }),
    )
    .map_err(|e| format!("GUI error: {e}"))
}

struct StartupErrorApp {
    message: String,
    copied: bool,
}

impl eframe::App for StartupErrorApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let p = Palette::for_mode(ThemeMode::Dark);
        let frame = egui::Frame::new()
            .fill(p.bg_canvas)
            .inner_margin(Margin::symmetric(24, 20));
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            ui.label(
                egui::RichText::new(format!("{SYMBOL} Scruple — Startup Error"))
                    .size(18.0)
                    .strong()
                    .color(p.danger),
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "Scruple could not start. Check the details below (for example, another Scruple instance may already be using the same data directory).",
                )
                .color(p.text_secondary),
            );
            ui.add_space(12.0);
            egui::Frame::new()
                .fill(p.bg_inset)
                .stroke(egui::Stroke::new(1.0, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(150.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&self.message)
                                        .monospace()
                                        .color(p.text_primary),
                                )
                                .wrap(),
                            );
                        });
                });
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                let copy_label = if self.copied { "Copied!" } else { "Copy Error" };
                if ui.button(copy_label).clicked() {
                    ui.ctx().copy_text(self.message.clone());
                    self.copied = true;
                }
                if ui.button("Quit").clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
    }
}

fn show_startup_error_window(message: &str) {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("{SYMBOL} Scruple — Startup Error"))
            .with_icon(Arc::new(icons::build_window_icon()))
            .with_inner_size([560.0, 300.0])
            .with_min_inner_size([420.0, 220.0]),
        ..Default::default()
    };
    let msg = message.to_string();
    let _ = eframe::run_native(
        "scruple-gui-error",
        options,
        Box::new(move |cc| {
            theme::install_modern_fonts(&cc.egui_ctx);
            theme::apply_theme(&cc.egui_ctx, ThemeMode::Dark);
            Ok(Box::new(StartupErrorApp {
                message: msg,
                copied: false,
            }))
        }),
    );
}

fn main() {
    if let Err(e) = run_gui() {
        eprintln!("error: {e}");
        // When launched from Finder / a desktop icon (no attached TTY), show a visible
        // window instead of exiting silently. Skip in CI environments.
        if !std::io::stderr().is_terminal() && std::env::var_os("CI").is_none() {
            show_startup_error_window(&e);
        }
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------- unit tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multisig::format_output_addr;
    use scruple::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, BLOCK_REWARD};
    use scruple::rpc::SpendableUtxo;
    use scruple::types::Output;
    use scruple::wallet::WalletFileLock;

    #[test]
    fn gui_parse_scruples_and_launch_guards() {
        assert_eq!(parse_scruples("0.1").unwrap(), 10_000_000);
        assert_eq!(short("wss://pöol.example/åäö/path", 6), "wss://…ö/path");
        assert_eq!(parse_scruples("0.00000001").unwrap(), 1);
        assert_eq!(parse_scruples("℈0.00005").unwrap(), DUST_FLOOR);
        assert_eq!(parse_scruples("℈ 0.00005").unwrap(), DUST_FLOOR);
        assert_eq!(fmt_xsl_sym(GRAINS_PER_SCRUPLE), "℈ 1.00 XSL");
        assert_eq!(fmt_xsl_signed(GRAINS_PER_SCRUPLE as i64), "+℈ 1.00");
        assert_eq!(fmt_xsl_signed(-(GRAINS_PER_SCRUPLE as i64)), "-℈ 1.00");
        assert!(parse_scruples("-1").is_err());
        assert!(parse_scruples("NaN").is_err());
        assert!(parse_scruples("1e20").is_err());
        assert!(parse_scruples("0.000000001").is_err());
        assert_eq!(fmt_xsl(DUST_FLOOR), "0.00005");
        assert_eq!(fmt_xsl(GRAINS_PER_SCRUPLE), "1.00");
        assert_eq!(fmt_grains(0), "0");
        assert_eq!(fmt_grains(999), "999");
        assert_eq!(fmt_grains(1_000), "1,000");
        assert_eq!(fmt_grains(DUST_FLOOR), "5,000");
        assert_eq!(fmt_grains(GRAINS_PER_SCRUPLE), "100,000,000");
        assert_eq!(fmt_grains(1_749_994_359), "1,749,994,359");

        let args = Args::try_parse_from(["scruple-gui"]).unwrap();
        assert_eq!(args.network, Network::Mainnet);
        assert!(args.data_dir.is_none());
        assert!(args.wallet.is_none());
        assert!(args.wallets.is_none());
        assert!(args.open.is_none());
        assert!(args.rpc_cookie.is_none());
        assert!(args.rpc_token.is_none());
        let params = NetworkParams::for_network(args.network);
        assert!(!args.no_listen);
        assert_eq!(
            resolve_p2p_addr(args.p2p, &params, args.no_listen),
            "0.0.0.0:18333"
        );
        assert_eq!(resolve_rpc_addr(args.rpc, &params), "127.0.0.1:18332");
        let args_private = Args::try_parse_from(["scruple-gui", "--no-listen"]).unwrap();
        assert!(args_private.no_listen);
        assert_eq!(
            resolve_p2p_addr(args_private.p2p, &params, args_private.no_listen),
            "127.0.0.1:0"
        );
        assert!(check_prune(Some(10)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP)).is_ok());
        assert!(check_storage_flags(Some(MIN_PRUNE_KEEP), true).is_err());
        assert!(check_storage_flags(None, true).is_ok());

        let args_multi = Args::try_parse_from([
            "scruple-gui",
            "--network",
            "testnet",
            "--data-dir",
            "./t1",
            "--wallets",
            "./my-wallets",
            "--open",
            "alice",
            "--wallet",
            "./home1.json",
            "--rpc-cookie",
            "./extra.cookie",
            "--rpc-token",
            "./lan.token",
            "--external-addr",
            "203.0.113.10:28333",
            "--no-dns-seeds",
            "--txindex",
        ])
        .unwrap();
        assert_eq!(args_multi.network, Network::Testnet);
        assert_eq!(args_multi.data_dir, Some(PathBuf::from("./t1")));
        assert_eq!(args_multi.wallets, Some(PathBuf::from("./my-wallets")));
        assert_eq!(args_multi.open.as_deref(), Some("alice"));
        assert_eq!(args_multi.wallet, Some(PathBuf::from("./home1.json")));
        assert_eq!(args_multi.rpc_cookie, Some(PathBuf::from("./extra.cookie")));
        assert_eq!(args_multi.rpc_token.as_deref(), Some("./lan.token"));
        assert!(args_multi.txindex);
        assert!(args_multi.no_dns_seeds);
        let test_params = NetworkParams::for_network(args_multi.network);
        assert_eq!(
            resolve_p2p_addr(args_multi.p2p, &test_params, args_multi.no_listen),
            "0.0.0.0:28333"
        );
        assert_eq!(
            resolve_rpc_addr(args_multi.rpc, &test_params),
            "127.0.0.1:28332"
        );
        assert!(collect_dns_seeds(args_multi.seeds.clone(), &test_params, true).is_empty());
        assert_eq!(
            collect_dns_seeds(args_multi.seeds, &test_params, false).len(),
            3
        );

        assert!(Args::try_parse_from(["scruple-gui", "--nostr-anchor", "00"]).is_err());
        assert!(Args::try_parse_from(["scruple-gui", "--genesis-time", "1800000000"]).is_err());

        // Platform default data-dir resolution (Finder launches with cwd = `/` must never use `./data`)
        assert_eq!(
            default_data_dir_from_env(
                Network::Mainnet,
                "macos",
                Some("/Users/alice"),
                None,
                None,
                None
            ),
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Application Support")
                .join("Scruple")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Testnet,
                "macos",
                Some("/Users/alice"),
                None,
                None,
                None
            ),
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Application Support")
                .join("Scruple")
                .join("testnet")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Mainnet,
                "linux",
                Some("/home/alice"),
                Some("/custom/xdg"),
                None,
                None
            ),
            PathBuf::from("/custom/xdg").join("scruple")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Devnet,
                "linux",
                Some("/home/alice"),
                Some("relative/ignored"),
                None,
                None
            ),
            PathBuf::from("/home/alice")
                .join(".local")
                .join("share")
                .join("scruple")
                .join("devnet")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Mainnet,
                "windows",
                None,
                None,
                Some("C:\\Users\\Alice\\AppData\\Roaming"),
                None
            ),
            PathBuf::from("C:\\Users\\Alice\\AppData\\Roaming").join("Scruple")
        );
        assert_eq!(
            resolve_data_dir(Some(PathBuf::from("/tmp/custom")), Network::Testnet),
            PathBuf::from("/tmp/custom")
        );

        // Legacy `./data` fallback for upgrading v0.0.1/v0.0.2 users:
        // - Fresh install (no `./data`) uses `os_default`.
        // - Existing `./data/wallets` with empty `os_default` keeps using `./data`.
        // - Once `os_default/wallets` exists, `os_default` takes precedence.
        let tmp_root = std::env::temp_dir().join(format!(
            "scruple-gui-datadir-fallback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_root);
        let fake_cwd = tmp_root.join("cwd");
        let fake_os = tmp_root.join("os_default");
        std::fs::create_dir_all(&fake_cwd).unwrap();
        std::fs::create_dir_all(&fake_os).unwrap();
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Mainnet),
            fake_os
        );
        std::fs::create_dir_all(fake_cwd.join("data").join("wallets")).unwrap();
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Mainnet),
            fake_cwd.join("data")
        );
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Testnet),
            fake_os
        );
        std::fs::create_dir_all(fake_os.join("wallets")).unwrap();
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Mainnet),
            fake_os
        );
        let _ = std::fs::remove_dir_all(&tmp_root);

        // Legacy macOS LaunchServices `-psn_*` args are stripped before clap parsing.
        let filtered = filter_launch_args([
            OsString::from("scruple-gui"),
            OsString::from("-psn_0_123456"),
            OsString::from("--network"),
            OsString::from("testnet"),
        ]);
        let parsed = Args::try_parse_from(filtered).unwrap();
        assert_eq!(parsed.network, Network::Testnet);
    }

    #[test]
    fn gui_send_default_empty_coin_control_freeze_and_send_max_invariants() {
        assert_eq!(DEFAULT_SEND_AMOUNT, "");

        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (mut wallet, _) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let valid_v1 = wallet.keys[0].address.clone();

        // Mine 2 blocks so block 1 coinbase (1 XSL) is mature on devnet (maturity = 2).
        chain.mine_one_block(addr0, &mut pow).unwrap();
        chain.mine_one_block(addr0, &mut pow).unwrap();
        chain.mine_one_block(addr0, &mut pow).unwrap();

        let owned = chain.utxos_for_addresses(&[addr0]);
        let next_h = chain.height() + 1;
        let maturity = chain.params.coinbase_maturity;
        let spendable_list: Vec<SpendableUtxo> = owned
            .iter()
            .map(|(op, u)| SpendableUtxo {
                outpoint: *op,
                utxo: u.clone(),
                mature: !u.is_coinbase || next_h >= op.height.saturating_add(maturity),
            })
            .collect();
        let mature_ops: Vec<(OutPoint, Utxo)> = spendable_list
            .iter()
            .filter(|s| s.mature)
            .map(|s| (s.outpoint, s.utxo.clone()))
            .collect();
        assert!(mature_ops.len() >= 2);

        // Freeze the second mature coin so Send Max only sweeps the first unfrozen coin.
        wallet.freeze_outpoint(mature_ops[1].0);
        let unfrozen_mature = vec![mature_ops[0].clone()];

        let ctx = NodeContext::new_with_config(
            chain,
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: Vec::new(),
                external_addr: None,
                dns_seeds: Vec::new(),
                peers_file: None,
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple_gui_unified_send_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let tmp_wallet = tmp_dir.join("test.json");
        let lock = WalletFileLock::acquire(&tmp_wallet).expect("acquire test lock");

        let active = ActiveWallet {
            name: "test".into(),
            path: tmp_wallet.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let mut app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            tmp_dir.clone(),
            Some(tmp_wallet.clone()),
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            Tab::Overview,
        );
        assert_eq!(app.view.send_amount, "");
        assert!(!app.view.send_max);
        assert!(!app.view.use_selected_coins);

        let snap = UiSnapshot {
            utxos: spendable_list,
            mature_utxos: unfrozen_mature.clone(),
            ..UiSnapshot::default()
        };

        // Empty default amount is rejected cleanly.
        let (v1, h1) = scruple::crypto::parse_address(&valid_v1).unwrap();
        assert!(app.build_send_preview(&snap, v1, h1).is_err());

        // Sub-dust amount is rejected cleanly.
        app.view.send_amount = "0.00004999".into();
        assert!(app.build_send_preview(&snap, v1, h1).is_err());

        // Fixed 0.5 XSL at 1 gr/B builds exact 1-in 2-out preview.
        app.view.send_amount = "0.5".into();
        app.view.send_fee_rate = 1;
        let (_, prev) = app.build_send_preview(&snap, v1, h1).unwrap();
        assert_eq!(prev.send_amount, 50_000_000);
        assert_eq!(prev.output_count, 2);
        assert_eq!(prev.fee, prev.exact_bytes as u64);

        // Send Max sweeps only unfrozen coin with zero change (1 output) and also works for xsl2:.
        app.view.send_max = true;
        app.view.send_fee_rate = 2;
        let (chosen, max_prev) = app
            .build_send_preview(&snap, ADDR_VERSION_MULTISIG_SQISIGN_L1, [0x77u8; 32])
            .unwrap();
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].0, unfrozen_mature[0].0);
        assert_eq!(max_prev.output_count, 1);
        assert_eq!(max_prev.change_amount, 0);
        assert_eq!(max_prev.send_amount + max_prev.fee, BLOCK_REWARD);

        // Clean shutdown
        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn receive_preview_never_returns_change_address_and_skips_used() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let ctx = NodeContext::new_with_config(
            chain,
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: Vec::new(),
                external_addr: None,
                dns_seeds: Vec::new(),
                peers_file: None,
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple_gui_recv_prev_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let (mut wallet, _, path, lock) =
            wallet_store::create_wallet_locked(&tmp_dir, "hd", None).unwrap();
        let addr0 = wallet.keys[0].address.clone();
        let hash0 = wallet.keys[0].addr_hash().unwrap();
        let chg1 = wallet.try_next_change_address().unwrap();
        assert!(chg1.is_change());
        let addr2 = wallet.try_next_receive_address().unwrap().address.clone();

        let active = ActiveWallet {
            name: "hd".into(),
            path: path.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let mut app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            tmp_dir.clone(),
            None,
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            Tab::Receive,
        );

        let mut snap = UiSnapshot::default();
        let p0 = app.next_unused_receive_preview(&snap).unwrap();
        assert_eq!(p0.0, Some(0));
        assert_eq!(p0.1, addr0);

        snap.used_addr_hashes.insert(hash0);
        let p2 = app.next_unused_receive_preview(&snap).unwrap();
        assert_eq!(p2.0, Some(2));
        assert_eq!(p2.1, addr2);

        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn gui_output_address_formatting_smoke() {
        let mut dummy = Output::new_v1([0x11u8; 32], 5000);
        assert_eq!(
            format_output_addr(dummy.addr_version, &dummy.addr_hash),
            format!("xsl1:{}", "11".repeat(32))
        );
        dummy.addr_version = ADDR_VERSION_MULTISIG_SQISIGN_L1;
        assert_eq!(
            format_output_addr(dummy.addr_version, &dummy.addr_hash),
            format!("xsl2:{}", "11".repeat(32))
        );
    }

    #[test]
    fn parse_tab_handles_visualizer_aliases() {
        assert_eq!(parse_tab("visualizer"), Tab::Visualizer);
        assert_eq!(parse_tab("  VISUALIZER "), Tab::Visualizer);
        assert_eq!(parse_tab("charts"), Tab::Visualizer);
        assert_eq!(parse_tab("richlist"), Tab::Visualizer);
        assert_eq!(parse_tab("unknown-tab"), Tab::Overview);
    }
}

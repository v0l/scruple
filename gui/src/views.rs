//! Modern, responsive desktop views for `scruple-gui`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Layout, Margin, Pos2, Rect,
    RichText, Sense, Stroke, Ui, Vec2,
};

use scruple::crypto::{format_address, parse_address, Hash32};
use scruple::p2p::PeerDirection;
use scruple::params::{
    ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD, DUST_FLOOR,
    MAX_BLOCK_SIZE, MAX_MEMPOOL_BYTES, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::rpc::SpendableUtxo;

use crate::explorer;
use crate::icons::{paint_icon, paint_scruple_emblem, Icon};
use crate::snapshot::{merge_history_rows, ChainTxHistoryRow, HistoryKind, UiSnapshot};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, card, card_eyebrow, compact_card, explorer_link, explorer_link_wrap, hairline,
    icon_button, inset_well, metric_tile_grid, nav_item, pill_badge, qr_card, scruple_label,
    search_input, section_heading, segmented_control, small_pill_button, sparkline_chart,
    status_dot, status_pill, tx_direction_icon, ButtonTone, MetricTile,
};
use crate::{
    fmt_grains, fmt_time, fmt_xsl, fmt_xsl_signed, fmt_xsl_sym, outpoint_key, short, AddrFilter,
    AddrHashLookup, Dialog, ScrupleApp, Tab,
};

fn history_kind_style(kind: HistoryKind, p: &Palette) -> (Icon, Color32) {
    match kind {
        HistoryKind::Mined => (Icon::Cpu, p.warning),
        HistoryKind::Received => (Icon::ArrowDownLeft, p.success),
        HistoryKind::Sent => (Icon::ArrowUpRight, p.danger),
        HistoryKind::SelfTransfer => (Icon::Repeat, p.info),
    }
}

impl ScrupleApp {
    // ------------------------------------------------------------ sidebar navigation shell

    pub(crate) fn render_sidebar(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);

        let open_meta = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                let recv = aw.wallet.keys.iter().filter(|k| !k.is_change()).count();
                let chg = aw.wallet.keys.len() - recv;
                (aw.name.clone(), aw.path.clone(), aw.encrypted, recv, chg)
            })
        };

        let sidebar_frame = egui::Frame::new()
            .fill(p.bg_sidebar)
            .stroke(Stroke::new(1.0, p.border_subtle))
            .inner_margin(Margin::symmetric(14, 16));

        egui::Panel::left("scruple_sidebar")
            .resizable(false)
            .exact_size(252.0)
            .frame(sidebar_frame)
            .show(ui, |ui| {
                // 1. BRAND HEADER
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    let (emblem_r, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                    paint_scruple_emblem(ui.painter(), emblem_r.center(), 16.5);

                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 7.0;
                            ui.label(
                                RichText::new("Scruple")
                                    .font(FontId::new(16.5, font_bold()))
                                    .color(p.text_primary),
                            );
                            let net_name = format!("{:?}", self.network).to_uppercase();
                            let net_col = match self.network {
                                scruple::params::Network::Mainnet => p.accent,
                                scruple::params::Network::Testnet => p.info,
                                scruple::params::Network::Devnet => p.warning,
                            };
                            pill_badge(ui, p, &net_name, net_col);
                        });
                        ui.label(
                            RichText::new(format!("{TICKER} · Post-Quantum Node"))
                                .font(FontId::new(11.0, FontFamily::Proportional))
                                .color(p.text_muted),
                        );
                    });
                });

                ui.add_space(16.0);

                // 2. PRIMARY NAVIGATION RAIL
                card_eyebrow(ui, p, "Workspace");
                ui.add_space(6.0);
                ui.spacing_mut().item_spacing.y = 3.0;

                let mining_dot = if init_dataset {
                    Some(p.warning)
                } else if is_mining || is_single {
                    Some(p.success)
                } else {
                    None
                };

                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Overview,
                    Icon::Overview,
                    "Overview",
                    None,
                    mining_dot,
                )
                .clicked()
                {
                    self.tab = Tab::Overview;
                }
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Send,
                    Icon::Send,
                    "Send",
                    None,
                    None,
                )
                .clicked()
                {
                    self.tab = Tab::Send;
                }
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Receive,
                    Icon::Receive,
                    "Receive",
                    None,
                    None,
                )
                .clicked()
                {
                    self.tab = Tab::Receive;
                }
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Activity,
                    Icon::Activity,
                    "Activity",
                    None,
                    None,
                )
                .clicked()
                {
                    self.tab = Tab::Activity;
                }

                let utxo_badge = snap
                    .wallet_balance
                    .map(|b| b.utxo_count)
                    .filter(|&n| n > 0)
                    .map(|n| n.to_string());
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Coins,
                    Icon::Coins,
                    "Coins",
                    utxo_badge.as_deref(),
                    None,
                )
                .clicked()
                {
                    self.tab = Tab::Coins;
                }
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Addresses,
                    Icon::Addresses,
                    "Addresses",
                    None,
                    None,
                )
                .clicked()
                {
                    self.tab = Tab::Addresses;
                }
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Multisig,
                    Icon::Multisig,
                    "Multisig",
                    None,
                    None,
                )
                .clicked()
                {
                    self.tab = Tab::Multisig;
                }
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Visualizer,
                    Icon::Cpu,
                    "Visualizer",
                    None,
                    mining_dot,
                )
                .clicked()
                {
                    self.tab = Tab::Visualizer;
                }

                let peer_badge = snap.peer_infos.len().to_string();
                if nav_item(
                    ui,
                    p,
                    self.tab == Tab::Node,
                    Icon::Node,
                    "Node & Peers",
                    Some(&peer_badge),
                    None,
                )
                .clicked()
                {
                    self.tab = Tab::Node;
                }

                ui.add_space(14.0);
                hairline(ui, p);
                ui.add_space(12.0);

                // 3. WALLETS SECTION
                ui.horizontal(|ui| {
                    card_eyebrow(ui, p, "Wallets");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        if icon_button(ui, p, Icon::Refresh, 24.0, "Refresh wallet list").clicked() {
                            self.refresh_wallet_list();
                        }
                        if icon_button(ui, p, Icon::Import, 24.0, "Import 24-word recovery phrase")
                            .clicked()
                        {
                            let direct = self
                                .explicit_wallet_path
                                .as_ref()
                                .filter(|path| !path.exists())
                                .cloned();
                            self.open_import_dialog(direct);
                        }
                        if icon_button(ui, p, Icon::Plus, 24.0, "Create new wallet (with BYOE)")
                            .clicked()
                        {
                            let direct = self
                                .explicit_wallet_path
                                .as_ref()
                                .filter(|path| !path.exists())
                                .cloned();
                            self.open_create_dialog(direct);
                        }
                    });
                });

                ui.add_space(6.0);

                // Scrollable wallet list so sidebar never overflows
                let avail_h = (ui.available_height() - 68.0).max(80.0);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar_wallets_scroll")
                    .max_height(avail_h)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        let mut to_open: Option<usize> = None;

                        for (i, w) in self.wallets.iter().enumerate() {
                            let is_open = open_meta.as_ref().is_some_and(|m| m.1 == w.path);
                            let (rect, resp) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), 34.0),
                                Sense::click(),
                            );
                            let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                            let fill = if is_open {
                                p.bg_card
                            } else if resp.hovered() {
                                p.bg_hover
                            } else {
                                Color32::TRANSPARENT
                            };
                            let stroke = if is_open {
                                Stroke::new(1.0, p.border_default)
                            } else {
                                Stroke::NONE
                            };
                            ui.painter().rect(
                                rect,
                                CornerRadius::same(8),
                                fill,
                                stroke,
                                egui::StrokeKind::Inside,
                            );

                            let ic_rect = Rect::from_center_size(
                                Pos2::new(rect.min.x + 17.0, rect.center().y),
                                Vec2::splat(14.0),
                            );
                            paint_icon(
                                ui.painter(),
                                ic_rect,
                                if w.encrypted { Icon::Lock } else { Icon::Wallet },
                                if is_open { p.accent } else { p.text_muted },
                            );

                            ui.painter().text(
                                Pos2::new(rect.min.x + 31.0, rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                short(&w.name, 10),
                                FontId::new(
                                    12.5,
                                    if is_open {
                                        font_semibold()
                                    } else {
                                        FontFamily::Proportional
                                    },
                                ),
                                if is_open {
                                    p.text_primary
                                } else {
                                    p.text_secondary
                                },
                            );

                            if is_open {
                                ui.painter().circle_filled(
                                    Pos2::new(rect.max.x - 12.0, rect.center().y),
                                    3.2,
                                    p.success,
                                );
                            }

                            if resp.clicked() && !is_open {
                                to_open = Some(i);
                            }
                        }

                        if let Some(i) = to_open {
                            let w = self.wallets[i].clone();
                            if w.encrypted {
                                self.dialog = Some(Dialog::Unlock {
                                    name: w.name.clone(),
                                    path: w.path.clone(),
                                    passphrase: String::new(),
                                    error: None,
                                });
                            } else {
                                self.open_wallet_file(&w, None);
                            }
                        }

                        if self.wallets.is_empty() {
                            inset_well(ui, p, |ui| {
                                ui.label(
                                    RichText::new("No wallets yet")
                                        .font(FontId::new(12.0, font_semibold()))
                                        .color(p.text_secondary),
                                );
                                ui.label(
                                    RichText::new("Create or import a 24-word wallet to begin.")
                                        .font(FontId::new(11.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                );
                            });
                        }

                        // Active wallet quick controls
                        if let Some((name, path, encrypted, recv_cnt, chg_cnt)) = open_meta {
                            ui.add_space(6.0);
                            inset_well(ui, p, |ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("{recv_cnt} recv · {chg_cnt} chg"))
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if icon_button(
                                            ui,
                                            p,
                                            Icon::Trash,
                                            22.0,
                                            "Delete open wallet file",
                                        )
                                        .clicked()
                                        {
                                            self.dialog = Some(Dialog::DeleteWallet {
                                                name: name.clone(),
                                                path: path.clone(),
                                            });
                                        }
                                    });
                                });
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(5.0, 5.0);
                                    if small_pill_button(ui, p, "Rescan", Some(Icon::Refresh), None)
                                        .clicked()
                                    {
                                        self.rescan_active_wallet();
                                    }
                                    if small_pill_button(
                                        ui,
                                        p,
                                        "Backup Seed",
                                        Some(Icon::Key),
                                        None,
                                    )
                                    .on_hover_text("View recovery phrase / seed backup")
                                    .clicked()
                                    {
                                        self.open_backup_seed_dialog();
                                    }
                                    if encrypted {
                                        if small_pill_button(ui, p, "Lock", Some(Icon::Lock), None)
                                            .clicked()
                                        {
                                            self.close_active_wallet(true);
                                        }
                                    } else if small_pill_button(
                                        ui,
                                        p,
                                        "Encrypt",
                                        Some(Icon::Lock),
                                        Some(p.accent),
                                    )
                                    .clicked()
                                    {
                                        self.dialog = Some(Dialog::Encrypt {
                                            passphrase: String::new(),
                                            confirm: String::new(),
                                            error: None,
                                        });
                                    }
                                    if small_pill_button(ui, p, "Close", None, None).clicked() {
                                        self.close_active_wallet(false);
                                    }
                                });
                            });
                        }
                    });

                // 4. SIDEBAR FOOTER: NODE STATUS PILL & THEME TOGGLE
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;

                    ui.horizontal(|ui| {
                        let (dot_col, sync_label) = if snap.header_height > snap.height {
                            (
                                p.warning,
                                format!("Sync {}/{}", snap.height, snap.header_height),
                            )
                        } else if snap.chain_busy {
                            (p.warning, format!("#{} Validating", snap.height))
                        } else {
                            (p.success, format!("#{} · {} peers", snap.height, snap.peer_infos.len()))
                        };

                        let pill_resp = egui::Frame::new()
                            .fill(p.bg_inset)
                            .stroke(Stroke::new(1.0, p.border_subtle))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(9, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    status_dot(
                                        ui,
                                        dot_col,
                                        snap.header_height > snap.height || snap.chain_busy,
                                    );
                                    ui.label(
                                        RichText::new(sync_label)
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.text_secondary),
                                    );
                                });
                            })
                            .response;
                        pill_resp.on_hover_text(format!(
                            "Embedded Full Node\nP2P: {}\nRPC: {} (.cookie)\nTip: {}\nSQIsign-L1 + RandomX",
                            snap.effective_listen_addr,
                            self.rpc_addr,
                            short(&snap.tip_hash, 10)
                        ));

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (ic, tip) = if self.theme.is_dark() {
                                (Icon::Sun, "Switch to Light theme")
                            } else {
                                (Icon::Moon, "Switch to Dark theme")
                            };
                            if icon_button(ui, p, ic, 28.0, tip).clicked() {
                                self.theme = self.theme.toggle();
                            }
                        });
                    });

                    hairline(ui, p);
                });
            });
    }

    // ------------------------------------------------------------ top page header

    pub(crate) fn render_page_header(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);

        let (title, subtitle) = match self.tab {
            Tab::Overview => (
                "Overview",
                "Portfolio balance, RandomX solo miner, and embedded node telemetry",
            ),
            Tab::Send => (
                "Send XSL",
                "Construct, preview, and sign SQIsign-L1 transactions with live fee tiers",
            ),
            Tab::Receive => (
                "Receive XSL",
                "Fresh even-index HD receiving addresses with scannable QR codes",
            ),
            Tab::Activity => (
                "Activity",
                "Complete on-chain & pending mempool transaction ledger for this wallet",
            ),
            Tab::Coins => (
                "Coins & UTXOs",
                "Inspect, label, freeze, and hand-select individual coins for spending",
            ),
            Tab::Addresses => (
                "Addresses",
                "Hierarchical deterministic receive & change address book",
            ),
            Tab::Multisig => (
                "Shared Vaults",
                "Protect your Scruple across your PC, Phone, and Paper Backup",
            ),
            Tab::Visualizer => (
                "Mining & Chain Visualizer",
                "Live solo-miner odds radar, network hashrate, block cadence, and rich list",
            ),
            Tab::Node => (
                "Node & Peers",
                "Validating full node storage, recent blocks, mempool, and P2P sessions",
            ),
        };

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(
                    RichText::new(title)
                        .font(FontId::new(22.0, font_bold()))
                        .color(p.text_primary),
                );
                ui.label(
                    RichText::new(subtitle)
                        .font(FontId::new(12.5, FontFamily::Proportional))
                        .color(p.text_secondary),
                );
            });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;

                if init_dataset {
                    status_pill(ui, p, "Init 2 GB Dataset…", p.warning, true);
                } else if is_mining {
                    status_pill(ui, p, &format!("Mining · {hps} H/s"), p.success, true);
                } else if is_single {
                    status_pill(ui, p, "Mining 1 Block…", p.success, true);
                } else if snap.chain_busy {
                    status_pill(ui, p, "Validating…", p.warning, true);
                } else {
                    status_pill(ui, p, "Node Ready", p.accent, false);
                }

                if snap.mempool_len > 0 {
                    pill_badge(ui, p, &format!("Mempool: {}", snap.mempool_len), p.info);
                }
            });
        });

        ui.add_space(12.0);
        hairline(ui, p);
        ui.add_space(16.0);
    }

    // ------------------------------------------------------------ tab: overview & miner

    pub(crate) fn tab_overview(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let found = self.miner.blocks_found.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);
        let wallet_open = self.is_wallet_open();
        let wallet_meta = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| (aw.name.clone(), aw.encrypted))
        };

        egui::ScrollArea::vertical()
            .id_salt("overview_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                // 1. HERO PORTFOLIO / WELCOME CARD
                if !wallet_open {
                    card(ui, p, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(12.0);
                            let (er, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
                            paint_scruple_emblem(ui.painter(), er.center(), 27.0);
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new(format!("Welcome to Scruple ({SYMBOL} {TICKER})"))
                                    .font(FontId::new(22.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "Embedded validating full node, rotating-address RandomX solo miner,\n\
                                     and Sparrow-grade post-quantum SQIsign-L1 HD wallet.",
                                )
                                .font(FontId::new(13.5, FontFamily::Proportional))
                                .color(p.text_secondary),
                            );
                            ui.add_space(18.0);
                            ui.horizontal(|ui| {
                                let pair_w = 430.0_f32.min(ui.available_width());
                                let pad = ((ui.available_width() - pair_w) * 0.5).max(0.0);
                                ui.add_space(pad);
                                let direct = self
                                    .explicit_wallet_path
                                    .as_ref()
                                    .filter(|path| !path.exists())
                                    .cloned();
                                if action_button(
                                    ui,
                                    p,
                                    "Create New Wallet (BYOE)",
                                    Some(Icon::Plus),
                                    ButtonTone::Primary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.open_create_dialog(direct.clone());
                                }
                                if action_button(
                                    ui,
                                    p,
                                    "Import 24-Word Phrase",
                                    Some(Icon::Import),
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.open_import_dialog(direct);
                                }
                            });
                            ui.add_space(12.0);
                        });
                    });
                } else if let Some(bal) = snap.wallet_balance {
                    let total = bal
                        .spendable
                        .saturating_add(snap.frozen_balance)
                        .saturating_add(bal.immature)
                        .saturating_add(snap.unconfirmed_in_grains);

                    card(ui, p, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 4.0;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    card_eyebrow(ui, p, "Total Balance");
                                    if let Some((wname, enc)) = &wallet_meta {
                                        pill_badge(ui, p, wname, p.accent);
                                        if *enc {
                                            pill_badge(ui, p, "Encrypted", p.info);
                                        }
                                    }
                                    if snap.unconfirmed_in_grains > 0 {
                                        status_pill(
                                            ui,
                                            p,
                                            &format!(
                                                "Unconfirmed +{SYMBOL} {}",
                                                fmt_xsl(snap.unconfirmed_in_grains)
                                            ),
                                            p.warning,
                                            true,
                                        );
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    scruple_label(
                                        ui,
                                        p,
                                        &format!("{SYMBOL} {}", fmt_xsl(total)),
                                        FontId::new(34.0, font_bold()),
                                        p.text_primary,
                                    );
                                    ui.label(
                                        RichText::new(TICKER)
                                            .font(FontId::new(18.0, font_semibold()))
                                            .color(p.accent),
                                    );
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "{} grains · {} active UTXO(s) at height #{}",
                                        fmt_grains(total),
                                        bal.utxo_count,
                                        snap.height
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_muted),
                                );
                            });

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                if action_button(
                                    ui,
                                    p,
                                    "Receive",
                                    Some(Icon::Receive),
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.tab = Tab::Receive;
                                }
                                if action_button(
                                    ui,
                                    p,
                                    "Send",
                                    Some(Icon::Send),
                                    ButtonTone::Primary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.tab = Tab::Send;
                                }
                            });
                        });

                        ui.add_space(16.0);

                        // Metric tiles strip
                        let spendable_val = fmt_xsl_sym(bal.spendable);
                        let spendable_sub = format!("{} gr", fmt_grains(bal.spendable));
                        let unconf_val = format!("+{}", fmt_xsl_sym(snap.unconfirmed_in_grains));
                        let unconf_sub = match (
                            snap.unconfirmed_change_grains > 0,
                            snap.unconfirmed_received_grains > 0,
                        ) {
                            (true, true) => "change + incoming in mempool",
                            (true, false) => "change returning in mempool",
                            (false, true) => "incoming in mempool",
                            (false, false) => "in mempool",
                        };
                        let frozen_val = fmt_xsl_sym(snap.frozen_balance);
                        let frozen_sub = format!("{} coin(s)", snap.frozen_count);
                        let immature_val = fmt_xsl_sym(bal.immature);
                        let immature_sub = format!("{} gr", fmt_grains(bal.immature));
                        let pending_val = fmt_xsl_sym(bal.pending_outgoing);
                        let pending_sub = if bal.pending_outgoing > 0 {
                            format!("{} gr · in mempool", fmt_grains(bal.pending_outgoing))
                        } else {
                            format!("{} gr", fmt_grains(bal.pending_outgoing))
                        };
                        let coins_val = format!("{}", bal.utxo_count);
                        let coins_sub = format!("height #{}", snap.height);

                        let mut tiles = Vec::with_capacity(6);
                        tiles.push(MetricTile {
                            title: "Spendable",
                            value: &spendable_val,
                            subtitle: Some(&spendable_sub),
                            accent: p.success,
                        });
                        if snap.unconfirmed_in_grains > 0 {
                            tiles.push(MetricTile {
                                title: "Unconfirmed",
                                value: &unconf_val,
                                subtitle: Some(unconf_sub),
                                accent: p.warning,
                            });
                        }
                        if snap.frozen_count > 0 {
                            tiles.push(MetricTile {
                                title: "Frozen",
                                value: &frozen_val,
                                subtitle: Some(&frozen_sub),
                                accent: p.cyan,
                            });
                        }
                        tiles.push(MetricTile {
                            title: "Immature",
                            value: &immature_val,
                            subtitle: Some(&immature_sub),
                            accent: p.warning,
                        });
                        tiles.push(MetricTile {
                            title: "Pending Out",
                            value: &pending_val,
                            subtitle: Some(&pending_sub),
                            accent: p.info,
                        });
                        tiles.push(MetricTile {
                            title: "Coins (UTXOs)",
                            value: &coins_val,
                            subtitle: Some(&coins_sub),
                            accent: p.accent,
                        });

                        metric_tile_grid(ui, p, &tiles, 175.0);
                    });
                }

                // 2. SOLO & POOL MINER STUDIO CARD
                card(ui, p, |ui| {
                    let pool_active = self.miner.pool_active.load(Ordering::Relaxed);
                    let display_pool_mode = if is_mining {
                        pool_active
                    } else if is_single {
                        false
                    } else {
                        self.miner_pool_mode
                    };

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                        let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        paint_icon(
                            ui.painter(),
                            ic_r,
                            Icon::Cpu,
                            if is_mining || is_single {
                                p.success
                            } else {
                                p.accent
                            },
                        );
                        ui.label(
                            RichText::new(if display_pool_mode {
                                "RandomX CPU Pool Miner"
                            } else {
                                "RandomX CPU Solo Miner"
                            })
                            .font(FontId::new(15.0, font_bold()))
                            .color(p.text_primary),
                        );
                        pill_badge(
                            ui,
                            p,
                            if display_pool_mode {
                                scruple::pool::PROTOCOL_VERSION
                            } else {
                                "Rotating Payout"
                            },
                            p.accent,
                        );

                        ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                            let mut pm = self.miner_pool_mode;
                            if segmented_control(
                                ui,
                                p,
                                &mut pm,
                                &[(false, "Solo Node"), (true, "Pool Mining")],
                            ) {
                                self.miner_pool_mode = pm;
                            }
                        });

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            if !display_pool_mode {
                                pill_badge(
                                    ui,
                                    p,
                                    &format!("Found: {found}"),
                                    if found > 0 { p.success } else { p.text_muted },
                                );
                            }
                            status_pill(
                                ui,
                                p,
                                &format!("{hps} H/s"),
                                if is_mining || is_single {
                                    p.success
                                } else {
                                    p.text_muted
                                },
                                is_mining || is_single,
                            );
                        });
                    });

                    ui.add_space(10.0);

                    // Real-time hashrate sparkline
                    let samples: Vec<u64> = self.hashrate_history.iter().copied().collect();
                    sparkline_chart(
                        ui,
                        p,
                        &samples,
                        if is_mining || is_single {
                            p.success
                        } else {
                            p.accent
                        },
                        66.0,
                    );

                    ui.add_space(12.0);

                    if display_pool_mode {
                        inset_well(ui, p, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                ui.label(
                                    RichText::new("POOL")
                                        .font(FontId::new(10.5, font_semibold()))
                                        .color(p.text_muted),
                                );
                                ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                                    let selected_label = self
                                        .saved_pools
                                        .get(self.selected_pool_idx)
                                        .map(|e| format!("{} ({})", e.name, short(&e.url, 16)))
                                        .unwrap_or_else(|| "No pools saved yet".to_string());
                                    egui::ComboBox::from_id_salt("pool_selector_combo")
                                        .selected_text(selected_label)
                                        .width(240.0)
                                        .show_ui(ui, |ui| {
                                            for (idx, entry) in self.saved_pools.iter().enumerate() {
                                                let lbl = format!(
                                                    "{} — {}",
                                                    entry.name,
                                                    short(&entry.url, 18)
                                                );
                                                ui.selectable_value(
                                                    &mut self.selected_pool_idx,
                                                    idx,
                                                    lbl,
                                                );
                                            }
                                        });
                                    if small_pill_button(
                                        ui,
                                        p,
                                        if self.adding_pool {
                                            "Cancel"
                                        } else {
                                            "+ Add Pool"
                                        },
                                        None,
                                        Some(p.accent),
                                    )
                                    .clicked()
                                    {
                                        self.adding_pool = !self.adding_pool;
                                    }
                                    if !self.saved_pools.is_empty()
                                        && small_pill_button(
                                            ui,
                                            p,
                                            "Remove",
                                            Some(Icon::Close),
                                            Some(p.danger),
                                        )
                                        .clicked()
                                    {
                                        self.remove_selected_pool();
                                    }
                                });
                            });

                            if (self.adding_pool || self.saved_pools.is_empty())
                                && !is_mining
                                && !is_single
                            {
                                ui.add_space(8.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.new_pool_name)
                                            .desired_width(130.0)
                                            .hint_text("Pool label"),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.new_pool_url)
                                            .desired_width(250.0)
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .hint_text("wss://pool.example/ws"),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.new_pool_worker)
                                            .desired_width(95.0)
                                            .hint_text("worker"),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.new_pool_addr)
                                            .desired_width(180.0)
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .hint_text("Payout xsl1... (optional = wallet)"),
                                    );
                                    if action_button(
                                        ui,
                                        p,
                                        "Save Pool",
                                        Some(Icon::Check),
                                        ButtonTone::Primary,
                                        !self.new_pool_url.trim().is_empty(),
                                        false,
                                    )
                                    .clicked()
                                    {
                                        self.add_saved_pool();
                                    }
                                });
                            } else if let Some(entry) =
                                self.saved_pools.get(self.selected_pool_idx)
                            {
                                ui.add_space(4.0);
                                let addr_note = if entry.custom_address.trim().is_empty() {
                                    "wallet default Bech32m receive address".to_string()
                                } else {
                                    short(entry.custom_address.trim(), 14)
                                };
                                ui.label(
                                    RichText::new(format!(
                                        "{} · worker `{}` · payout to {addr_note}",
                                        entry.url, entry.worker
                                    ))
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_muted),
                                );
                                if scruple::pool::is_unencrypted_remote_pool_url(&entry.url) {
                                    ui.add_space(3.0);
                                    ui.label(
                                        RichText::new(
                                            "Warning: unencrypted ws:// to a remote host — templates and payout addresses can be MITM'd; prefer wss://.",
                                        )
                                        .font(FontId::new(11.5, FontFamily::Proportional))
                                        .color(p.warning),
                                    );
                                }
                            }
                        });
                        ui.add_space(10.0);
                    }

                    // Controls row 1: Threads + Memory mode
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(14.0, 8.0);
                        ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("CPU Threads")
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(p.text_secondary),
                                );
                                ui.add(
                                    egui::Slider::new(&mut self.miner_threads, 1..=self.max_threads)
                                        .integer()
                                        .show_value(true),
                                );
                            });

                            let mut full_mem = self.miner_full_mem;
                            if segmented_control(
                                ui,
                                p,
                                &mut full_mem,
                                &[
                                    (false, "Light · 256 MB"),
                                    (true, "Full-Memory · 2 GB"),
                                ],
                            ) {
                                self.miner_full_mem = full_mem;
                            }

                            ui.checkbox(
                                &mut self.miner_idle_only,
                                "Mine only with idle CPU (scale threads down as other apps get busy)",
                            );
                            if self.miner_idle_only {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("Zero threads at")
                                            .font(FontId::new(12.5, font_semibold()))
                                            .color(p.text_secondary),
                                    );
                                    ui.add(
                                        egui::Slider::new(&mut self.miner_idle_max_load, 1..=100)
                                            .integer()
                                            .suffix("% other CPU use"),
                                    );
                                });
                                if !scruple::idle::idle_detection_supported() {
                                    ui.label(
                                        RichText::new("Load detection needs Linux; mining will not pause on this system.")
                                            .font(FontId::new(11.5, font_semibold()))
                                            .color(p.text_secondary),
                                    );
                                }
                            }
                        });
                    });

                    ui.add_space(10.0);

                    // Controls row 2: Action buttons
                    let selected_pool_ref = self.saved_pools.get(self.selected_pool_idx);
                    let has_selected_pool = selected_pool_ref.is_some();
                    let can_start_pool = selected_pool_ref
                        .is_some_and(|e| wallet_open || !e.custom_address.trim().is_empty());
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                        if display_pool_mode {
                            if is_mining {
                                if action_button(
                                    ui,
                                    p,
                                    "Stop Pool Mining",
                                    Some(Icon::Close),
                                    ButtonTone::Danger,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.stop_background_miner();
                                }
                            } else if action_button(
                                ui,
                                p,
                                "Start Pool Mining",
                                Some(Icon::Cpu),
                                ButtonTone::Primary,
                                can_start_pool && !is_single,
                                false,
                            )
                            .clicked()
                            {
                                self.start_pool_miner();
                            }
                        } else {
                            if is_mining {
                                if action_button(
                                    ui,
                                    p,
                                    "Stop Mining",
                                    Some(Icon::Close),
                                    ButtonTone::Danger,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.stop_background_miner();
                                }
                            } else if action_button(
                                ui,
                                p,
                                "Start Solo Mining",
                                Some(Icon::Cpu),
                                ButtonTone::Primary,
                                wallet_open && !is_single,
                                false,
                            )
                            .clicked()
                            {
                                self.start_background_miner(&snap.used_addr_hashes);
                            }

                            if is_single {
                                if action_button(
                                    ui,
                                    p,
                                    "Cancel 1-Block Mine",
                                    Some(Icon::Close),
                                    ButtonTone::Danger,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.stop_background_miner();
                                }
                            } else if action_button(
                                ui,
                                p,
                                "Mine 1 Block",
                                Some(Icon::Cpu),
                                ButtonTone::Secondary,
                                wallet_open && !is_mining && !is_single,
                                false,
                            )
                            .clicked()
                            {
                                self.mine_single_block(&snap.used_addr_hashes);
                            }
                        }
                    });

                    if init_dataset {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Initializing 2 GB RandomX dataset — hashing begins automatically…")
                                .font(FontId::new(12.0, font_semibold()))
                                .color(p.warning),
                        );
                    }

                    ui.add_space(10.0);

                    if display_pool_mode {
                        let pool_snap = self.miner.pool_snapshot();
                        let active_pay = self.miner.active_payout();
                        inset_well(ui, p, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                                ui.label(
                                    RichText::new("POOL STATUS")
                                        .font(FontId::new(10.5, font_semibold()))
                                        .color(p.text_muted),
                                );
                                match pool_snap {
                                    Some(ref ps) if is_mining && ps.connected => {
                                        pill_badge(ui, p, "Connected", p.success);
                                        pill_badge(
                                            ui,
                                            p,
                                            &format!(
                                                "Shares: {} ok / {} rej",
                                                ps.accepted_shares, ps.rejected_shares
                                            ),
                                            p.accent,
                                        );
                                        pill_badge(
                                            ui,
                                            p,
                                            &format!("Diff: {}", ps.share_difficulty.max(1)),
                                            p.info,
                                        );
                                        if ps.best_difficulty > 0 {
                                            pill_badge(
                                                ui,
                                                p,
                                                &format!("Best Roll: {}", ps.best_difficulty),
                                                p.text_secondary,
                                            );
                                        }
                                        if ps.blocks_found > 0 {
                                            pill_badge(
                                                ui,
                                                p,
                                                &format!("Pool Blocks: {}", ps.blocks_found),
                                                p.success,
                                            );
                                        }
                                        pill_badge(
                                            ui,
                                            p,
                                            &format!(
                                                "Pending: {} {TICKER}",
                                                fmt_xsl(ps.pending_grains)
                                            ),
                                            p.warning,
                                        );
                                    }
                                    Some(ref ps) if is_mining => {
                                        pill_badge(ui, p, "Connecting…", p.warning);
                                        if let Some(ref err) = ps.last_error {
                                            ui.label(
                                                RichText::new(err)
                                                    .font(FontId::new(
                                                        11.5,
                                                        FontFamily::Proportional,
                                                    ))
                                                    .color(p.danger),
                                            );
                                        }
                                    }
                                    _ => {
                                        ui.label(
                                            RichText::new(if has_selected_pool {
                                                "Ready — click Start Pool Mining to connect via WebSocket."
                                            } else {
                                                "Click + Add Pool above to save a pool endpoint (wss:// or ws://)."
                                            })
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.text_muted),
                                        );
                                    }
                                }
                            });
                            if let Some(ref ps) = pool_snap {
                                if is_mining && ps.connected && ps.min_payout_grains > 0 {
                                    ui.add_space(3.0);
                                    let pct = ((ps.pending_grains as f64
                                        / ps.min_payout_grains as f64)
                                        * 100.0)
                                        .clamp(0.0, 100.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "Minimum pool payout threshold: {} / {} {TICKER} ({pct:.0}%)",
                                            fmt_xsl(ps.pending_grains),
                                            fmt_xsl(ps.min_payout_grains)
                                        ))
                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                        .color(if ps.pending_grains >= ps.min_payout_grains {
                                            p.success
                                        } else {
                                            p.text_muted
                                        }),
                                    );
                                }
                            }
                            if let Some(pay) = active_pay {
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Active payout target: {}",
                                        short(&pay.address, 18)
                                    ))
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_muted),
                                );
                            }
                        });
                    } else {
                        // Rotating payout address well
                        let display_payout = self
                            .miner
                            .active_payout()
                            .map(|pay| (pay.hd_index, pay.address))
                            .or_else(|| {
                                self.next_unused_receive_preview(snap)
                                    .map(|(idx, addr, _)| (idx, addr))
                            });

                        inset_well(ui, p, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                                ui.label(
                                    RichText::new("PAYOUT ADDRESS")
                                        .font(FontId::new(10.5, font_semibold()))
                                        .color(p.text_muted),
                                );
                                match display_payout {
                                    Some((idx, addr)) => {
                                        let idx_str = idx
                                            .map(|i| format!("#{i}"))
                                            .unwrap_or_else(|| "legacy".into());
                                        pill_badge(ui, p, &idx_str, p.accent);
                                        let addr_url = explorer::address_url(&addr);
                                        let addr_tip = explorer::explorer_tooltip(
                                            "payout address",
                                            &addr_url,
                                            self.network,
                                        );
                                        if explorer_link(
                                            ui,
                                            p,
                                            &short(&addr, 18),
                                            FontId::new(12.0, FontFamily::Monospace),
                                            p.text_primary,
                                            &addr_tip,
                                        )
                                        .clicked()
                                        {
                                            self.open_explorer_url(&addr_url);
                                        }
                                        let is_copied = self.was_just_copied(&addr);
                                        if small_pill_button(
                                            ui,
                                            p,
                                            if is_copied { "Copied" } else { "Copy" },
                                            Some(if is_copied { Icon::Check } else { Icon::Copy }),
                                            if is_copied { Some(p.success) } else { None },
                                        )
                                        .clicked()
                                        {
                                            ui.ctx().copy_text(addr.clone());
                                            self.mark_copied(&addr);
                                            self.set_ok("Active mining payout address copied.");
                                        }
                                    }
                                    None => {
                                        ui.label(
                                            RichText::new("Open or create a wallet to enable solo mining.")
                                                .font(FontId::new(12.0, FontFamily::Proportional))
                                                .color(p.text_muted),
                                        );
                                    }
                                }
                            });
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(
                                    "Each accepted block auto-labels its coinbase UTXO and rotates to the next unused even HD receive address.",
                                )
                                .font(FontId::new(11.5, FontFamily::Proportional))
                                .color(p.text_muted),
                            );
                        });
                    }
                });

                // 3. BOTTOM TWO-COLUMN SPLIT: RECENT ACTIVITY + NODE SNAPSHOT
                let two_col = ui.available_width() >= 760.0;
                if two_col && wallet_open {
                    let avail = ui.available_width();
                    let col_gap = 14.0;
                    let left_w = (avail - col_gap) * 0.56;
                    let right_w = avail - col_gap - left_w;
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = col_gap;
                        ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| self.render_overview_recent_activity(ui, snap, p),
                        );
                        ui.allocate_ui_with_layout(
                            Vec2::new(right_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| self.render_overview_node_summary(ui, snap, p),
                        );
                    });
                } else {
                    if wallet_open {
                        self.render_overview_recent_activity(ui, snap, p);
                    }
                    self.render_overview_node_summary(ui, snap, p);
                }

                ui.add_space(16.0);
            });
    }

    fn render_overview_recent_activity(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let local_hist = self
            .active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .map(|aw| aw.wallet.tx_history.clone())
            .unwrap_or_default();
        let merged = merge_history_rows(&snap.chain_history, &local_hist);

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Recent Activity")
                        .font(FontId::new(14.5, font_bold()))
                        .color(p.text_primary),
                );
                if snap.history_scanning {
                    pill_badge(ui, p, "Syncing…", p.warning);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if small_pill_button(ui, p, "View All", None, None).clicked() {
                        self.tab = Tab::Activity;
                    }
                });
            });
            ui.add_space(10.0);

            if merged.is_empty() {
                inset_well(ui, p, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("No transactions yet")
                                .font(FontId::new(13.0, font_semibold()))
                                .color(p.text_secondary),
                        );
                        ui.label(
                            RichText::new(
                                "Receive XSL or mine a block to see wallet activity here.",
                            )
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.text_muted),
                        );
                        ui.add_space(10.0);
                    });
                });
            } else {
                let mut open_tx: Option<ChainTxHistoryRow> = None;
                let mut open_url: Option<String> = None;
                ui.spacing_mut().item_spacing.y = 4.0;
                for row in merged.iter().take(6) {
                    let (icon, kind_col) = history_kind_style(row.kind, p);
                    let mut ext_clicked = false;
                    let tx_url = explorer::tx_url(&row.txid_hex);
                    let tx_tip = explorer::explorer_tooltip("transaction", &tx_url, self.network);
                    let row_frame = egui::Frame::new()
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(8, 6));
                    let resp = row_frame
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                tx_direction_icon(ui, p, icon, kind_col);
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.label(
                                            RichText::new(row.kind.label())
                                                .font(FontId::new(13.0, font_semibold()))
                                                .color(p.text_primary),
                                        );
                                        if !row.confirmed {
                                            status_pill(
                                                ui,
                                                p,
                                                if row.in_mempool {
                                                    "In Mempool · 0 conf"
                                                } else {
                                                    "Unconfirmed"
                                                },
                                                p.warning,
                                                true,
                                            );
                                        } else {
                                            let status_str = match row.height {
                                                Some(h) => format!("#{h}"),
                                                None => "Confirmed".to_string(),
                                            };
                                            ui.label(
                                                RichText::new(status_str)
                                                    .font(FontId::new(11.0, FontFamily::Monospace))
                                                    .color(p.text_muted),
                                            );
                                        }
                                    });
                                    ui.label(
                                        RichText::new(short(&row.txid_hex, 8))
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if icon_button(ui, p, Icon::ExternalLink, 22.0, &tx_tip)
                                        .clicked()
                                    {
                                        ext_clicked = true;
                                        open_url = Some(tx_url.clone());
                                    }
                                    let amt_col = if row.net_amount > 0 {
                                        p.success
                                    } else if row.net_amount < 0 {
                                        p.danger
                                    } else {
                                        p.text_secondary
                                    };
                                    scruple_label(
                                        ui,
                                        p,
                                        &format!("{} {TICKER}", fmt_xsl_signed(row.net_amount)),
                                        FontId::new(12.5, FontFamily::Monospace),
                                        amt_col,
                                    );
                                });
                            });
                        })
                        .response;

                    let click = ui.interact(
                        resp.rect,
                        ui.scope_id().with(("ov_tx", &row.txid_hex)),
                        Sense::click(),
                    );
                    if click.hovered() {
                        ui.painter().rect_stroke(
                            resp.rect,
                            CornerRadius::same(8),
                            Stroke::new(1.0, p.border_default),
                            egui::StrokeKind::Inside,
                        );
                    }
                    if !ext_clicked
                        && click
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .on_hover_text("Inspect transaction details")
                            .clicked()
                    {
                        open_tx = Some(row.clone());
                    }
                }
                if let Some(url) = open_url {
                    self.open_explorer_url(&url);
                } else if let Some(entry) = open_tx {
                    self.dialog = Some(Dialog::TxDetail {
                        entry: Box::new(entry),
                    });
                }
            }
        });
    }

    fn render_overview_node_summary(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Embedded Node")
                        .font(FontId::new(14.5, font_bold()))
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if small_pill_button(ui, p, "Details", None, None).clicked() {
                        self.tab = Tab::Node;
                    }
                });
            });
            ui.add_space(10.0);

            let rows = [
                (
                    "Chain Height",
                    format!("{} (headers {})", snap.height, snap.header_height),
                ),
                ("Tip Hash", short(&snap.tip_hash, 10)),
                (
                    "Mempool",
                    format!(
                        "{} txs ({:.1} KB)",
                        snap.mempool_len,
                        snap.mempool_bytes as f64 / 1024.0
                    ),
                ),
                (
                    "Peers",
                    format!(
                        "{} active / {} known",
                        snap.peer_infos.len(),
                        snap.known_peers.len()
                    ),
                ),
                ("UTXO Set", format!("{} outputs", snap.utxo_count)),
                ("Next Target", format!("0x{:08x}", snap.target_bits)),
                (
                    "Block Reward",
                    format!("{} / block", fmt_xsl_sym(BLOCK_REWARD)),
                ),
                (
                    "Fee Presets",
                    format!(
                        "{} · {} · {} gr/B",
                        snap.fee_presets.min, snap.fee_presets.normal, snap.fee_presets.priority
                    ),
                ),
            ];

            let mut open_url: Option<String> = None;
            inset_well(ui, p, |ui| {
                ui.spacing_mut().item_spacing.y = 7.0;
                for (i, (k, v)) in rows.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(*k)
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_muted),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if i == 0 {
                                let url = explorer::block_height_url(snap.height);
                                let tip = explorer::explorer_tooltip(
                                    &format!("block #{}", snap.height),
                                    &url,
                                    self.network,
                                );
                                if explorer_link(
                                    ui,
                                    p,
                                    v,
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.text_primary,
                                    &tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(url);
                                }
                            } else if i == 1 && !snap.tip_hash.is_empty() {
                                let url = explorer::block_hash_url(&snap.tip_hash);
                                let tip =
                                    explorer::explorer_tooltip("tip block", &url, self.network);
                                if explorer_link(
                                    ui,
                                    p,
                                    v,
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.text_primary,
                                    &tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(url);
                                }
                            } else {
                                scruple_label(
                                    ui,
                                    p,
                                    v,
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.text_primary,
                                );
                            }
                        });
                    });
                    if i + 1 < rows.len() {
                        hairline(ui, p);
                    }
                }
            });
            if let Some(url) = open_url {
                self.open_explorer_url(&url);
            }
        });
    }

    // ------------------------------------------------------------ tab: activity

    pub(crate) fn tab_activity(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        if !self.is_wallet_open() {
            self.render_wallet_required_empty(
                ui,
                p,
                "Open a wallet to inspect transaction activity.",
            );
            return;
        }
        let local_hist = self
            .active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .map(|aw| aw.wallet.tx_history.clone())
            .unwrap_or_default();
        let merged = merge_history_rows(&snap.chain_history, &local_hist);

        // Toolbar
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
            search_input(
                ui,
                p,
                &mut self.view.hist_query,
                "Filter by txid or address…",
                240.0,
            );
            segmented_control(
                ui,
                p,
                &mut self.view.hist_dir,
                &[
                    (0, "All"),
                    (1, "Received"),
                    (2, "Sent"),
                    (3, "Mined"),
                    (4, "Self"),
                ],
            );
            pill_badge(ui, p, &format!("{} txs", merged.len()), p.text_secondary);
            if snap.history_scanning {
                status_pill(ui, p, "Syncing history…", p.warning, true);
            }
        });

        ui.add_space(12.0);

        if merged.is_empty() {
            card(ui, p, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(22.0);
                    ui.label(
                        RichText::new("No transactions found for this wallet")
                            .font(FontId::new(14.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.label(
                        RichText::new("Incoming receives, outgoing spends, and mined blocks appear here automatically.")
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                    ui.add_space(22.0);
                });
            });
            return;
        }

        let query = self.view.hist_query.trim().to_lowercase();
        let dir_filter = self.view.hist_dir;
        let rows: Vec<&ChainTxHistoryRow> = merged
            .iter()
            .filter(|row| {
                let dir_ok = match dir_filter {
                    1 => row.kind == HistoryKind::Received,
                    2 => row.kind == HistoryKind::Sent,
                    3 => row.kind == HistoryKind::Mined,
                    4 => row.kind == HistoryKind::SelfTransfer,
                    _ => true,
                };
                let q_ok = query.is_empty()
                    || row.txid_hex.to_lowercase().contains(&query)
                    || row.counterparty.to_lowercase().contains(&query)
                    || row
                        .wallet_outputs
                        .iter()
                        .chain(row.external_outputs.iter())
                        .any(|o| o.addr_hash.to_lowercase().contains(&query));
                dir_ok && q_ok
            })
            .collect();

        if rows.is_empty() {
            card(ui, p, |ui| {
                ui.label(
                    RichText::new("No transactions match the current filter.")
                        .color(p.text_secondary),
                );
            });
            return;
        }

        let mut open_tx: Option<ChainTxHistoryRow> = None;
        let mut open_url: Option<String> = None;
        compact_card(ui, p, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("activity_scroll")
                .auto_shrink([false; 2])
                .show(ui, |ui| {
                    egui::Grid::new("activity_grid")
                        .num_columns(7)
                        .spacing([14.0, 10.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for hdr in [
                                "Type",
                                "Status",
                                "Date",
                                "Net Amount",
                                "Fee",
                                "TxID",
                                "Block",
                            ] {
                                card_eyebrow(ui, p, hdr);
                            }
                            ui.end_row();

                            for row in rows {
                                let (icon, kind_col) = history_kind_style(row.kind, p);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    tx_direction_icon(ui, p, icon, kind_col);
                                    pill_badge(ui, p, row.kind.label(), kind_col);
                                });

                                let (st_txt, st_col) = if row.confirmed {
                                    ("Confirmed", p.success)
                                } else if row.in_mempool {
                                    ("In Mempool", p.warning)
                                } else {
                                    ("Unconfirmed", p.warning)
                                };
                                status_pill(ui, p, st_txt, st_col, !row.confirmed);

                                ui.label(
                                    RichText::new(fmt_time(row.timestamp))
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );

                                let amt_col = if row.net_amount > 0 {
                                    p.success
                                } else if row.net_amount < 0 {
                                    p.danger
                                } else {
                                    p.text_muted
                                };
                                scruple_label(
                                    ui,
                                    p,
                                    &format!("{} {TICKER}", fmt_xsl_signed(row.net_amount)),
                                    FontId::new(12.5, FontFamily::Monospace),
                                    amt_col,
                                );

                                if row.coinbase && row.fee == 0 {
                                    ui.label(RichText::new("—").color(p.text_muted));
                                } else {
                                    ui.label(
                                        RichText::new(format!("{} gr", fmt_grains(row.fee)))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                }

                                let tx_url = explorer::tx_url(&row.txid_hex);
                                let tx_tip = explorer::explorer_tooltip(
                                    "transaction",
                                    &tx_url,
                                    self.network,
                                );
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if explorer_link(
                                        ui,
                                        p,
                                        &short(&row.txid_hex, 8),
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_primary,
                                        &tx_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(tx_url);
                                    }
                                    if small_pill_button(ui, p, "Details", None, None)
                                        .on_hover_text("Inspect transaction details in wallet")
                                        .clicked()
                                    {
                                        open_tx = Some(row.clone());
                                    }
                                });

                                match row.height {
                                    Some(h) => {
                                        let blk_url = explorer::block_height_url(h);
                                        let blk_tip = explorer::explorer_tooltip(
                                            &format!("block #{h}"),
                                            &blk_url,
                                            self.network,
                                        );
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 5.0;
                                            if explorer_link(
                                                ui,
                                                p,
                                                &format!("#{h}"),
                                                FontId::new(11.5, FontFamily::Monospace),
                                                p.accent,
                                                &blk_tip,
                                            )
                                            .clicked()
                                            {
                                                open_url = Some(blk_url);
                                            }
                                            ui.label(
                                                RichText::new(format!(
                                                    "· {} conf",
                                                    row.confirmations
                                                ))
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(p.text_secondary),
                                            );
                                        });
                                    }
                                    None if row.confirmed => {
                                        ui.label(RichText::new("pruned").color(p.text_muted));
                                    }
                                    None => {
                                        ui.label(
                                            RichText::new("0 conf · mempool")
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(p.warning),
                                        );
                                    }
                                }
                                ui.end_row();
                            }
                        });
                });
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if let Some(entry) = open_tx {
            self.dialog = Some(Dialog::TxDetail {
                entry: Box::new(entry),
            });
        }
    }

    // ------------------------------------------------------------ tab: addresses

    pub(crate) fn tab_addresses(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let keys_snapshot = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                let recv = aw.wallet.keys.iter().filter(|k| !k.is_change()).count();
                let chg = aw.wallet.keys.len() - recv;
                (aw.wallet.keys.clone(), aw.wallet.labels.clone(), recv, chg)
            })
        };
        let Some((keys, labels, recv_count, chg_count)) = keys_snapshot else {
            self.render_wallet_required_empty(
                ui,
                p,
                "Open a wallet to browse and label HD addresses.",
            );
            return;
        };

        let mut addr_stats: HashMap<Hash32, (u64, usize)> = HashMap::new();
        for s in &snap.utxos {
            let e = addr_stats.entry(s.utxo.output.addr_hash).or_insert((0, 0));
            e.0 = e.0.saturating_add(s.utxo.output.amount);
            e.1 += 1;
        }

        let mut derive_requested = false;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
            search_input(
                ui,
                p,
                &mut self.view.addr_query,
                "Filter address or label…",
                210.0,
            );
            segmented_control(
                ui,
                p,
                &mut self.view.addr_filter,
                &[
                    (AddrFilter::All, "All"),
                    (AddrFilter::Receive, "Receive"),
                    (AddrFilter::Change, "Change"),
                ],
            );
            ui.checkbox(&mut self.view.addr_unused_only, "Unused only");
            pill_badge(
                ui,
                p,
                &format!("{recv_count} recv · {chg_count} chg"),
                p.text_secondary,
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_button(
                    ui,
                    p,
                    "Next Receive Address",
                    Some(Icon::Plus),
                    ButtonTone::Primary,
                    true,
                    false,
                )
                .clicked()
                {
                    derive_requested = true;
                }
            });
        });

        ui.add_space(12.0);

        let query = self.view.addr_query.trim().to_lowercase();
        let filter = self.view.addr_filter;
        let unused_only = self.view.addr_unused_only;

        let rows: Vec<(Option<u32>, bool, String, u64, usize, bool)> = keys
            .iter()
            .filter_map(|k| {
                let is_chg = k.is_change();
                match filter {
                    AddrFilter::Receive if is_chg => return None,
                    AddrFilter::Change if !is_chg => return None,
                    _ => {}
                }
                let h = k.addr_hash_or_zero();
                let (bal, count) = addr_stats.get(&h).copied().unwrap_or((0, 0));
                let used = count > 0 || snap.used_addr_hashes.contains(&h);
                if unused_only && used {
                    return None;
                }
                if !query.is_empty() {
                    let lbl = labels.get(&k.address).map(String::as_str).unwrap_or("");
                    if !k.address.to_lowercase().contains(&query)
                        && !lbl.to_lowercase().contains(&query)
                    {
                        return None;
                    }
                }
                Some((k.index, is_chg, k.address.clone(), bal, count, used))
            })
            .collect();

        let mut qr_for: Option<String> = None;
        let mut copied: Option<String> = None;
        let mut open_url: Option<String> = None;
        let mut labels_changed = false;

        compact_card(ui, p, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("addresses_scroll")
                .auto_shrink([false; 2])
                .show(ui, |ui| {
                    egui::Grid::new("addr_table_grid")
                        .num_columns(7)
                        .spacing([12.0, 9.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for hdr in [
                                "Index", "Chain", "Address", "Label", "Balance", "State", "Actions",
                            ] {
                                card_eyebrow(ui, p, hdr);
                            }
                            ui.end_row();

                            for (idx, is_chg, address, bal, count, used) in rows {
                                let idx_str = idx
                                    .map(|i| format!("#{i}"))
                                    .unwrap_or_else(|| "legacy".into());
                                ui.label(
                                    RichText::new(idx_str)
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.text_muted),
                                );
                                if is_chg {
                                    pill_badge(ui, p, "Change", p.warning);
                                } else {
                                    pill_badge(ui, p, "Receive", p.accent);
                                }
                                let addr_url = explorer::address_url(&address);
                                let addr_tip =
                                    explorer::explorer_tooltip("address", &addr_url, self.network);
                                if explorer_link(
                                    ui,
                                    p,
                                    &short(&address, 10),
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.text_primary,
                                    &addr_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(addr_url);
                                }
                                if self.inline_label_cell(ui, &address, "Add label…", 165.0) {
                                    labels_changed = true;
                                }
                                let bal_col = if bal > 0 { p.success } else { p.text_muted };
                                scruple_label(
                                    ui,
                                    p,
                                    &format!("{SYMBOL} {} ({count})", fmt_xsl(bal)),
                                    FontId::new(12.0, FontFamily::Monospace),
                                    bal_col,
                                );
                                pill_badge(
                                    ui,
                                    p,
                                    if used { "Used" } else { "Fresh" },
                                    if used { p.text_muted } else { p.success },
                                );
                                let is_copied = self.was_just_copied(&address);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.0;
                                    if icon_button(
                                        ui,
                                        p,
                                        if is_copied { Icon::Check } else { Icon::Copy },
                                        26.0,
                                        if is_copied {
                                            "Copied!"
                                        } else {
                                            "Copy full address"
                                        },
                                    )
                                    .clicked()
                                    {
                                        copied = Some(address.clone());
                                    }
                                    if icon_button(ui, p, Icon::Qr, 26.0, "Show QR code").clicked()
                                    {
                                        qr_for = Some(address.clone());
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });
        });

        if derive_requested {
            self.derive_next_receive(&snap.used_addr_hashes);
        }
        if labels_changed {
            self.save_active_wallet();
            self.set_ok("Saved address label.");
        }
        if let Some(addr) = copied {
            ui.ctx().copy_text(addr.clone());
            self.mark_copied(&addr);
            self.set_ok(format!("Copied {}", short(&addr, 10)));
        }
        if let Some(addr) = qr_for {
            self.dialog = Some(Dialog::Qr { address: addr });
        }
        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
    }

    // ------------------------------------------------------------ tab: coins

    pub(crate) fn tab_coins(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let coins_state = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                (
                    aw.wallet.pending_spent.clone(),
                    aw.wallet.frozen_outpoints.clone(),
                )
            })
        };
        let Some((pending_spent, frozen_set)) = coins_state else {
            self.render_wallet_required_empty(ui, p, "Open a wallet to manage coins (UTXOs).");
            return;
        };

        let live_selectable: HashSet<scruple::types::OutPoint> = snap
            .utxos
            .iter()
            .filter(|s| !frozen_set.contains(&s.outpoint))
            .map(|s| s.outpoint)
            .collect();
        self.view.selected_coins = self
            .view
            .selected_coins
            .intersection(&live_selectable)
            .copied()
            .collect();

        let selected_total: u64 = snap
            .utxos
            .iter()
            .filter(|s| {
                self.view.selected_coins.contains(&s.outpoint) && !frozen_set.contains(&s.outpoint)
            })
            .map(|s| s.utxo.output.amount)
            .sum();
        let selected_count = self.view.selected_coins.len();

        let mut jump_to_send = false;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
            if action_button(
                ui,
                p,
                "Select Spendable",
                Some(Icon::Check),
                ButtonTone::Secondary,
                true,
                false,
            )
            .clicked()
            {
                self.view.selected_coins = snap
                    .utxos
                    .iter()
                    .filter(|s| {
                        s.mature
                            && !pending_spent.contains(&s.outpoint)
                            && !frozen_set.contains(&s.outpoint)
                    })
                    .map(|s| s.outpoint)
                    .collect();
            }
            if action_button(
                ui,
                p,
                "Clear",
                None,
                ButtonTone::Subtle,
                selected_count > 0,
                false,
            )
            .clicked()
            {
                self.view.selected_coins.clear();
            }

            pill_badge(
                ui,
                p,
                &format!(
                    "{selected_count} selected · {}",
                    fmt_xsl_sym(selected_total)
                ),
                if selected_count > 0 {
                    p.success
                } else {
                    p.text_muted
                },
            );
            if snap.frozen_count > 0 {
                pill_badge(
                    ui,
                    p,
                    &format!(
                        "{} frozen · {}",
                        snap.frozen_count,
                        fmt_xsl_sym(snap.frozen_balance)
                    ),
                    p.cyan,
                );
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_button(
                    ui,
                    p,
                    "Send Selected",
                    Some(Icon::Send),
                    ButtonTone::Primary,
                    selected_count > 0,
                    false,
                )
                .on_hover_text("Open Send tab in Coin Control mode spending ONLY checked UTXOs")
                .clicked()
                {
                    self.view.use_selected_coins = true;
                    jump_to_send = true;
                }
            });
        });

        ui.add_space(12.0);

        if snap.utxos.is_empty() {
            card(ui, p, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(22.0);
                    ui.label(
                        RichText::new("No live coins owned by this wallet")
                            .font(FontId::new(14.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.label(
                        RichText::new(
                            "Receive funds or solo mine a block to create spendable UTXOs.",
                        )
                        .font(FontId::new(12.5, FontFamily::Proportional))
                        .color(p.text_muted),
                    );
                    ui.add_space(22.0);
                });
            });
            if jump_to_send {
                self.tab = Tab::Send;
            }
            return;
        }

        let mut sorted: Vec<SpendableUtxo> = snap.utxos.clone();
        sorted.sort_by(|a, b| {
            b.outpoint
                .height
                .cmp(&a.outpoint.height)
                .then(b.outpoint.tx_index.cmp(&a.outpoint.tx_index))
                .then(a.outpoint.out_index.cmp(&b.outpoint.out_index))
        });

        let mut wallet_mutated = false;
        let mut status_msg: Option<String> = None;
        let mut open_url: Option<String> = None;

        compact_card(ui, p, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("coins_scroll")
                .auto_shrink([false; 2])
                .show(ui, |ui| {
                    egui::Grid::new("coins_grid")
                        .num_columns(7)
                        .spacing([12.0, 9.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for hdr in [
                                "", "Outpoint", "Label", "Address", "Amount", "Status", "Control",
                            ] {
                                card_eyebrow(ui, p, hdr);
                            }
                            ui.end_row();

                            for s in &sorted {
                                let op = s.outpoint;
                                let key = outpoint_key(&op);
                                let frozen = frozen_set.contains(&op);
                                let pending = pending_spent.contains(&op);
                                let selectable = s.mature && !pending && !frozen;
                                let mut sel = !frozen && self.view.selected_coins.contains(&op);

                                let resp = ui
                                    .add_enabled(selectable, egui::Checkbox::without_text(&mut sel))
                                    .on_hover_text(if frozen {
                                        "Unfreeze this UTXO before spending"
                                    } else if !s.mature {
                                        "Coinbase UTXO is not yet mature"
                                    } else if pending {
                                        "UTXO is spent by a pending transaction"
                                    } else {
                                        "Include in coin control selection"
                                    });
                                if resp.changed() {
                                    if sel {
                                        self.view.selected_coins.insert(op);
                                    } else {
                                        self.view.selected_coins.remove(&op);
                                    }
                                }

                                let blk_url = explorer::block_height_url(op.height);
                                let blk_tip = explorer::explorer_tooltip(
                                    &format!("block #{}", op.height),
                                    &blk_url,
                                    self.network,
                                );
                                if explorer_link(
                                    ui,
                                    p,
                                    &key,
                                    FontId::new(12.0, FontFamily::Monospace),
                                    if frozen { p.text_muted } else { p.text_primary },
                                    &blk_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(blk_url);
                                }

                                if self.inline_label_cell(ui, &key, "Label UTXO…", 155.0) {
                                    wallet_mutated = true;
                                    status_msg = Some(format!("Updated label for {key}"));
                                }

                                let addr_str = format_address(
                                    s.utxo.output.addr_version,
                                    &s.utxo.output.addr_hash,
                                );
                                let addr_url = explorer::address_url(&addr_str);
                                let addr_tip =
                                    explorer::explorer_tooltip("address", &addr_url, self.network);
                                if explorer_link(
                                    ui,
                                    p,
                                    &short(&addr_str, 8),
                                    FontId::new(12.0, FontFamily::Monospace),
                                    if frozen {
                                        p.text_muted
                                    } else {
                                        p.text_secondary
                                    },
                                    &addr_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(addr_url);
                                }

                                let amt_col = if frozen {
                                    p.cyan
                                } else if !s.mature {
                                    p.warning
                                } else if pending {
                                    p.info
                                } else {
                                    p.success
                                };
                                scruple_label(
                                    ui,
                                    p,
                                    &fmt_xsl_sym(s.utxo.output.amount),
                                    FontId::new(12.5, FontFamily::Monospace),
                                    amt_col,
                                );

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    if frozen {
                                        pill_badge(ui, p, "Frozen", p.cyan);
                                    }
                                    if s.utxo.is_coinbase {
                                        pill_badge(ui, p, "Coinbase", p.text_secondary);
                                    }
                                    if !s.mature {
                                        pill_badge(ui, p, "Immature", p.warning);
                                    }
                                    if pending {
                                        pill_badge(ui, p, "Pending", p.info);
                                    }
                                    if !frozen && s.mature && !pending && !s.utxo.is_coinbase {
                                        pill_badge(ui, p, "Spendable", p.success);
                                    }
                                });

                                let freeze_lbl = if frozen { "Unfreeze" } else { "Freeze" };
                                if small_pill_button(
                                    ui,
                                    p,
                                    freeze_lbl,
                                    Some(Icon::Snowflake),
                                    if frozen { Some(p.cyan) } else { None },
                                )
                                .clicked()
                                {
                                    {
                                        let mut guard = self.active_wallet.lock().unwrap();
                                        if let Some(aw) = guard.as_mut() {
                                            if frozen {
                                                aw.wallet.unfreeze_outpoint(&op);
                                                status_msg = Some(format!("Unfroze UTXO {key}"));
                                            } else {
                                                aw.wallet.freeze_outpoint(op);
                                                self.view.selected_coins.remove(&op);
                                                status_msg = Some(format!("Froze UTXO {key}"));
                                            }
                                        }
                                    }
                                    wallet_mutated = true;
                                }
                                ui.end_row();
                            }
                        });
                });
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }

        if wallet_mutated {
            self.save_active_wallet();
            self.mark_wallet_dirty();
            if let Some(msg) = status_msg {
                self.set_ok(msg);
            }
        }
        if jump_to_send {
            self.tab = Tab::Send;
        }
    }

    // ------------------------------------------------------------ tab: send

    pub(crate) fn tab_send(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        if !self.is_wallet_open() {
            self.render_wallet_required_empty(
                ui,
                p,
                "Open a wallet to construct and broadcast transactions.",
            );
            return;
        }
        let presets = snap.fee_presets;
        let spendable_unfrozen = snap.wallet_balance.map(|b| b.spendable).unwrap_or(0);
        let parsed_recipient = parse_address(self.view.send_to.trim());

        let (preview_ver, preview_hash) = match &parsed_recipient {
            Ok((v, h)) => (*v, *h),
            Err(_) => (ADDR_VERSION_SQISIGN_L1, [0u8; 32]),
        };

        egui::ScrollArea::vertical()
            .id_salt("send_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                let two_col = ui.available_width() >= 780.0;
                if two_col {
                    let avail = ui.available_width();
                    let gap = 16.0;
                    let left_w = (avail - gap) * 0.58;
                    let right_w = avail - gap - left_w;

                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                self.render_send_form(
                                    ui,
                                    snap,
                                    p,
                                    &parsed_recipient,
                                    spendable_unfrozen,
                                    presets,
                                );
                            },
                        );

                        let preview_res = self.build_send_preview(snap, preview_ver, preview_hash);
                        ui.allocate_ui_with_layout(
                            Vec2::new(right_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                self.render_send_receipt(ui, p, parsed_recipient, preview_res);
                            },
                        );
                    });
                } else {
                    self.render_send_form(
                        ui,
                        snap,
                        p,
                        &parsed_recipient,
                        spendable_unfrozen,
                        presets,
                    );
                    ui.add_space(14.0);
                    let preview_res = self.build_send_preview(snap, preview_ver, preview_hash);
                    self.render_send_receipt(ui, p, parsed_recipient, preview_res);
                }
                ui.add_space(16.0);
            });
    }

    fn render_send_form(
        &mut self,
        ui: &mut Ui,
        snap: &UiSnapshot,
        p: &Palette,
        parsed_recipient: &Result<(u8, Hash32), String>,
        spendable_unfrozen: u64,
        presets: crate::fees::FeeRatePresets,
    ) {
        card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 14.0;

            // Recipient field
            let mut open_url: Option<String> = None;
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.horizontal(|ui| {
                    card_eyebrow(ui, p, "Recipient Address");
                    ui.with_layout(
                        Layout::right_to_left(Align::Center),
                        |ui| match parsed_recipient {
                            Ok((v, _)) => {
                                let trimmed = self.view.send_to.trim();
                                let url = explorer::address_url(trimmed);
                                let tip = explorer::explorer_tooltip(
                                    "recipient address",
                                    &url,
                                    self.network,
                                );
                                if icon_button(ui, p, Icon::ExternalLink, 22.0, &tip).clicked() {
                                    open_url = Some(url);
                                }
                                if *v == ADDR_VERSION_SQISIGN_L1 {
                                    pill_badge(ui, p, "xsl1 · Single-Sig", p.success);
                                } else if *v == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                                    pill_badge(ui, p, "xsl2 · Multisig Vault", p.info);
                                } else {
                                    pill_badge(ui, p, "Valid Address", p.success);
                                }
                            }
                            Err(_) if !self.view.send_to.trim().is_empty() => {
                                pill_badge(ui, p, "Invalid Address", p.danger);
                            }
                            Err(_) => {}
                        },
                    );
                });
                ui.add(
                    egui::TextEdit::singleline(&mut self.view.send_to)
                        .font(FontId::new(13.0, FontFamily::Monospace))
                        .hint_text("xsl1:… or xsl2:…  (Ctrl+V to paste)")
                        .margin(Margin::symmetric(12, 9))
                        .desired_width(f32::INFINITY),
                );
            });
            if let Some(url) = open_url {
                self.open_explorer_url(&url);
            }

            // Amount field
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.horizontal(|ui| {
                    card_eyebrow(ui, p, &format!("Amount ({SYMBOL} {TICKER})"));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        scruple_label(
                            ui,
                            p,
                            &format!("Spendable: {}", fmt_xsl_sym(spendable_unfrozen)),
                            FontId::new(11.5, FontFamily::Monospace),
                            p.text_muted,
                        );
                    });
                });
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let field_w = (ui.available_width() - 108.0).max(140.0);
                    let amt_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.view.send_amount)
                            .font(FontId::new(17.0, FontFamily::Monospace))
                            .hint_text(if self.view.send_max {
                                "Sweeping Max (0 change)"
                            } else {
                                "0.00"
                            })
                            .margin(Margin::symmetric(12, 8))
                            .desired_width(field_w),
                    );
                    if amt_resp.changed() && self.view.send_max {
                        self.view.send_max = false;
                    }
                    if action_button(
                        ui,
                        p,
                        if self.view.send_max { "Max ✓" } else { "Send Max" },
                        None,
                        if self.view.send_max {
                            ButtonTone::Primary
                        } else {
                            ButtonTone::Secondary
                        },
                        true,
                        false,
                    )
                    .on_hover_text(
                        "Sweep all selected coins (or all mature unfrozen coins) minus exact fee with zero change",
                    )
                    .clicked()
                    {
                        self.view.send_max = !self.view.send_max;
                        if self.view.send_max {
                            self.view.send_amount.clear();
                        }
                    }
                });
            });

            hairline(ui, p);

            // Fee rate tier cards + slider
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.horizontal(|ui| {
                    card_eyebrow(ui, p, "Network Fee Rate");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let mp_note = if presets.mempool_txs > 0 {
                            format!("Live from {} mempool tx(s)", presets.mempool_txs)
                        } else {
                            "Mempool quiet · min relay 1 gr/B".into()
                        };
                        ui.label(
                            RichText::new(mp_note)
                                .font(FontId::new(11.0, FontFamily::Proportional))
                                .color(p.text_muted),
                        );
                    });
                });

                let tiers = [
                    ("Economy", presets.min, "Lowest fee"),
                    ("Normal", presets.normal, "Next blocks"),
                    ("Priority", presets.priority, "Fastest"),
                ];
                let gap = 8.0;
                let tier_w = ((ui.available_width() - gap * 2.0) / 3.0).max(95.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for (name, rate, desc) in tiers {
                        let selected = self.view.send_fee_rate == rate;
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(tier_w, 56.0), Sense::click());
                        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                        let fill = if selected {
                            p.accent_tint
                        } else if resp.hovered() {
                            p.bg_hover
                        } else {
                            p.bg_inset
                        };
                        let stroke = if selected {
                            Stroke::new(1.5, p.accent)
                        } else {
                            Stroke::new(1.0, p.border_subtle)
                        };
                        ui.painter().rect(
                            rect,
                            CornerRadius::same(9),
                            fill,
                            stroke,
                            egui::StrokeKind::Inside,
                        );
                        ui.painter().text(
                            Pos2::new(rect.min.x + 11.0, rect.min.y + 15.0),
                            egui::Align2::LEFT_CENTER,
                            name,
                            FontId::new(12.0, font_semibold()),
                            if selected { p.accent } else { p.text_primary },
                        );
                        ui.painter().text(
                            Pos2::new(rect.min.x + 11.0, rect.min.y + 33.0),
                            egui::Align2::LEFT_CENTER,
                            format!("{rate} gr/B"),
                            FontId::new(13.0, FontFamily::Monospace),
                            p.text_primary,
                        );
                        ui.painter().text(
                            Pos2::new(rect.max.x - 10.0, rect.min.y + 15.0),
                            egui::Align2::RIGHT_CENTER,
                            desc,
                            FontId::new(10.0, FontFamily::Proportional),
                            p.text_muted,
                        );
                        if resp.clicked() {
                            self.view.send_fee_rate = rate;
                            self.view.send_fee_rate_text = rate.to_string();
                        }
                    }
                });

                ui.horizontal(|ui| {
                    let slider_max = 50u64.max(presets.priority.saturating_mul(2));
                    let mut slider_val = self
                        .view
                        .send_fee_rate
                        .clamp(MIN_RELAY_FEE_PER_BYTE, slider_max);
                    if ui
                        .add(
                            egui::Slider::new(&mut slider_val, MIN_RELAY_FEE_PER_BYTE..=slider_max)
                                .suffix(" gr/B"),
                        )
                        .changed()
                    {
                        self.view.send_fee_rate = slider_val;
                        self.view.send_fee_rate_text = slider_val.to_string();
                    }
                    ui.label(
                        RichText::new("Exact:")
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                    let exact_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.view.send_fee_rate_text)
                            .font(FontId::new(12.5, FontFamily::Monospace))
                            .desired_width(64.0),
                    );
                    if exact_resp.changed() {
                        if let Ok(v) = self.view.send_fee_rate_text.trim().parse::<u64>() {
                            self.view.send_fee_rate = v.max(MIN_RELAY_FEE_PER_BYTE);
                        }
                    }
                    if exact_resp.lost_focus() {
                        let clamped = self
                            .view
                            .send_fee_rate_text
                            .trim()
                            .parse::<u64>()
                            .unwrap_or(MIN_RELAY_FEE_PER_BYTE)
                            .max(MIN_RELAY_FEE_PER_BYTE);
                        self.view.send_fee_rate = clamped;
                        self.view.send_fee_rate_text = clamped.to_string();
                    }
                });
            });

            hairline(ui, p);

            // Coin control well
            inset_well(ui, p, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(
                        &mut self.view.use_selected_coins,
                        "Coin control: spend only coins checked in Coins tab",
                    );
                    if self.view.use_selected_coins {
                        let sel_sum: u64 = snap
                            .utxos
                            .iter()
                            .filter(|s| self.view.selected_coins.contains(&s.outpoint) && s.mature)
                            .map(|s| s.utxo.output.amount)
                            .sum();
                        pill_badge(
                            ui,
                            p,
                            &format!(
                                "{} coin(s) · {}",
                                self.view.selected_coins.len(),
                                fmt_xsl_sym(sel_sum)
                            ),
                            p.info,
                        );
                    }
                });
            });
        });
    }

    fn render_send_receipt(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        parsed_recipient: Result<(u8, Hash32), String>,
        preview_res: Result<
            (
                Vec<(scruple::types::OutPoint, scruple::types::Utxo)>,
                scruple::wallet::TxBuildPreview,
            ),
            String,
        >,
    ) {
        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                card_eyebrow(ui, p, "Transaction Preview");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(ui, p, "Dandelion++", p.accent);
                });
            });
            ui.add_space(10.0);

            match &preview_res {
                Ok((_chosen, preview)) => {
                    inset_well(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;
                        let kv =
                            |ui: &mut Ui, label: &str, value: String, col: Color32, bold: bool| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(label)
                                            .font(FontId::new(12.5, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        scruple_label(
                                            ui,
                                            p,
                                            &value,
                                            FontId::new(
                                                if bold { 13.5 } else { 12.5 },
                                                if bold {
                                                    font_bold()
                                                } else {
                                                    FontFamily::Monospace
                                                },
                                            ),
                                            col,
                                        );
                                    });
                                });
                            };

                        kv(
                            ui,
                            "Send Amount",
                            fmt_xsl_sym(preview.send_amount),
                            p.success,
                            true,
                        );
                        hairline(ui, p);
                        kv(
                            ui,
                            "Tx Size",
                            format!(
                                "{} B ({} in → {} out)",
                                preview.exact_bytes, preview.input_count, preview.output_count
                            ),
                            p.text_primary,
                            false,
                        );
                        kv(
                            ui,
                            "Fee Rate",
                            format!("{:.2} gr/B", preview.effective_fee_rate),
                            p.text_primary,
                            false,
                        );
                        kv(
                            ui,
                            "Network Fee",
                            format!(
                                "{} gr ({})",
                                fmt_grains(preview.fee),
                                fmt_xsl_sym(preview.fee)
                            ),
                            p.warning,
                            false,
                        );

                        if preview.change_amount > 0 {
                            kv(
                                ui,
                                "Change (fresh odd HD)",
                                fmt_xsl_sym(preview.change_amount),
                                p.text_secondary,
                                false,
                            );
                        } else if preview.change_absorbed_as_fee > 0 {
                            kv(
                                ui,
                                "Change",
                                format!(
                                    "0 ({} gr dust → fee)",
                                    fmt_grains(preview.change_absorbed_as_fee)
                                ),
                                p.warning,
                                false,
                            );
                        } else {
                            kv(ui, "Change", "0 (exact sweep)".into(), p.success, false);
                        }

                        hairline(ui, p);
                        kv(
                            ui,
                            "Total Debited",
                            fmt_xsl_sym(preview.send_amount.saturating_add(preview.fee)),
                            p.text_primary,
                            true,
                        );
                    });
                }
                Err(e) => {
                    inset_well(ui, p, |ui| {
                        let is_empty_prompt =
                            self.view.send_amount.trim().is_empty() && !self.view.send_max;
                        ui.label(
                            RichText::new(e)
                                .font(FontId::new(12.5, FontFamily::Proportional))
                                .color(if is_empty_prompt {
                                    p.text_muted
                                } else {
                                    p.danger
                                }),
                        );
                    });
                }
            }

            ui.add_space(14.0);
            let can_review = parsed_recipient.is_ok() && preview_res.is_ok();
            if action_button(
                ui,
                p,
                "Review & Sign Transaction",
                Some(Icon::Send),
                ButtonTone::Primary,
                can_review,
                true,
            )
            .clicked()
            {
                if let (Ok((ver, hash)), Ok((chosen, preview))) = (parsed_recipient, preview_res) {
                    self.dialog = Some(Dialog::ConfirmSend {
                        to: self.view.send_to.trim().to_string(),
                        recipient_version: ver,
                        recipient_hash: hash,
                        selected_utxos: chosen,
                        preview,
                        send_max: self.view.send_max,
                        fee_rate: self.view.send_fee_rate.max(MIN_RELAY_FEE_PER_BYTE),
                        coin_control: self.view.use_selected_coins,
                        verified_step: false,
                    });
                }
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new("Opens 2-step confirmation before signing and relaying via Dandelion++ stem phase.")
                    .font(FontId::new(11.5, FontFamily::Proportional))
                    .color(p.text_muted),
            );
        });
    }

    // ------------------------------------------------------------ tab: receive

    pub(crate) fn tab_receive(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        if !self.is_wallet_open() {
            self.render_wallet_required_empty(
                ui,
                p,
                "Open a wallet to generate receiving addresses.",
            );
            return;
        }
        let preview = self.next_unused_receive_preview(snap);
        let mut derive = false;
        let mut copied: Option<String> = None;
        let mut qr_for: Option<String> = None;
        let mut open_url: Option<String> = None;

        let keys_and_labels = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .map(|aw| (aw.wallet.keys.clone(), aw.wallet.labels.clone()))
                .unwrap_or_default()
        };
        let mut addr_stats: HashMap<Hash32, (u64, usize)> = HashMap::new();
        for s in &snap.utxos {
            let e = addr_stats.entry(s.utxo.output.addr_hash).or_insert((0, 0));
            e.0 = e.0.saturating_add(s.utxo.output.amount);
            e.1 += 1;
        }

        egui::ScrollArea::vertical()
            .id_salt("receive_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                // 1. HERO RECEIVE CARD
                card(ui, p, |ui| match &preview {
                    Some((idx, addr, lbl)) => {
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 22.0;
                            qr_card(ui, p, addr, 196.0);

                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 10.0;
                                ui.horizontal(|ui| {
                                    card_eyebrow(ui, p, "Next Unused Receive Address");
                                    let idx_str = idx
                                        .map(|i| format!("HD #{i} (even)"))
                                        .unwrap_or_else(|| "Legacy".into());
                                    pill_badge(ui, p, &idx_str, p.accent);
                                });

                                let addr_url = explorer::address_url(addr);
                                let addr_tip =
                                    explorer::explorer_tooltip("address", &addr_url, self.network);
                                inset_well(ui, p, |ui| {
                                    if explorer_link_wrap(
                                        ui,
                                        p,
                                        addr,
                                        FontId::new(14.0, FontFamily::Monospace),
                                        p.text_primary,
                                        &addr_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(addr_url.clone());
                                    }
                                });

                                if let Some(l) = lbl {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("Label:").color(p.text_muted));
                                        pill_badge(ui, p, l, p.info);
                                    });
                                }

                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    let is_copied = self.was_just_copied(addr);
                                    if action_button(
                                        ui,
                                        p,
                                        if is_copied { "Copied to Clipboard" } else { "Copy Address" },
                                        Some(if is_copied { Icon::Check } else { Icon::Copy }),
                                        ButtonTone::Primary,
                                        true,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        copied = Some(addr.clone());
                                    }
                                    if action_button(
                                        ui,
                                        p,
                                        "Derive Fresh Address",
                                        Some(Icon::Plus),
                                        ButtonTone::Secondary,
                                        true,
                                        false,
                                    )
                                    .on_hover_text(
                                        "Derive a fresh even HD receiving address (skips already-used indices)",
                                    )
                                    .clicked()
                                    {
                                        derive = true;
                                    }
                                    if action_button(
                                        ui,
                                        p,
                                        "Explorer",
                                        Some(Icon::ExternalLink),
                                        ButtonTone::Secondary,
                                        true,
                                        false,
                                    )
                                    .on_hover_text(&addr_tip)
                                    .clicked()
                                    {
                                        open_url = Some(addr_url);
                                    }
                                });

                                ui.label(
                                    RichText::new(
                                        "Share this SQIsign-L1 address or QR code to receive XSL. Each payment should use a fresh address for privacy.",
                                    )
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                                );
                            });
                        });
                    }
                    None => {
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("No addresses derived yet.").color(p.text_secondary));
                            ui.add_space(8.0);
                            if action_button(
                                ui,
                                p,
                                "Derive First Address",
                                Some(Icon::Plus),
                                ButtonTone::Primary,
                                true,
                                false,
                            )
                            .clicked()
                            {
                                derive = true;
                            }
                        });
                    }
                });

                // 2. RECENT ADDRESSES CARD
                compact_card(ui, p, |ui| {
                    ui.horizontal(|ui| {
                        card_eyebrow(ui, p, "Recent Addresses");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.checkbox(
                                &mut self.view.recv_show_change,
                                "Show change addresses (odd HD)",
                            );
                        });
                    });
                    ui.add_space(10.0);

                    egui::Grid::new("recv_recent_grid")
                        .num_columns(6)
                        .spacing([12.0, 8.0])
                        .striped(true)
                        .show(ui, |ui| {
                            for hdr in ["Index", "Chain", "Address", "Label", "Balance", "Actions"] {
                                card_eyebrow(ui, p, hdr);
                            }
                            ui.end_row();
                            for k in keys_and_labels
                                .0
                                .iter()
                                .filter(|k| self.view.recv_show_change || !k.is_change())
                                .rev()
                                .take(15)
                            {
                                let (bal, _) = addr_stats
                                    .get(&k.addr_hash_or_zero())
                                    .copied()
                                    .unwrap_or((0, 0));
                                ui.label(
                                    RichText::new(
                                        k.index
                                            .map(|i| format!("#{i}"))
                                            .unwrap_or_else(|| "legacy".into()),
                                    )
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_muted),
                                );
                                if k.is_change() {
                                    pill_badge(ui, p, "Change", p.warning);
                                } else {
                                    pill_badge(ui, p, "Receive", p.accent);
                                }
                                let row_url = explorer::address_url(&k.address);
                                let row_tip =
                                    explorer::explorer_tooltip("address", &row_url, self.network);
                                if explorer_link(
                                    ui,
                                    p,
                                    &short(&k.address, 12),
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.text_primary,
                                    &row_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(row_url);
                                }
                                ui.label(
                                    RichText::new(
                                        keys_and_labels
                                            .1
                                            .get(&k.address)
                                            .map(String::as_str)
                                            .unwrap_or("—"),
                                    )
                                    .color(p.text_secondary),
                                );
                                scruple_label(
                                    ui,
                                    p,
                                    &format!("{SYMBOL} {}", fmt_xsl(bal)),
                                    FontId::new(12.0, FontFamily::Monospace),
                                    if bal > 0 { p.success } else { p.text_muted },
                                );
                                let is_copied = self.was_just_copied(&k.address);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.0;
                                    if icon_button(
                                        ui,
                                        p,
                                        if is_copied { Icon::Check } else { Icon::Copy },
                                        26.0,
                                        if is_copied { "Copied!" } else { "Copy address" },
                                    )
                                    .clicked()
                                    {
                                        copied = Some(k.address.clone());
                                    }
                                    if icon_button(ui, p, Icon::Qr, 26.0, "Show QR code").clicked() {
                                        qr_for = Some(k.address.clone());
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });
                ui.add_space(16.0);
            });

        if let Some(addr) = copied {
            ui.ctx().copy_text(addr.clone());
            self.mark_copied(&addr);
            self.set_ok("Receiving address copied to clipboard.");
        }
        if let Some(addr) = qr_for {
            self.dialog = Some(Dialog::Qr { address: addr });
        }
        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if derive {
            self.derive_next_receive(&snap.used_addr_hashes);
        }
    }

    // ------------------------------------------------------------ tab: node & peers

    pub(crate) fn tab_node(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        egui::ScrollArea::vertical()
            .id_salt("node_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                // 1. TOP KPI STRIP
                let height_val = format!("#{}", snap.height);
                let height_sub = format!("headers #{}", snap.header_height);
                let peers_val = format!("{}", snap.peer_infos.len());
                let peers_sub = format!("{} known in book", snap.known_peers.len());
                let mempool_val = format!("{} txs", snap.mempool_len);
                let mempool_sub = format!(
                    "{:.1} KB / {} MB",
                    snap.mempool_bytes as f64 / 1024.0,
                    MAX_MEMPOOL_BYTES / 1_000_000
                );
                let utxo_val = format!("{}", snap.utxo_count);
                let utxo_sub = format!("target 0x{:08x}", snap.target_bits);

                metric_tile_grid(
                    ui,
                    p,
                    &[
                        MetricTile {
                            title: "Chain Height",
                            value: &height_val,
                            subtitle: Some(&height_sub),
                            accent: p.accent,
                        },
                        MetricTile {
                            title: "Active Peers",
                            value: &peers_val,
                            subtitle: Some(&peers_sub),
                            accent: if snap.peer_infos.is_empty() {
                                p.warning
                            } else {
                                p.success
                            },
                        },
                        MetricTile {
                            title: "Mempool",
                            value: &mempool_val,
                            subtitle: Some(&mempool_sub),
                            accent: p.info,
                        },
                        MetricTile {
                            title: "UTXO Set",
                            value: &utxo_val,
                            subtitle: Some(&utxo_sub),
                            accent: p.cyan,
                        },
                    ],
                    155.0,
                );

                // 2. P2P PEERS & NETWORK HEALTH
                card(ui, p, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("P2P Network Sessions")
                                .font(FontId::new(15.0, font_bold()))
                                .color(p.text_primary),
                        );
                        pill_badge(
                            ui,
                            p,
                            &format!("Dandelion++ stem: {}", snap.dandelion_stem_len),
                            p.accent,
                        );
                    });
                    ui.add_space(10.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_peer)
                                .font(FontId::new(13.0, FontFamily::Monospace))
                                .hint_text("127.0.0.1:28333")
                                .desired_width(240.0),
                        );
                        if action_button(
                            ui,
                            p,
                            "Connect & Sync",
                            Some(Icon::Plus),
                            ButtonTone::Primary,
                            !self.new_peer.trim().is_empty(),
                            false,
                        )
                        .clicked()
                        {
                            let peer = self.new_peer.trim().to_string();
                            if !peer.is_empty() {
                                match self.ctx.add_peer(&peer) {
                                    Ok(()) => {
                                        self.set_ok(format!("Connecting & syncing with {peer}…"));
                                        self.new_peer.clear();
                                    }
                                    Err(e) => self.set_err(e),
                                }
                            }
                        }
                    });

                    ui.add_space(12.0);
                    if snap.peer_infos.is_empty() {
                        inset_well(ui, p, |ui| {
                            ui.label(
                                RichText::new("No active persistent sessions yet. Add a peer or seed address above.")
                                    .color(p.text_muted),
                            );
                        });
                    } else {
                        egui::Grid::new("peers_tbl")
                            .striped(true)
                            .spacing([14.0, 8.0])
                            .show(ui, |ui| {
                                for hdr in ["Peer", "Direction", "Height", "RTT", "Uptime", "Score", "Action"] {
                                    card_eyebrow(ui, p, hdr);
                                }
                                ui.end_row();
                                for peer in &snap.peer_infos {
                                    let label = peer.advertised_addr.as_deref().unwrap_or(&peer.addr);
                                    ui.label(
                                        RichText::new(label)
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_primary),
                                    );
                                    match peer.direction {
                                        PeerDirection::Outbound => pill_badge(ui, p, "OUT", p.info),
                                        PeerDirection::Inbound => pill_badge(ui, p, "IN", p.accent),
                                    }
                                    ui.label(
                                        RichText::new(format!("#{}", peer.best_height))
                                            .font(FontId::new(12.0, FontFamily::Monospace)),
                                    );
                                    let rtt_str = peer
                                        .rtt_ms
                                        .map(|ms| format!("{ms} ms"))
                                        .unwrap_or_else(|| "—".into());
                                    ui.label(
                                        RichText::new(rtt_str)
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_secondary),
                                    );
                                    ui.label(
                                        RichText::new(format!("{}s", peer.connected_secs))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                    let score_col = if peer.misbehavior_score >= 50 {
                                        p.warning
                                    } else {
                                        p.success
                                    };
                                    pill_badge(
                                        ui,
                                        p,
                                        &format!("{}/100", peer.misbehavior_score),
                                        score_col,
                                    );
                                    if small_pill_button(ui, p, "Sync Now", Some(Icon::Refresh), None)
                                        .clicked()
                                    {
                                        let ctx = Arc::clone(&self.ctx);
                                        let target = label.to_string();
                                        thread::spawn(move || ctx.sync_from_peer(&target));
                                        self.set_ok(format!("Syncing headers/blocks with {label}…"));
                                    }
                                    ui.end_row();
                                }
                            });
                    }

                    if !snap.known_peers.is_empty() {
                        section_heading(ui, p, &format!("Known Peer Book ({})", snap.known_peers.len()));
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                            for kp in &snap.known_peers {
                                pill_badge(ui, p, kp, p.text_secondary);
                            }
                        });
                    }

                    if !snap.ban_list.is_empty() {
                        section_heading(ui, p, &format!("Banned IPs ({})", snap.ban_list.len()));
                        egui::Grid::new("ban_tbl")
                            .striped(true)
                            .spacing([14.0, 7.0])
                            .show(ui, |ui| {
                                for hdr in ["IP", "Score", "Remaining", "Reason", "Action"] {
                                    card_eyebrow(ui, p, hdr);
                                }
                                ui.end_row();
                                for b in &snap.ban_list {
                                    ui.monospace(&b.ip);
                                    ui.label(b.score.to_string());
                                    ui.label(format!("{}s", b.remaining_secs));
                                    ui.label(&b.reason);
                                    if small_pill_button(ui, p, "Unban", None, Some(p.danger))
                                        .clicked()
                                    {
                                        if let Ok(ip) = b.ip.parse() {
                                            self.ctx.unban_ip(ip);
                                            self.set_ok(format!("Unbanned {}", b.ip));
                                        }
                                    }
                                    ui.end_row();
                                }
                            });
                    }
                });

                // 3. RECENT BLOCKS & MEMPOOL
                let mut open_url: Option<String> = None;
                card(ui, p, |ui| {
                    card_eyebrow(ui, p, "Recent Blocks");
                    ui.add_space(8.0);
                    egui::Grid::new("recent_blocks_tbl")
                        .striped(true)
                        .spacing([14.0, 7.0])
                        .show(ui, |ui| {
                            for hdr in ["Height", "Block Hash", "Txs", "Size", "Timestamp"] {
                                card_eyebrow(ui, p, hdr);
                            }
                            ui.end_row();
                            for (h, hash, txs, bytes, ts) in &snap.recent_blocks {
                                let h_url = explorer::block_height_url(*h);
                                let h_tip = explorer::explorer_tooltip(
                                    &format!("block #{h}"),
                                    &h_url,
                                    self.network,
                                );
                                if explorer_link(
                                    ui,
                                    p,
                                    &format!("#{h}"),
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.accent,
                                    &h_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(h_url);
                                }
                                let hash_url = explorer::block_hash_url(hash);
                                let hash_tip =
                                    explorer::explorer_tooltip("block", &hash_url, self.network);
                                if explorer_link(
                                    ui,
                                    p,
                                    &hash[..hash.len().min(30)],
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.text_primary,
                                    &hash_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(hash_url);
                                }
                                ui.label(txs.to_string());
                                ui.label(format!("{bytes} B"));
                                ui.label(
                                    RichText::new(fmt_time(*ts))
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );
                                ui.end_row();
                            }
                        });

                    if !snap.mempool_summary.txs.is_empty() {
                        section_heading(
                            ui,
                            p,
                            &format!(
                                "Pending Mempool Transactions ({} txs · {} B)",
                                snap.mempool_summary.count, snap.mempool_summary.bytes
                            ),
                        );
                        egui::Grid::new("mempool_tbl")
                            .striped(true)
                            .spacing([14.0, 7.0])
                            .show(ui, |ui| {
                                for hdr in ["TxID", "I/O", "Size", "Fee", "Rate"] {
                                    card_eyebrow(ui, p, hdr);
                                }
                                ui.end_row();
                                for m in &snap.mempool_summary.txs {
                                    let tx_url = explorer::tx_url(&m.txid);
                                    let tx_tip = explorer::explorer_tooltip(
                                        "transaction",
                                        &tx_url,
                                        self.network,
                                    );
                                    if explorer_link(
                                        ui,
                                        p,
                                        &short(&m.txid, 12),
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_primary,
                                        &tx_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(tx_url);
                                    }
                                    ui.label(format!("{}/{}", m.inputs, m.outputs));
                                    ui.label(format!("{} B", m.bytes));
                                    ui.label(format!("{} gr", fmt_grains(m.fee)));
                                    ui.label(
                                        RichText::new(format!("{:.2} gr/B", m.fee_per_byte))
                                            .color(p.warning),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                });

                // 4. STORAGE, ENDPOINTS & GENESIS PARAMETERS
                card(ui, p, |ui| {
                    card_eyebrow(ui, p, "Node, Storage & Consensus Parameters");
                    ui.add_space(10.0);
                    let storage_text = match self.static_info.prune_keep {
                        Some(keep) => format!(
                            "redb (pruned: keep last {keep} blocks · pruned below #{})",
                            snap.pruned_below
                        ),
                        None => format!(
                            "redb (full archive · txindex={})",
                            if snap.txindex { "enabled" } else { "disabled" }
                        ),
                    };

                    inset_well(ui, p, |ui| {
                        egui::Grid::new("node_chain_stats_grid")
                            .spacing([18.0, 8.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Data Directory").color(p.text_muted));
                                ui.label(
                                    RichText::new(self.data_dir.display().to_string())
                                        .font(FontId::new(12.0, FontFamily::Monospace)),
                                );
                                ui.end_row();

                                ui.label(RichText::new("P2P / RPC").color(p.text_muted));
                                ui.label(
                                    RichText::new(format!(
                                        "{}  ·  RPC {} (.cookie)",
                                        snap.effective_listen_addr, self.rpc_addr
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Monospace)),
                                );
                                ui.end_row();

                                ui.label(RichText::new("Tip Hash").color(p.text_muted));
                                if snap.tip_hash.is_empty() {
                                    ui.monospace("—");
                                } else {
                                    let tip_url = explorer::block_hash_url(&snap.tip_hash);
                                    let tip_t = explorer::explorer_tooltip(
                                        "tip block",
                                        &tip_url,
                                        self.network,
                                    );
                                    if explorer_link(
                                        ui,
                                        p,
                                        &snap.tip_hash,
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_primary,
                                        &tip_t,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(tip_url);
                                    }
                                }
                                ui.end_row();

                                ui.label(RichText::new("Genesis Hash").color(p.text_muted));
                                ui.horizontal(|ui| {
                                    let gen_url =
                                        explorer::block_hash_url(&self.static_info.genesis_hash);
                                    let gen_tip = explorer::explorer_tooltip(
                                        "genesis block",
                                        &gen_url,
                                        self.network,
                                    );
                                    if explorer_link(
                                        ui,
                                        p,
                                        &self.static_info.genesis_hash,
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_primary,
                                        &gen_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(gen_url);
                                    }
                                    if small_pill_button(ui, p, "Copy", Some(Icon::Copy), None)
                                        .clicked()
                                    {
                                        ui.ctx().copy_text(self.static_info.genesis_hash.clone());
                                        self.set_ok("Genesis hash copied.");
                                    }
                                });
                                ui.end_row();

                                ui.label(RichText::new("Genesis Time").color(p.text_muted));
                                ui.monospace(format!(
                                    "{} ({})",
                                    self.static_info.genesis_ts,
                                    fmt_time(self.static_info.genesis_ts)
                                ));
                                ui.end_row();

                                ui.label(RichText::new("Epoch-0 RX Seed").color(p.text_muted));
                                ui.monospace(&self.static_info.epoch0_seed);
                                ui.end_row();

                                ui.label(RichText::new("Storage").color(p.text_muted));
                                ui.label(storage_text);
                                ui.end_row();

                                ui.label(RichText::new("Fee Presets").color(p.text_muted));
                                ui.monospace(format!(
                                    "Min {} · Normal {} · Priority {} gr/B",
                                    snap.fee_presets.min,
                                    snap.fee_presets.normal,
                                    snap.fee_presets.priority
                                ));
                                ui.end_row();

                                ui.label(RichText::new("Monetary Policy").color(p.text_muted));
                                scruple_label(
                                    ui,
                                    p,
                                    &format!(
                                        "{} / block forever · 5-min target · {} KB cap · dust {}",
                                        fmt_xsl_sym(BLOCK_REWARD),
                                        MAX_BLOCK_SIZE / 1000,
                                        fmt_xsl_sym(DUST_FLOOR)
                                    ),
                                    FontId::new(13.0, FontFamily::Proportional),
                                    p.text_primary,
                                );
                                ui.end_row();
                            });
                    });
                });
                if let Some(url) = open_url {
                    self.open_explorer_url(&url);
                }

                // 5. ADVANCED / RECOVERY (COLLAPSED BY DEFAULT)
                let pending_meta = {
                    let guard = self.active_wallet.lock().unwrap();
                    guard
                        .as_ref()
                        .map(|aw| (aw.name.clone(), aw.wallet.pending_spent.len()))
                };
                if let Some((wallet_name, lock_count)) = pending_meta {
                    let pending_outgoing = snap
                        .wallet_balance
                        .map(|b| b.pending_outgoing)
                        .unwrap_or(0);
                    let has_pending = lock_count > 0 || pending_outgoing > 0;
                    card(ui, p, |ui| {
                        egui::CollapsingHeader::new(
                            RichText::new("Advanced / Recovery")
                                .font(FontId::new(13.5, font_semibold()))
                                .color(p.text_secondary),
                        )
                        .id_salt("node_advanced_recovery")
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.add_space(6.0);
                            inset_well(ui, p, |ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                ui.label(
                                    RichText::new(
                                        "Escape hatch: only use if a broadcast transaction was dropped from the mempool.",
                                    )
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                                );
                                ui.horizontal(|ui| {
                                    let status_text = if has_pending {
                                        format!(
                                            "{wallet_name}: {lock_count} pending outgoing UTXO lock(s) ({})",
                                            fmt_xsl_sym(pending_outgoing)
                                        )
                                    } else {
                                        format!("{wallet_name}: no pending outgoing UTXO locks.")
                                    };
                                    scruple_label(
                                        ui,
                                        p,
                                        &status_text,
                                        FontId::new(12.0, FontFamily::Proportional),
                                        if has_pending { p.info } else { p.text_muted },
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Backup Seed",
                                            Some(Icon::Key),
                                            None,
                                        )
                                        .on_hover_text("View recovery phrase / seed backup")
                                        .clicked()
                                        {
                                            self.open_backup_seed_dialog();
                                        }
                                        ui.add_enabled_ui(has_pending, |ui| {
                                            if small_pill_button(
                                                ui,
                                                p,
                                                "Clear Pending Locks",
                                                None,
                                                Some(p.warning),
                                            )
                                            .clicked()
                                            {
                                                {
                                                    let mut guard =
                                                        self.active_wallet.lock().unwrap();
                                                    if let Some(aw) = guard.as_mut() {
                                                        aw.wallet.clear_pending_spent();
                                                        let _ = aw.save_locked();
                                                    }
                                                }
                                                self.mark_wallet_dirty();
                                                self.set_ok("Cleared pending outgoing UTXO locks.");
                                            }
                                        });
                                    });
                                });
                            });
                        });
                    });
                }

                ui.add_space(16.0);
            });
    }

    // ------------------------------------------------------------ empty state helper

    fn render_wallet_required_empty(&mut self, ui: &mut Ui, p: &Palette, message: &str) {
        card(ui, p, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                paint_icon(ui.painter(), ic_r, Icon::Wallet, p.text_muted);
                ui.add_space(8.0);
                ui.label(
                    RichText::new("No Wallet Open")
                        .font(FontId::new(16.0, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(4.0);
                ui.label(RichText::new(message).color(p.text_secondary));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    let pad = ((ui.available_width() - 320.0) * 0.5).max(0.0);
                    ui.add_space(pad);
                    let direct = self
                        .explicit_wallet_path
                        .as_ref()
                        .filter(|path| !path.exists())
                        .cloned();
                    if action_button(
                        ui,
                        p,
                        "Create Wallet",
                        Some(Icon::Plus),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_create_dialog(direct.clone());
                    }
                    if action_button(
                        ui,
                        p,
                        "Import 24 Words",
                        Some(Icon::Import),
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_import_dialog(direct);
                    }
                });
                ui.add_space(24.0);
            });
        });
    }
}

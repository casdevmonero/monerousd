// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ A-F224 — THE FOUNDER-FREE VAULT, ON THE NODE: one custodian serves its SEATED vault and, while that vault has a member
//! past a third of its bond (`custody_vaults::heavy_member`), the vault's TWIN (`custody_vaults::twin_index`): the same members
//! without that one. The twin mints, signs and pays by its own two thirds, so a dark founding seat stops nothing the twin holds.
//!
//! THE SHAPE: an ACTING vault. Everything a custodian keeps FOR ONE VAULT (its private openings of that vault's ledgers and their
//! rewind rings, its issuance holds, the block events its lanes take, the lanes' working slots, the files they persist to) is a
//! [`VaultCtx`]. The node holds the seated vault's in its own fields, as it always did, and the twin's in `twin_ctx`.
//! [`Node::enter_vault`] exchanges the twin's in for the length of one call that holds `&mut Node` (exclusive: nothing else reads
//! the node meanwhile) and [`Node::leave_vault`] restores the seated one; `vault_here()` answers the acting vault. So every one of
//! the ~100 single-vault readers (`docs/FOUNDER-FREE-VAULT-DEEP-AUDIT-20261206.md` §4) reads the twin's state, unchanged, while it
//! acts for the twin. Borrowed shape: a context switch (an OS saves one task's registers and loads another's; the code that runs
//! is the same).
//!
//! WHO ENTERS: the runtime, for the twin's lanes (a second set, ticked and messaged inside the twin), and the fold, for an
//! object the twin rides (`acting_as`): the ledger moves for every node exactly as before (the peg ledger is never exchanged);
//! only this custodian's private witness of the twin's ledgers follows it.
//!
//! AFTER A YEAR OF REORGS, RESTARTS AND JOINS: what accumulates — nothing beyond one second set of bounded openings (the same
//! bounds as the seated set's) per custodian of a heavy vault, present only while the vault has a heavy member or the twin
//! still holds moved ledgers; it is dropped when neither holds. What can disagree — the twin's private openings with the
//! twin's chain pairs, exactly as the seated openings can with theirs: the same repair (`opening_share`, run inside the twin)
//! answers. What persists — the twin's openings in their own files beside the seated ones (`-v<vault>` before the extension),
//! loaded the first time the twin is entered after a restart.

use super::{Node, PayoutEvent};

/// Everything a custodian keeps FOR ONE VAULT. Exchanged whole, field by field, by [`Node::exchange_vault_ctx`] — a field added
/// here and not exchanged there is a compile error (the destructuring is exhaustive).
/// O1-FOOTPRINT-REVIEWED: each field has the bound its seated counterpart has in `Node` (one seal per asset, rings of
/// CUSTODY_OPENING_HISTORY_MAX, the lanes' slots bounded by PEG_ATTEST_PENDING_MAX); one more set per custodian of a heavy vault.
#[derive(Default)]
pub struct VaultCtx {
    /// The vault this context is for (never exchanged: it names the context).
    pub(super) vault: u32,
    custodian_opening_seal: Vec<u8>,
    wrapped_opening_seals: std::collections::HashMap<u32, Vec<u8>>,
    custodian_opening_history: std::collections::VecDeque<(crate::spend_frontier::Digest4, crate::spend_frontier::Digest4, Vec<u8>)>,
    wrapped_opening_history: std::collections::BTreeMap<
        u32,
        std::collections::VecDeque<(crate::spend_frontier::Digest4, crate::spend_frontier::Digest4, Vec<u8>)>,
    >,
    reserve_solvency_hold: bool,
    xmr_reserve_solvency_hold: bool,
    coin_reserve_solvency_holds: std::collections::BTreeMap<u32, bool>,
    payout_events: std::collections::VecDeque<PayoutEvent>,
    peg_attest_pending: std::collections::BTreeMap<[u8; 32], crate::peg_attest::PendingProposal>,
    peg_in_published: std::collections::BTreeMap<[u8; 32], crate::peg_attest::PegInDelta>,
    deposit_sweeps: std::collections::VecDeque<(String, crate::peg_attest::LegSlot)>,
    peg_out_published: std::collections::BTreeMap<[u8; 32], (u128, u128, crate::spend_frontier::Digest4)>,
    peg_out_attest_pending: std::collections::BTreeMap<[u8; 32], crate::peg_attest::PendingOutProposal>,
    peg_requests: std::collections::BTreeMap<[u8; 32], crate::peg_attest::PegRequestSlot>,
    wrapped_published: std::collections::BTreeMap<[u8; 32], (u32, crate::peg_attest::PegInDelta)>,
    custody_opening_path: Option<std::path::PathBuf>,
    wrapped_opening_path: Option<std::path::PathBuf>,
}

impl VaultCtx {
    /// A vault's context as a custodian holds it before anything moved: the genesis openings a fresh node boots with (the
    /// same values as `Node`'s constructor). A twin's ledgers stand on THEIR genesis pairs until the twin's first peg, and
    /// `opening_seal_for_asset` reads those from this seed (a stored genesis seal is read as the vault ledger's own).
    #[must_use]
    pub(super) fn genesis(vault: u32) -> Self {
        VaultCtx {
            vault,
            custodian_opening_seal: super::seal_opening(0, crate::peg::GENESIS_PEG_RESERVE_BLIND, 0, crate::peg::GENESIS_PEG_MINTED_BLIND),
            wrapped_opening_seals: std::collections::HashMap::from([(
                crate::peg::XMR_PEG_ASSET_ID,
                super::genesis_opening_seal(crate::peg::XMR_PEG_ASSET_ID),
            )]),
            ..VaultCtx::default()
        }
    }
}

/// What [`Node::enter_vault`] did, handed back to [`Node::leave_vault`] so only an exchange is undone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultEntry {
    /// The twin's context was exchanged in; `leave_vault` restores the seated one.
    Entered,
    /// The node already acts for that vault (its seated vault, or a nested entry): nothing to undo.
    Already,
    /// This node does not serve that vault (not a member, not live, or another vault is acting): nothing ran as it.
    Refused,
}

/// The file a twin's openings persist to: the seated file's name with `-v<vault>` before its extension
/// (`custody-opening-28800.bin` → `custody-opening-28800-v4194304.bin`), so every sibling (`.wrapped.bin`, `.history.bin`, …)
/// follows by `with_extension` exactly as the seated file's do.
#[must_use]
pub fn vault_file(seated: &std::path::Path, vault: u32) -> std::path::PathBuf {
    let stem = seated.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = seated.extension().map(|e| e.to_string_lossy().into_owned());
    let name = match ext {
        Some(e) => format!("{stem}-v{vault}.{e}"),
        None => format!("{stem}-v{vault}"),
    };
    seated.with_file_name(name)
}

impl Node {
    /// ⭐ SAFE AT SCALE — THE INDEX OF THE CUSTODY VAULT THIS NODE'S SEAT SITS IN: 0 on every one-vault chain (sixteen custodians
    /// or fewer) and off a custody seat. What `vault_here` answered before A-F224; `vault_here` now answers the ACTING vault.
    /// CACHE-ONLY: read from the chain-derived validator set. cons: one sort of the bonded custodians per call.
    pub fn seated_vault(&self) -> u32 {
        let Some(me) = self.custodian_id() else { return 0 };
        self.validators
            .custody_vaults()
            .iter()
            .position(|v| v.binary_search(&me).is_ok())
            .and_then(|i| u32::try_from(i).ok())
            .unwrap_or(0)
    }

    /// ⭐ A-F224 — THE TWIN THIS CUSTODIAN SERVES beside its seated vault: the seated vault's twin when this custodian is one of
    /// its members (it is not the heavy one) and the twin is LIVE (the seated vault has a heavy member) or still holds ledgers
    /// that moved (a twin folding back is served until its merge applies). `None` otherwise — on every chain whose vaults have no
    /// heavy member, every node answers `None` and nothing below runs.
    /// CACHE-ONLY: read from the chain-derived validator set and the peg ledger's public pairs.
    pub fn twin_here(&self) -> Option<u32> {
        let me = self.custodian_id()?;
        let twin = crate::custody_vaults::twin_index(self.seated_vault())?;
        let members = self.validators.custody_vault_at(twin)?;
        members.binary_search(&me).ok()?;
        (self.validators.custody_twin_live(twin) || self.peg.vault_ledgers_moved(twin)).then_some(twin)
    }

    /// Every vault this node acts for: its seated vault, then its twin when it serves one.
    pub fn vaults_here(&self) -> Vec<u32> {
        let mut v = vec![self.seated_vault()];
        v.extend(self.twin_here());
        v
    }

    /// The vault this node acts for right now when it is not its seated one.
    pub fn acting_vault(&self) -> Option<u32> {
        self.acting_vault
    }

    /// Does vault `vault` pay cash-outs owed in Monero? A seated vault: yes. A founder-free twin: no — it holds no Monero key
    /// (one wallet-rpc keeps one wallet open; open feature `bridge:xmr-twin-custody`), so its members neither propose nor sign
    /// one, deposits in Monero are never routed to it (`deposit_vault_for_kind`), and its parent's quorum pays them.
    #[must_use]
    pub fn vault_pays_monero(&self, vault: u32) -> bool {
        crate::custody_vaults::twin_parent(vault).is_none()
    }

    /// The seated vault's openings file, wherever it sits now (in the node's fields, or held in `twin_ctx` while the twin
    /// acts): what the files that are NOT per vault (the stakers' pool opening, the epoch shares) are written beside.
    pub(super) fn seated_opening_path(&self) -> Option<&std::path::PathBuf> {
        if self.acting_vault.is_some() {
            self.twin_ctx.as_ref().and_then(|c| c.custody_opening_path.as_ref())
        } else {
            self.custody_opening_path.as_ref()
        }
    }

    /// Exchange every per-vault field of the node with `ctx`'s. Exhaustive destructuring: a field added to [`VaultCtx`] and
    /// not exchanged here does not compile.
    fn exchange_vault_ctx(&mut self, ctx: &mut VaultCtx) {
        let VaultCtx {
            vault: _,
            custodian_opening_seal,
            wrapped_opening_seals,
            custodian_opening_history,
            wrapped_opening_history,
            reserve_solvency_hold,
            xmr_reserve_solvency_hold,
            coin_reserve_solvency_holds,
            payout_events,
            peg_attest_pending,
            peg_in_published,
            deposit_sweeps,
            peg_out_published,
            peg_out_attest_pending,
            peg_requests,
            wrapped_published,
            custody_opening_path,
            wrapped_opening_path,
        } = ctx;
        std::mem::swap(&mut self.custodian_opening_seal, custodian_opening_seal);
        std::mem::swap(&mut self.wrapped_opening_seals, wrapped_opening_seals);
        std::mem::swap(&mut self.custodian_opening_history, custodian_opening_history);
        std::mem::swap(&mut self.wrapped_opening_history, wrapped_opening_history);
        std::mem::swap(&mut self.reserve_solvency_hold, reserve_solvency_hold);
        std::mem::swap(&mut self.xmr_reserve_solvency_hold, xmr_reserve_solvency_hold);
        std::mem::swap(&mut self.coin_reserve_solvency_holds, coin_reserve_solvency_holds);
        std::mem::swap(&mut self.payout_events, payout_events);
        std::mem::swap(&mut self.peg_attest_pending, peg_attest_pending);
        std::mem::swap(&mut self.peg_in_published, peg_in_published);
        std::mem::swap(&mut self.deposit_sweeps, deposit_sweeps);
        std::mem::swap(&mut self.peg_out_published, peg_out_published);
        std::mem::swap(&mut self.peg_out_attest_pending, peg_out_attest_pending);
        std::mem::swap(&mut self.peg_requests, peg_requests);
        std::mem::swap(&mut self.wrapped_published, wrapped_published);
        std::mem::swap(&mut self.custody_opening_path, custody_opening_path);
        std::mem::swap(&mut self.wrapped_opening_path, wrapped_opening_path);
    }

    /// The twin's context, made the first time the twin is served: its genesis seed, then whatever a previous run of this
    /// process left in the twin's own files (loaded by the one loader, `enable_custody_opening_persist`, inside the twin).
    /// A context kept for another vault (the seated vault moved) is dropped and made again. No file of the seated vault is read
    /// or written here.
    fn ensure_twin_ctx(&mut self, twin: u32) {
        if self.twin_ctx.as_ref().is_some_and(|c| c.vault == twin) {
            return;
        }
        let path = self.custody_opening_path.as_ref().map(|p| vault_file(p, twin));
        let mut ctx = VaultCtx::genesis(twin);
        self.exchange_vault_ctx(&mut ctx); // the twin's seed is in; the seated context waits in `ctx`
        self.twin_ctx = Some(Box::new(ctx));
        self.acting_vault = Some(twin);
        if let Some(p) = path {
            let _ = self.enable_custody_opening_persist(p);
        }
        if let Some(mut seated) = self.twin_ctx.take() {
            self.exchange_vault_ctx(&mut seated); // the seated context is back; `seated` now holds the twin's
            seated.vault = twin;
            self.twin_ctx = Some(seated);
        }
        self.acting_vault = None;
    }

    /// ⭐ A-F224 — ACT FOR `vault` until [`Self::leave_vault`]: its context is exchanged in and `vault_here()` answers it. Only the
    /// twin this node serves ([`Self::twin_here`]) is exchanged; the seated vault needs nothing; any other vault, or a second
    /// vault while one acts, is [`VaultEntry::Refused`] (nothing runs as it). Every `enter_vault` is followed by its
    /// `leave_vault` in the same straight-line code (no return between them); [`Self::with_vault`] is the closure form.
    pub fn enter_vault(&mut self, vault: u32) -> VaultEntry {
        if self.acting_vault == Some(vault) {
            return VaultEntry::Already;
        }
        if self.acting_vault.is_some() {
            return VaultEntry::Refused;
        }
        if vault == self.seated_vault() {
            return VaultEntry::Already;
        }
        if self.twin_here() != Some(vault) {
            return VaultEntry::Refused;
        }
        self.ensure_twin_ctx(vault);
        let Some(mut ctx) = self.twin_ctx.take() else { return VaultEntry::Refused };
        self.exchange_vault_ctx(&mut ctx);
        self.twin_ctx = Some(ctx); // holds the SEATED context while the twin acts
        self.acting_vault = Some(vault);
        VaultEntry::Entered
    }

    /// Undo what [`Self::enter_vault`] did: the seated context comes back when the twin's was exchanged in.
    pub fn leave_vault(&mut self, entry: VaultEntry) {
        if entry != VaultEntry::Entered {
            return;
        }
        if let Some(mut ctx) = self.twin_ctx.take() {
            self.exchange_vault_ctx(&mut ctx);
            self.twin_ctx = Some(ctx);
        }
        self.acting_vault = None;
    }

    /// Run `f` acting for `vault`; `None` when this node does not serve it (nothing ran).
    pub fn with_vault<R>(&mut self, vault: u32, f: impl FnOnce(&mut Self) -> R) -> Option<R> {
        let entry = self.enter_vault(vault);
        if entry == VaultEntry::Refused {
            return None;
        }
        let r = f(self);
        self.leave_vault(entry);
        Some(r)
    }

    /// ⭐ A-F224 — APPLY-TIME: run `f` (one object's apply at the fold) as vault `vault` when this node serves it as its twin, and
    /// as the seated vault otherwise. Every node applies every object (`f` always runs); only which of this custodian's private
    /// contexts follows the object changes, and only on a member of a live twin.
    pub fn acting_as<R>(&mut self, vault: u32, f: impl FnOnce(&mut Self) -> R) -> R {
        let entry = if self.acting_vault.is_none() && self.twin_here() == Some(vault) { self.enter_vault(vault) } else { VaultEntry::Already };
        let r = f(self);
        self.leave_vault(entry);
        r
    }

    /// ⭐ A-F224 — FOLD-BACK: THIS custodian's own opening of twin `from`'s ledger of `asset`, read from the twin's context while
    /// the seated vault acts — what a custodian of both a twin and its parent brings to the twin's merge into the parent, in
    /// place of the copy a vault mate otherwise hands it (`opening_share`, kind MERGE). Only while it opens `chain`, the pair
    /// this node's chain holds for that ledger: nothing is taken on trust, and the merged opening is used only while it opens
    /// the object's post (`apply_vault_merge`). `None` for any vault but the twin this context holds, or while a twin acts.
    #[allow(clippy::type_complexity)]
    pub(super) fn twin_own_opening(
        &self,
        from: u32,
        asset: u32,
        chain: (crate::spend_frontier::Digest4, crate::spend_frontier::Digest4),
    ) -> Option<(u128, crate::spend_frontier::Digest4, u128, crate::spend_frontier::Digest4)> {
        if self.acting_vault.is_some() || crate::custody_vaults::twin_parent(from).is_none() {
            return None;
        }
        let c = self.twin_ctx.as_ref().filter(|c| c.vault == from)?;
        let asset = crate::peg::ledger_asset(asset);
        let seal = if asset == crate::peg::NATIVE_PEG_ASSET_ID { Some(&c.custodian_opening_seal) } else { c.wrapped_opening_seals.get(&asset) }?;
        (seal.len() == super::OPENING_SEAL_BYTES && Self::opening_commits(seal) == chain).then(|| super::unseal_opening(seal))
    }

    /// Drop the twin's context once this node no longer serves it (its twin folded back, or this node left it). Its files stay
    /// on disk beside the seated ones (a private witness, never chain state); nothing reads them unless the twin is served again.
    pub fn retire_twin_ctx_if_gone(&mut self) {
        if self.acting_vault.is_none() && self.twin_ctx.is_some() && self.twin_here().is_none() {
            self.twin_ctx = None;
        }
    }
}

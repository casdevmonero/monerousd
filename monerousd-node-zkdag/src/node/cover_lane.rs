// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐⭐ BRIDGE-COVER COVER-SYSTEM — THE COVER LANE AT THE NODE (docs/BRIDGE-COVER-DEEP-AUDIT-20261202.md): which custodian proves its
//! vault's cover in the open payout quarter, and from what. The door is the ledger's (`PegLedger::check_vault_cover`); the
//! judgement of the quarter is the fold's (`PegLedger::cover_roll`, beside the miner quarter's roll).
//!
//! WHO: a custodian of a vault that stands behind USDm (`PegLedger::vaults_holding`) and is not yet marked covered in the open
//! quarter. ONE member proves first — the member at `period mod members` of its vault's sorted members, so the duty rotates
//! quarter by quarter and costs one proof a vault a quarter; once half the quarter has passed on the chain's clock, EVERY member
//! of a still-unmarked vault proves, so a dark elected member never leaves the quarter short (the door's mark refuses the
//! second cover as a `Replay`, so the extra proofs cost bytes, never a wrong verdict). A twin (A-F224) proves as its own vault
//! (`as_twin`), since `vault_here` answers the twin there.
//! FROM WHAT: this custodian's fresh openings of its vault's two bridge ledgers (the same openings every deposit is proven
//! from) and its vault's forfeit, priced by the ledger at the moment of proving. A custodian whose opening is stale proves
//! nothing (`fresh_bridge_openings`), and the half-quarter rule lets a mate prove instead.
//! SAFE AT SCALE: one proof job a custodian at a time; one object a vault a quarter on the honest path; nothing per deposit,
//! per user or per height. MOVES: every wait here ends — the half-quarter rule ends the elected member's sole duty, and the
//! roll ends the quarter whether or not anyone proved (a short quarter is a public word, never a stall).
//! AI RESISTANT: (a) — the cover is a proof the door checks against the pairs and the price every node holds; this lane only
//! decides who spends the time to make it.

use super::*;
use crate::peg::PegLedger;
use crate::vault_cover_tx::VaultCover;

/// ⭐⭐ WHAT A COVER IS PROVEN FROM (`Node::cover_due`): gathered under the node lock, proven on a worker thread.
/// O1-FOOTPRINT-REVIEWED: one copy of the peg ledger (constant size) and two openings, alive for one proving job.
pub struct CoverProveInputs {
    peg: PegLedger,
    pub vault: u32,
    pub period: u64,
    forfeit: u128,
    openings: crate::peg::CoverOpenings,
}

impl CoverProveInputs {
    /// The cover with its ride: the two proofs (`PegLedger::prove_vault_ride`, seconds each — why this runs off the lock).
    /// `None` when the vault stands past its authority at the price now, or while SAT is unpriced: the quarter is then short,
    /// which is the truth the chain should hold.
    #[must_use]
    pub fn prove(self) -> Option<VaultCover> {
        let ride = self.peg.prove_vault_ride(self.vault, self.forfeit, &self.openings)?;
        Some(VaultCover { period: self.period, ride })
    }

    /// Why [`Self::prove`] would form no cover now (`PegLedger::vault_ride_blocker`, the rule it reads first), as a fixed sentence
    /// with no amount; `None` when only the proof itself is left. Read under the lock before a job is spent on it.
    #[must_use]
    pub fn blocker(&self) -> Option<&'static str> {
        self.peg.vault_ride_blocker(self.vault, self.forfeit, &self.openings)
    }
}

impl Node {
    /// Has half the open payout quarter passed on the chain's clock (the selected tip's chain tick)? `false` before the first
    /// quarter opened. CACHE-ONLY: a function of the chain's own clock and parameters.
    #[must_use]
    pub fn cover_half_quarter_past(&self) -> bool {
        let Some(open) = self.peg.cover_period_open() else { return false };
        let Some(tip) = self.selected_tip() else { return false };
        let q = self.params().miner_quarter_keys.max(1);
        let tick = self.chain_tick_at(&tip);
        // past the open quarter altogether (its roll is the next fold step's) counts as past half
        tick / q > open || tick % q >= q / 2
    }

    /// ⭐⭐ IS A COVER DUE FROM THIS CUSTODIAN NOW, and what it is proven from. `None` off a custody seat, before the first
    /// quarter, for a vault that stands behind nothing or is already marked, for a member that is not this quarter's prover
    /// while half the quarter has not passed, and for stale openings.
    /// CACHE-ONLY: read from the chain-derived set and ledger and this custodian's own openings; the door holds what matters.
    #[must_use]
    pub fn cover_due(&self) -> Option<CoverProveInputs> {
        use crate::psm::BondQuorum;
        let me = self.custodian_id()?;
        let period = self.peg.cover_period_open()?;
        let vault = self.vault_here();
        if self.peg.vault_covered(vault).is_some() || !self.peg.vaults_holding().contains(&vault) {
            return None;
        }
        let members = self.my_custody_vault()?;
        let n = u64::try_from(members.len()).ok().filter(|n| *n > 0)?;
        let elected = members.get(usize::try_from(period % n).ok()?) == Some(&me);
        if !elected && !self.cover_half_quarter_past() {
            return None;
        }
        let (_, forfeit) = self.validators.vault(vault)?;
        let openings = self.fresh_bridge_openings()?;
        Some(CoverProveInputs { peg: self.peg.clone(), vault, period, forfeit, openings })
    }

    /// ⭐⭐ Would the cover door take `c` on this node's chain now (`PegLedger::check_vault_cover`)? Read before a proven cover is
    /// framed, so a quarter that rolled or a vault a mate already covered while the proof ran frames nothing.
    /// CACHE-ONLY: the door's own verdict, mutating nothing.
    #[must_use]
    pub fn cover_door_takes(&self, c: &VaultCover) -> crate::peg::PegOutcome {
        self.peg.check_vault_cover(&c.ride, c.period, &self.validators)
    }

    /// ⭐⭐ APPLY A VAULT COVER the block carries (`vault_cover_tx::apply_chain_vault_cover`): the ledger door decides it and marks
    /// the vault covered for the open quarter. Nothing of this custodian's own moves (no opening changes: no pair moved).
    /// CHAIN-OBJECT: the `Class::VaultCover` object the block carries.
    pub fn apply_vault_cover(&mut self, c: &VaultCover) -> crate::peg::PegOutcome {
        self.peg.vault_cover(&c.ride, c.period, &self.validators)
    }

    /// ⭐⭐ Publish a cover this node proved (its lane is empty: the class retires no id; the door's mark refuses a second).
    /// CHAIN-PUBLISH-REVIEWED: frames the `Class::VaultCover` object and admits it through the pool like every publication; every
    /// node, this one included, applies it only from a block (`vault_cover_tx::apply_chain_vault_cover`).
    pub fn publish_vault_cover(&mut self, c: &VaultCover) -> Result<Hash32, MempoolError> {
        let tx = c.as_pq_tx(self.mempool.required_stamp_bits());
        self.pool_own_publication(tx)
    }
}

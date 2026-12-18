// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//
//! ⭐ THE FOUNDER-FREE VAULT, AS A MODEL (A-F224; docs/ONE-BOND-LAUNCH-DEEP-AUDIT-20261206.md §4) — written BEFORE the node code.
//!
//! THE HOLE. Every value-weighted custody key (Bitcoin's k-of-n slots, the Ether contract, the SOL and ZEC FROST keys) signs on two
//! thirds of its vault's BOND. A member past a third of that bond is in every signing set, so while it is dark nothing under the key
//! moves: on a one-bond launch that member is the founding seat, until the other seats carry two thirds (user 2026-12-06: "the origin
//! node or orginating bond going down or beig unseated should have zero effect on the chains functionality when we have other nodes
//! … As long as all of the bridge protections are still there").
//!
//! THE RULE MODELLED. While member 0 carries more than a third, the vault holds coins under TWO keys: its own (`full`, every member)
//! and the key of the same vault WITHOUT member 0 (`free`), whose holdings are bounded by ITS OWN members' cover (the real
//! `custody_vaults::cover`, included by path). A deposit goes to either by the public covers; a rebalance moves `free`'s overflow to
//! `full` (signed by `free`'s own members) and, while `full` can be signed, fills `free` to its bound. A withdrawal is paid from
//! `free` first. When the others carry two thirds, `full` no longer needs member 0 and `free` folds back into it.
//!
//! THE INVARIANTS (checked after every event of every sequence):
//!   H1  CONSERVATION: full + free + paid == deposited; nothing is made or lost by routing, a rebalance or a fold-back.
//!   H2  SAFETY, THE BRIDGE PROTECTION KEPT: after a rebalance `free` holds no more than its own members' cover — any set that can
//!       sign it without member 0 forfeits at least four thirds of what it holds (`forfeit · 3 ≥ free · 4`). No weight is capped:
//!       member 0 keeps its full weight in `full` (A-F111's refusal stands).
//!   H3  RESILIENCE: after a rebalance with `full` signable, `free` is full to its bound (or holds everything) — so when member 0
//!       goes dark, what it can hold is only what the others' bonds could never cover.
//!   H4  LIVENESS: after a payout round, a withdrawal is still owed only while `free` is empty AND `full` needs the dark member.
//!   H5  GROWTH TO ZERO: once the others carry two thirds of the bond, a dark member 0 holds nothing — every owed withdrawal is paid.
//!   H6  DAY ONE: with member 0 alone, `free` holds nothing (nobody else has bonded anything to cover it) — honest, never hidden.
//!
//! TWO-PARTY-REVIEWED: a model of the custody RULES has no endpoint — one `Vault` value, as `keys.rs`'s one `Chain`. The two
//! parties (the custodians that sign under each key and the peer node that applies the payout) are proven by the real-node check
//! `churn-dead` with the founding seat as the dark custodian (3 nodes, a real Bitcoin Core), never here.

use crate::custody_vaults::{cover, forfeit, heavy_member, twin_members};

/// One vault: member 0 is the member that may be heavy (on a launch, the founding seat); the rest are everyone else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vault {
    pub bonds: Vec<u128>,
    /// member 0 is dark (stopped, unreachable): it signs nothing
    pub dark: bool,
    /// held under the vault's own key (every member)
    pub full: u128,
    /// held under the key of the vault without member 0
    pub free: u128,
    pub deposited: u128,
    pub paid: u128,
    /// withdrawals burned on the chain and not yet paid on the foreign chain
    pub owed: u128,
}

impl Vault {
    pub fn with(bonds: &[u128]) -> Self {
        Self { bonds: bonds.to_vec(), ..Self::default() }
    }

    fn total(&self) -> u128 {
        self.bonds.iter().sum()
    }

    fn others(&self) -> &[u128] {
        &self.bonds[1..]
    }

    /// Member 0 carries more than a third of the vault's bond: every two-thirds signing set includes it (alone, it is the
    /// vault). Past one member this is the node's own rule (`custody_vaults::heavy_member`, compiled here by path), checked.
    pub fn heavy(&self) -> bool {
        let needed = self.bonds[0] * 3 > self.total();
        if self.bonds.len() > 1 {
            assert_eq!(heavy_member(&self.bonds) == Some(0), needed, "the node's heavy rule disagrees with the model's: {self:?}");
        }
        needed
    }

    /// The founder-free vault's bound: its own members' cover (0 when it has no member — day one), the twin named by the
    /// node's own rule (`custody_vaults::twin_members`).
    pub fn free_bound(&self) -> u128 {
        if !self.heavy() || self.bonds.len() < 2 {
            return 0;
        }
        let ids: Vec<usize> = (0..self.bonds.len()).collect();
        let (_, twin) = twin_members(&ids, &self.bonds).expect("a heavy vault of two or more has a twin");
        assert_eq!(twin, self.others(), "the node's twin is not the vault without member 0: {self:?}");
        cover(&twin)
    }

    /// `full` can be signed now: member 0 is online, or the others alone carry two thirds.
    pub fn full_signable(&self) -> bool {
        !self.dark || !self.heavy()
    }

    /// A new member bonds `w` (node: `bond_tx`; it joins the vault as the most junior).
    pub fn bond(&mut self, w: u128) {
        self.bonds.push(w);
        self.fold_back();
    }

    /// The most junior other member leaves (node: `unbond_tx`): its weight goes now; R4 keeps it signing the key that names it
    /// until that key is swept, so `free`'s coins stay signable and the next rebalance re-keys them.
    /// ⛔ THE LAST MEMBER OF THE FOUNDER-FREE VAULT LEAVES ONLY AFTER ITS MERGE (node: `custody_exit_held`, node.rs:14057 — a
    /// vault at half strength with its ledgers moved merges into its target first; the founder-free vault's target is its own full
    /// vault). FOUND by this model's first run (H6, 2026-12-06): the last other member left while `free` held 1,000 and member 0
    /// stood alone beside coins no bonded member could sign. The merge needs only `free`'s own signers (a payment INTO `full`'s
    /// address needs no signature of `full`), so it runs with member 0 dark too.
    pub fn leave_junior(&mut self) {
        if self.bonds.len() > 1 {
            if self.bonds.len() == 2 && self.free > 0 {
                self.full += self.free;
                self.free = 0;
            }
            self.bonds.pop();
        }
    }

    /// A deposit routed by the PUBLIC covers (node: `deposit_vault_for` reads no balance): the model takes both outcomes.
    pub fn deposit(&mut self, v: u128, to_free: bool) {
        self.deposited += v;
        if to_free && self.heavy() && self.free_bound() > 0 {
            self.free += v;
        } else {
            self.full += v;
        }
    }

    /// A burn the chain applied: owed until a payout confirms. Never more than custody holds (a burn needs minted USDm).
    pub fn withdraw(&mut self, v: u128) {
        if self.owed + v <= self.full + self.free {
            self.owed += v;
        }
    }

    /// When member 0 is no longer heavy, `free` is no longer needed: its members (online) sweep it into `full`.
    fn fold_back(&mut self) {
        if !self.heavy() && self.free > 0 {
            self.full += self.free;
            self.free = 0;
        }
    }

    /// The rebalance (node: `VaultRebalance`, eighths of a ledger): `free`'s overflow to `full`, signed by `free`'s own members;
    /// then, while `full` is signable, `full` fills `free` to its bound.
    pub fn rebalance(&mut self) {
        self.fold_back();
        let bound = self.free_bound();
        if self.free > bound {
            let over = self.free - bound;
            self.free -= over;
            self.full += over;
        }
        if self.full_signable() && self.heavy() && self.free < bound {
            let mv = (bound - self.free).min(self.full);
            self.full -= mv;
            self.free += mv;
        }
    }

    /// A payout round: `free` pays first (its signers are online); `full` pays the rest when it can be signed.
    pub fn pay(&mut self) {
        let a = self.owed.min(self.free);
        self.free -= a;
        self.owed -= a;
        self.paid += a;
        if self.full_signable() {
            let b = self.owed.min(self.full);
            self.full -= b;
            self.owed -= b;
            self.paid += b;
        }
    }

    /// H1, H5 and H6: every event keeps these.
    pub fn check(&self) {
        assert_eq!(self.full + self.free + self.paid, self.deposited, "H1: a coin was made or lost: {self:?}");
        assert!(self.owed <= self.full + self.free, "a burn is owed past what custody holds: {self:?}");
        if !self.heavy() {
            assert_eq!(self.free, 0, "H5: member 0 is not heavy, yet coins sit under the founder-free key: {self:?}");
        }
        if self.bonds.len() == 1 {
            assert_eq!(self.free, 0, "H6: with member 0 alone, the founder-free vault holds coins no bond covers: {self:?}");
        }
    }

    /// H2 and H3: what a rebalance must leave.
    pub fn check_after_rebalance(&self) {
        self.check();
        assert!(forfeit(self.others()) * 3 >= self.free * 4 || self.free == 0, "H2: the founder-free vault holds more than its signers forfeit: {self:?}");
        assert!(self.free <= self.free_bound(), "H2: the founder-free vault stands past its bound: {self:?}");
        if self.full_signable() && self.heavy() {
            assert!(self.free == self.free_bound() || self.full == 0, "H3: the founder-free vault was left short while it could be filled: {self:?}");
        }
    }

    /// H4 and H5: what a payout round must leave.
    pub fn check_after_pay(&self) {
        self.check();
        if self.owed > 0 {
            assert!(self.free == 0 && !self.full_signable(), "H4: a withdrawal stayed owed though it could be paid: {self:?}");
            assert!(self.heavy() && self.dark, "H5: a withdrawal is held though no dark member is in every signing set: {self:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug)]
    enum Ev {
        Bond(u128),
        Leave,
        Deposit(u128, bool),
        Withdraw(u128),
        Dark,
        Back,
        Rebalance,
        Pay,
    }

    fn step(v: &mut Vault, ev: Ev) {
        match ev {
            Ev::Bond(w) => v.bond(w),
            Ev::Leave => v.leave_junior(),
            Ev::Deposit(a, f) => v.deposit(a, f),
            Ev::Withdraw(a) => v.withdraw(a),
            Ev::Dark => v.dark = true,
            Ev::Back => v.dark = false,
            Ev::Rebalance => {
                v.rebalance();
                v.check_after_rebalance();
            }
            Ev::Pay => {
                v.pay();
                v.check_after_pay();
            }
        }
        v.check();
    }

    // the founding bond on a launch is 100,000 SAT; the model's units are SAT
    const FOUNDER: u128 = 100_000;
    const ALPHABET: [Ev; 12] = [
        Ev::Bond(3),
        Ev::Bond(60_000),
        Ev::Leave,
        Ev::Deposit(1_000, true),
        Ev::Deposit(1_000, false),
        Ev::Deposit(40_000, true),
        Ev::Withdraw(500),
        Ev::Withdraw(30_000),
        Ev::Dark,
        Ev::Back,
        Ev::Rebalance,
        Ev::Pay,
    ];

    fn every_sequence(base: &Vault, len: usize, n: &mut u64) {
        let mut idx = vec![0usize; len];
        loop {
            let mut v = base.clone();
            for i in &idx {
                step(&mut v, ALPHABET[*i]);
            }
            *n += 1;
            let mut k = 0;
            while k < len {
                idx[k] += 1;
                if idx[k] < ALPHABET.len() {
                    break;
                }
                idx[k] = 0;
                k += 1;
            }
            if k == len {
                break;
            }
        }
    }

    /// ⭐ EVERY SEQUENCE of six events from five starting vaults — the founder alone (day one), the founder with one cheap seat,
    /// with a seat of 40 % of the bond, with others just short of two thirds, and three equal seats: 12^6 = 2,985,984 each, H1–H6
    /// after every event.
    #[test]
    fn heavy_every_sequence_of_six_events_keeps_the_founder_free_vault_safe_and_live() {
        let mut n = 0u64;
        for start in [vec![FOUNDER], vec![FOUNDER, 3], vec![FOUNDER, 66_667], vec![FOUNDER, 100_000, 99_000], vec![5_000, 5_000, 5_000]] {
            let base = Vault::with(&start);
            base.check();
            every_sequence(&base, 6, &mut n);
        }
        eprintln!("[model/heavy] {n} sequences of six events, H1-H6 held after every event");
        assert_eq!(n, 5 * 12u64.pow(6));
    }

    /// The user's case, step by step: one founding bond, the bridge live, custody growing, the founder going dark.
    #[test]
    fn heavy_a_dark_founder_holds_only_what_the_others_cannot_cover_and_nothing_once_they_carry_two_thirds() {
        let mut v = Vault::with(&[FOUNDER]);
        v.deposit(50_000, true);
        v.rebalance();
        v.check_after_rebalance();
        assert_eq!((v.full, v.free), (50_000, 0), "day one: everything under the founder's key, nothing else covers it");
        v.bond(60_000); // a second seat: 60,000 of 160,000 — the founder still carries more than a third
        v.rebalance();
        v.check_after_rebalance();
        let bound = cover(&[60_000]);
        assert!(bound > 0 && v.free == bound.min(50_000), "the founder-free vault fills to its own cover: {v:?}");
        v.dark = true;
        v.withdraw(v.free);
        v.pay();
        v.check_after_pay();
        assert_eq!(v.owed, 0, "with the founder dark, a withdrawal the others cover is paid at once: {v:?}");
        v.bond(150_000); // the others now carry 210,000 of 310,000 — two thirds
        v.rebalance();
        v.check_after_rebalance();
        assert!(!v.heavy() && v.free == 0, "past two thirds the founder-free vault folds back: {v:?}");
        v.withdraw(v.full);
        v.pay();
        v.check_after_pay();
        assert_eq!(v.owed, 0, "past two thirds a dark founder holds nothing: {v:?}");
    }

    /// H2's negative control: a founder-free vault holding past its own members' cover is RED — the check can fail.
    #[test]
    #[should_panic(expected = "H2")]
    fn heavy_negative_control_a_founder_free_vault_past_its_cover_is_red() {
        let mut v = Vault::with(&[FOUNDER, 3]);
        v.deposit(40_000, false);
        v.free = 40_000;
        v.full = 0;
        v.check_after_rebalance();
    }
}

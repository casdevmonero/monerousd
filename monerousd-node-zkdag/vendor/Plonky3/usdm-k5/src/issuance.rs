// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5d — coverage is consensus: issuance roots, the bind tag and the issuance window (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md
//! §K5 v2 item 6, and R3 / R9 below it).
//!
//! * **What a note carries:** its `com = P(k_N, r)`, `hbs = compress(H(b'_a), H(b'_b))` — the one-time key(s) the committee
//!   encrypted its key to (R9; the same key twice for an ordinary note, both parties' for a vault: R6) — and a public bind tag
//!   `bt = compress(com, BIND_DOMAIN)` on every output (every post-upgrade note is committee-keyed, so `bt` is on all alike).
//! * **What the chain checks when an output is made ([`Window::admit`]):** the key was issued within `D_use` epochs of the block
//!   (else `Stale`: Zcash ZIP-203's expiry — the payer's inputs stay unspent and its wallet asks again); `compress(com, hbs)` is a
//!   leaf of the issuing committee's root, under that epoch's root of every committee's root (else `BadPath` — this is where a key
//!   the payer asked for ITSELF fails, R9: its `hbs` names the payer's key, not the one the committee recorded for this payment);
//!   and `bt` was not seen inside the window (else `BindReused`, R3: one `com`, one note). A refusal changes NOTHING (all checks,
//!   then the insert): an atomic step. In the spend proof the leaf, the paths and `com` stay private; the node reads `bt` and the
//!   issuing epoch only, and the committee's identity stays hidden inside the epoch root.
//! * **What the payee checks ([`payee_accepts`]):** `hbs` holds the hash of the one-time key it derives from its own address and the
//!   `δ, e'` draw its payload carries — a payer holds either a key it can read (bound to its own `b'`, refused here) or the payee's
//!   (unreadable), never both.
//! * **State after a year:** the window keeps `D_use` epoch roots and the bind tags of `D_use` epochs of outputs, then forgets them
//!   ([`Window::advance`]): constant in height (a named bound: outputs an epoch × `D_use`); nothing accumulates.
//! * **What protects it (AI resistance):** (a) a proof every node checks (the spend proof's membership statement) and (b) a set the
//!   node keeps (the window's bind tags). The roots themselves are certified committee objects (K5d's other half, not here).
//! * The hash is a parameter ([`Compress`]): the chain supplies its own Poseidon2 compression (usdm-decider), so there is ONE hash
//!   and no second copy of its constants here; the pins use a SHAKE stand-in, which proves the rules, not the hash.

use crate::mlwe::one_time_key;
use crate::ring::{Mat, Vect, K, N};
use std::collections::{BTreeMap, BTreeSet};
use crate::xof::Shake;

/// The chain's digest: 8 KoalaBear lanes.
pub type Digest = [u64; 8];

/// A 2-to-1 compression (the chain's Poseidon2 compression in production).
pub trait Compress {
    fn compress(l: &Digest, r: &Digest) -> Digest;
}

/// The domain the bind tag is compressed under ("K5bd", version 1); every lane below KoalaBear's modulus.
pub const BIND_DOMAIN: Digest = [0x4b35_6264, 1, 0, 0, 0, 0, 0, 0];
/// The leaf a committee's tree pads with (never a real leaf: lane 0 is above every SHAKE-lane value's 30 bits).
pub const EMPTY_LEAF: Digest = [0x7f00_0000, 0, 0, 0, 0, 0, 0, 0];

/// `bt`: the public bind tag of an output.
pub fn bind_tag<C: Compress>(com: &Digest) -> Digest {
    C::compress(com, &BIND_DOMAIN)
}

/// The pair of one-time keys a note's key was encrypted to: `hbs = compress(H(b'_a), H(b'_b))` — the SAME key twice for an ordinary
/// note, the two parties' keys for a vault (R6: one shape, no vault branch). Lane eco's K5c owner block reads this same value
/// (`c2 = P(com, hbs)`), and one test pins this function, with the chain's Poseidon2, equal to the decider's `note_issuance_leaf`.
pub fn key_pair_hash<C: Compress>(hb_a: &Digest, hb_b: &Digest) -> Digest {
    C::compress(hb_a, hb_b)
}

/// A committee tree's leaf: the issued `com` bound to the pair of one-time keys it was encrypted to (`hbs`, [`key_pair_hash`]).
pub fn issuance_leaf<C: Compress>(com: &Digest, hbs: &Digest) -> Digest {
    C::compress(com, hbs)
}

/// `H(b')`: SHAKE256 of the one-time key's coefficients (12 bits each, little-endian), as 8 lanes of 30 bits (< KoalaBear's p).
/// Computed natively by the members and the payee; the circuit only carries it as committed lanes, so it need not be algebraic.
pub fn key_hash(bp: &Vect) -> Digest {
    let mut s = Shake::v256();
    s.update(b"MUSD/k5/key-hash/v1");
    for p in bp.iter().take(K) {
        for c in 0..N {
            s.update(&(p.0[c] as u16).to_le_bytes());
        }
    }
    let mut out = [0u64; 8];
    let mut b = [0u8; 4];
    for lane in out.iter_mut() {
        s.squeeze(&mut b);
        *lane = (u32::from_le_bytes(b) & 0x3fff_ffff) as u64;
    }
    out
}

/// A Merkle tree over leaves, padded to a power of two with [`EMPTY_LEAF`].
pub struct Tree {
    levels: Vec<Vec<Digest>>,
}

impl Tree {
    pub fn new<C: Compress>(leaves: &[Digest]) -> Tree {
        let width = leaves.len().max(1).next_power_of_two();
        let mut level: Vec<Digest> = leaves.to_vec();
        level.resize(width, EMPTY_LEAF);
        let mut levels = vec![level];
        while levels.last().map_or(0, |l| l.len()) > 1 {
            let prev = levels.last().map(|l| l.as_slice()).unwrap_or(&[]);
            let next: Vec<Digest> = prev.chunks(2).map(|p| C::compress(&p[0], &p[1])).collect();
            levels.push(next);
        }
        Tree { levels }
    }
    pub fn root(&self) -> Digest {
        self.levels.last().and_then(|l| l.first()).copied().unwrap_or(EMPTY_LEAF)
    }
    /// The siblings from the leaf at `index` up to the root (`None` past the tree's width).
    pub fn path(&self, index: usize) -> Option<Vec<Digest>> {
        if index >= self.levels[0].len() {
            return None;
        }
        let mut i = index;
        let mut out = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for level in &self.levels[..self.levels.len() - 1] {
            out.push(level[i ^ 1]);
            i >>= 1;
        }
        Some(out)
    }
}

/// Fold `leaf` up `path` from position `index`.
pub fn fold_path<C: Compress>(leaf: &Digest, index: usize, path: &[Digest]) -> Digest {
    let mut acc = *leaf;
    let mut i = index;
    for sib in path {
        acc = if i & 1 == 0 { C::compress(&acc, sib) } else { C::compress(sib, &acc) };
        i >>= 1;
    }
    acc
}

/// An output's issuance statement: public `issued` epoch and `bt` (derived), private everything else.
#[derive(Clone, Debug)]
pub struct Output {
    pub issued: u64,
    pub com: Digest,
    pub hbs: Digest,
    pub committee_index: usize,
    pub committee_path: Vec<Digest>,
    pub leaf_index: usize,
    pub leaf_path: Vec<Digest>,
}

/// Why an output is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// its key was issued more than `D_use` epochs before the block (or in the future)
    Stale,
    /// no epoch root is held for its issuing epoch
    NoRoot,
    /// `compress(com, hb)` is not under the epoch root (a key never issued, or issued to another one-time key: R9)
    BadPath,
    /// its bind tag was already used inside the window (R3)
    BindReused,
}

/// The chain's issuance window: per epoch, the root of every committee's issuance root, and the bind tags seen.
pub struct Window {
    pub d_use: u64,
    roots: BTreeMap<u64, Digest>,
    binds: BTreeMap<u64, BTreeSet<Digest>>,
}

impl Window {
    pub fn new(d_use: u64) -> Window {
        Window { d_use, roots: BTreeMap::new(), binds: BTreeMap::new() }
    }
    /// Record an epoch's root of committee roots (a certified chain object).
    pub fn add_epoch_root(&mut self, epoch: u64, root: Digest) {
        self.roots.insert(epoch, root);
    }
    /// Forget what no output can use any more: roots and bind tags older than `current − D_use`.
    pub fn advance(&mut self, current: u64) {
        let floor = current.saturating_sub(self.d_use);
        self.roots = self.roots.split_off(&floor);
        self.binds = self.binds.split_off(&floor);
    }
    /// What the window holds: (epoch roots, bind tags).
    pub fn held(&self) -> (usize, usize) {
        (self.roots.len(), self.binds.values().map(|s| s.len()).sum())
    }
    /// Admit an output made in epoch `current`, or refuse it with nothing changed.
    pub fn admit<C: Compress>(&mut self, current: u64, out: &Output) -> Result<(), Refusal> {
        if out.issued > current || current - out.issued > self.d_use {
            return Err(Refusal::Stale);
        }
        let root = *self.roots.get(&out.issued).ok_or(Refusal::NoRoot)?;
        let committee_root = fold_path::<C>(&issuance_leaf::<C>(&out.com, &out.hbs), out.leaf_index, &out.leaf_path);
        if fold_path::<C>(&committee_root, out.committee_index, &out.committee_path) != root {
            return Err(Refusal::BadPath);
        }
        let bt = bind_tag::<C>(&out.com);
        if self.binds.values().any(|s| s.contains(&bt)) {
            return Err(Refusal::BindReused);
        }
        self.binds.entry(current).or_default().insert(bt);
        Ok(())
    }
}

/// The payee's check (R9): the note's `hbs` holds the hash of the one-time key its own address and the payload's draw make — twice
/// for an ordinary note, or beside the other party's key (`partner`, carried in a vault's payload) in either order.
pub fn payee_accepts<C: Compress>(a: &Mat, address_b: &Vect, draw: &[u8; 32], partner: Option<&Digest>, hbs: &Digest) -> bool {
    let (bp, _delta) = one_time_key(a, address_b, draw);
    let own = key_hash(&bp);
    match partner {
        None => key_pair_hash::<C>(&own, &own) == *hbs,
        Some(p) => key_pair_hash::<C>(&own, p) == *hbs || key_pair_hash::<C>(p, &own) == *hbs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlwe::{address_key, common_matrix};

    /// A SHAKE stand-in for the chain's Poseidon2 compression: the rules are proven, not the hash.
    struct T;
    impl Compress for T {
        fn compress(l: &Digest, r: &Digest) -> Digest {
            let mut s = Shake::v256();
            for x in l.iter().chain(r) {
                s.update(&x.to_le_bytes());
            }
            let mut out = [0u64; 8];
            let mut b = [0u8; 4];
            for lane in out.iter_mut() {
                s.squeeze(&mut b);
                *lane = (u32::from_le_bytes(b) & 0x3fff_ffff) as u64;
            }
            out
        }
    }

    fn d(x: u64) -> Digest {
        [x, x + 1, 7, 7, 7, 7, 7, 7]
    }

    /// Two committees issue in `epoch`; committee 1's leaf 2 is (com, hb). Returns the window and the output.
    fn setup(epoch: u64, com: Digest, hbs: Digest) -> (Window, Output) {
        let c0 = Tree::new::<T>(&[d(10), d(11)]);
        let leaves = [d(20), d(21), issuance_leaf::<T>(&com, &hbs), d(23), d(24)];
        let c1 = Tree::new::<T>(&leaves);
        let top = Tree::new::<T>(&[c0.root(), c1.root()]);
        let mut w = Window::new(4);
        w.add_epoch_root(epoch, top.root());
        let out = Output {
            issued: epoch,
            com,
            hbs,
            committee_index: 1,
            committee_path: top.path(1).unwrap(),
            leaf_index: 2,
            leaf_path: c1.path(2).unwrap(),
        };
        (w, out)
    }

    #[test]
    fn an_output_whose_com_is_in_a_recent_root_is_admitted() {
        let (mut w, out) = setup(100, d(1), d(2));
        assert_eq!(w.admit::<T>(100, &out), Ok(()));
        let (mut w2, out2) = setup(100, d(3), d(4));
        assert_eq!(w2.admit::<T>(104, &out2), Ok(()), "inside D_use = 4");
    }

    #[test]
    fn a_self_requested_key_and_a_reused_bind_are_refused() {
        // R9: the payer commits the hash of a key it asked for itself; the committee's leaf names the payment's one-time key
        let (mut w, out) = setup(100, d(1), d(2));
        let mut lie = out.clone();
        lie.hbs = d(99);
        assert_eq!(w.admit::<T>(100, &lie), Err(Refusal::BadPath));
        // a com never issued
        let mut forged = out.clone();
        forged.com = d(55);
        assert_eq!(w.admit::<T>(100, &forged), Err(Refusal::BadPath));
        // R3: one com, one note
        assert_eq!(w.admit::<T>(100, &out), Ok(()));
        assert_eq!(w.admit::<T>(102, &out), Err(Refusal::BindReused));
    }

    #[test]
    fn a_transaction_past_d_use_is_refused_and_its_inputs_stay_unspent() {
        let (mut w, out) = setup(100, d(1), d(2));
        assert_eq!(w.admit::<T>(105, &out), Err(Refusal::Stale));
        assert_eq!(w.held(), (1, 0), "a refusal changes nothing");
        assert_eq!(w.admit::<T>(99, &out), Err(Refusal::Stale), "issued in the future");
        let mut unknown = out.clone();
        unknown.issued = 101;
        assert_eq!(w.admit::<T>(101, &unknown), Err(Refusal::NoRoot));
        // the same key, still inside the window, is admitted once
        assert_eq!(w.admit::<T>(103, &out), Ok(()));
    }

    #[test]
    fn the_window_forgets_what_d_use_no_longer_admits() {
        let (mut w, out) = setup(100, d(1), d(2));
        assert_eq!(w.admit::<T>(101, &out), Ok(()));
        assert_eq!(w.held(), (1, 1));
        w.advance(106);
        assert_eq!(w.held(), (0, 0), "roots and bind tags past D_use are gone: constant state");
    }

    #[test]
    fn bind_tags_of_two_coms_differ_and_neither_is_its_com() {
        let (a, b) = (bind_tag::<T>(&d(1)), bind_tag::<T>(&d(2)));
        assert_ne!(a, b);
        assert_ne!(a, d(1));
        assert_ne!(b, d(2));
    }

    #[test]
    fn the_payee_accepts_only_a_key_bound_to_its_own_one_time_key() {
        let a = common_matrix();
        let payee = address_key(&a, &[1u8; 32]);
        let payer = address_key(&a, &[2u8; 32]);
        let draw = [3u8; 32];
        let (bp, _) = one_time_key(&a, &payee.b, &draw);
        let hb = key_hash(&bp);
        assert!(payee_accepts::<T>(&a, &payee.b, &draw, None, &key_pair_hash::<T>(&hb, &hb)));
        // the payer asked the committee for a key to ITS OWN address
        let (own, _) = one_time_key(&a, &payer.b, &draw);
        let hp = key_hash(&own);
        assert!(!payee_accepts::<T>(&a, &payee.b, &draw, None, &key_pair_hash::<T>(&hp, &hp)));
        // a vault: the payee's key beside the other party's, in either order; a pair of two foreign keys is refused
        let other = d(77);
        assert!(payee_accepts::<T>(&a, &payee.b, &draw, Some(&other), &key_pair_hash::<T>(&hb, &other)));
        assert!(payee_accepts::<T>(&a, &payee.b, &draw, Some(&other), &key_pair_hash::<T>(&other, &hb)));
        assert!(!payee_accepts::<T>(&a, &payee.b, &draw, Some(&other), &key_pair_hash::<T>(&hp, &other)));
    }

    #[test]
    fn a_tree_path_past_its_width_is_none_and_every_leaf_folds_to_the_root() {
        let leaves = [d(1), d(2), d(3)];
        let t = Tree::new::<T>(&leaves);
        assert!(t.path(4).is_none());
        for (i, l) in leaves.iter().enumerate() {
            assert_eq!(fold_path::<T>(l, i, &t.path(i).unwrap()), t.root());
        }
    }
}

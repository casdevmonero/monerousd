// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5a — the committee's arithmetic: honest-majority MPC over a prime field, and the random bits a note key and its encryption
//! noise are made of (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2 items 2 and 7).
//!
//! * **Class (DECIDED here, correcting item 7's t = 2n/3):** shares are Shamir polynomials of degree `d` with `2d < n`, so a product
//!   (degree 2d) is still reconstructible and multiplication needs no trusted preprocessing (Damgård–Nielsen: a random double
//!   sharing `([r]_d, [r]_2d)` masks the product, one leader opens `xy − r`, every member sets `[xy]_d = [r]_d + (xy − r)`). Up to
//!   `d` colluding members learn nothing; `d + 1` reconstruct. Every opening is a Reed–Solomon word over the members PRESENT
//!   ([`decode`], Berlekamp–Welch): an absent member is an erasure, a lying member is LOCATED once `2d + 3 ≤ present` (two spare
//!   shares; at one spare a lie is detected and nobody is named — naming one there blamed an honest member, A-F218), and a located
//!   or silent member is eliminated with the degree lowered and every held value reshared ([`Committee::eliminate`],
//!   [`Committee::lower`]) — the committee fails closed on the bad member, never on the fold, and never stops (K5-ELIM).
//! * **Bits:** a uniform shared bit unknown to any `d` members, by squaring (Damgård–Fitzi–Kiltz–Nielsen–Toft): open `u²` of a
//!   random shared `u`, take its root `w`, `[b] = ([u]/w + 1)/2` (`u/w = ±1` with the sign hidden). A bit shared in TWO fields at
//!   once (a daBit, Rotaru–Wood ePrint 2019/207) is the XOR of `d + 1` members' input bits, each dealt in both fields, computed in
//!   each field (`x ⊕ y = x + y − 2xy`): at least one input is an honest member's, so the result is uniform and unknown.
//! * **Noise:** CBD(η) from shared bits, `Σ b − Σ b'`, is LINEAR in the bits, so the encryption noise keeps ML-KEM's exact
//!   distribution whatever the number of members (summing members' own noise would grow it with n and break the failure bound).
//! * **What protects it (AI resistance):** (c) a threshold of persons and machines for PRIVACY only (no value moves on a member's
//!   word: every note's soundness is the chain's proof); a lying member is caught by the Reed–Solomon check of every opening.
//! * **Scale:** a multiplication costs a member one share up and one value down (≈ 8 bytes at a 4-byte field), constant in n per
//!   member with the leader rotated; a daBit costs d multiplications in each field; nothing is kept between steps but shares.
//! * This is the arithmetic, simulated for all members in one process (the network is K5a's transport piece); after a year of use
//!   nothing accumulates here.

use crate::xof::Shake;

/// ML-KEM's modulus, where the encryption runs.
pub const Q_KEM: u64 = 3329;
/// KoalaBear, where the tag hash and the proofs run.
pub const P_KOALA: u64 = 2_130_706_433;

/// A prime field Z_p, p < 2^32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fp {
    pub p: u64,
}

impl Fp {
    pub fn add(&self, a: u64, b: u64) -> u64 {
        (a + b) % self.p
    }
    pub fn sub(&self, a: u64, b: u64) -> u64 {
        (a + self.p - b % self.p) % self.p
    }
    pub fn mul(&self, a: u64, b: u64) -> u64 {
        a * b % self.p
    }
    pub fn pow(&self, mut a: u64, mut e: u64) -> u64 {
        let mut r = 1u64;
        a %= self.p;
        while e > 0 {
            if e & 1 == 1 {
                r = self.mul(r, a);
            }
            a = self.mul(a, a);
            e >>= 1;
        }
        r
    }
    pub fn inv(&self, a: u64) -> u64 {
        assert!(a % self.p != 0, "no inverse of 0");
        self.pow(a, self.p - 2)
    }
    /// The square root of a quadratic residue (Tonelli–Shanks), the smaller of the two roots, so every member computes the same `w`.
    pub fn sqrt(&self, a: u64) -> Option<u64> {
        let p = self.p;
        let a = a % p;
        if a == 0 {
            return Some(0);
        }
        if self.pow(a, (p - 1) / 2) != 1 {
            return None;
        }
        let (mut q, mut s) = (p - 1, 0u32);
        while q % 2 == 0 {
            q /= 2;
            s += 1;
        }
        let mut z = 2u64;
        while self.pow(z, (p - 1) / 2) != p - 1 {
            z += 1;
        }
        let (mut m, mut c, mut t, mut r) = (s, self.pow(z, q), self.pow(a, q), self.pow(a, (q + 1) / 2));
        while t != 1 {
            let mut i = 0u32;
            let mut tt = t;
            while tt != 1 {
                tt = self.mul(tt, tt);
                i += 1;
            }
            let b = self.pow(c, 1u64 << (m - i - 1));
            m = i;
            c = self.mul(b, b);
            t = self.mul(t, c);
            r = self.mul(r, b);
        }
        Some(r.min(p - r))
    }
}

/// A deterministic byte stream (SHAKE256 of a label): each simulated member's private randomness in tests and the simulation.
pub struct Stream(Shake);

impl Stream {
    pub fn new(label: &[u8], who: u64) -> Self {
        let mut s = Shake::v256();
        s.update(label);
        s.update(&who.to_le_bytes());
        Stream(s)
    }
    pub fn below(&mut self, p: u64) -> u64 {
        // rejection-free for our use: 8 bytes reduced mod p, bias < p / 2^64
        let mut b = [0u8; 8];
        self.0.squeeze(&mut b);
        u64::from_le_bytes(b) % p
    }
    pub fn bit(&mut self) -> u64 {
        let mut b = [0u8; 1];
        self.0.squeeze(&mut b);
        (b[0] & 1) as u64
    }
}

thread_local! {
    /// The committee code's cost meter: multiplications run on this thread (each is one opening round between the members). It is
    /// read only by [`muls_on_this_thread`] to state and pin what a value costs (a com, a marker, a pool key); no decision reads it.
    static MULS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// Multiplications the committee code has run on this thread (a monotone counter: a caller measures a cost as a difference).
pub fn muls_on_this_thread() -> u64 {
    MULS.with(|m| m.get())
}

/// The committee: n members at points x = 1..=n, privacy degree d (2d < n), and which members are still PRESENT this epoch.
///
/// K5-ELIM (A-F218, docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 COMMITTEE LIVENESS): the committee never stops on a member.
/// A member that does not answer a round by its expiry, or whose share an opening LOCATES as a lie, is eliminated
/// ([`Committee::eliminate`]): it leaves the present set and the degree drops by one per member removed, and every held value is
/// reshared to the new degree among those still present ([`Committee::lower`]). Removing a corrupt member lowers the corrupt count with the degree, so an adversary that
/// silences its own members gains nothing; after `e` eliminations a product needs `2(d − e) + 3 ≤ n − e` present to locate a
/// liar, which holds for every `e` once `2d + 3 ≤ n` (the shape [`Committee::locating`] states). Privacy is lost only if the corrupt
/// members still answering exceed the lowered degree, i.e. corrupt + honest-eliminated > d (2^-58.6 at n = 1024 with 5 % honest
/// dropout in an epoch, exact binomial). The epoch's re-formation (a reshare to the next committee) re-admits members that returned.
/// After a year: the present set is per epoch and is rebuilt at every re-formation; nothing accumulates.
#[derive(Clone, Debug)]
pub struct Committee {
    pub n: usize,
    pub d: usize,
    pub active: Vec<bool>,
}

/// One shared value: member i's share at index i.
pub type Shared = Vec<u64>;

impl Committee {
    pub fn new(n: usize, d: usize) -> Self {
        assert!(2 * d < n, "honest-majority multiplication needs 2d < n");
        Committee { n, d, active: vec![true; n] }
    }

    /// The members still present this epoch, in point order.
    pub fn present(&self) -> Vec<usize> {
        (0..self.n).filter(|&i| self.active.get(i).copied().unwrap_or(false)).collect()
    }

    /// Whether a product opening (degree 2d) has the two spare shares that LOCATE one lying member: 2d + 3 ≤ present. With one
    /// spare a lie is only detected and nobody is named (A-F218: naming someone there blames an honest member).
    pub fn locating(&self) -> bool {
        2 * self.d + 3 <= self.present().len()
    }

    /// Player elimination: `gone` leave the present set and the degree drops by one per member removed (members already gone are
    /// not counted twice). Returns the degree BEFORE, which [`lower`](Self::lower) needs to reshare every held value.
    pub fn eliminate(&mut self, gone: &[usize]) -> usize {
        let before = self.d;
        let mut removed = 0usize;
        for &i in gone {
            if let Some(a) = self.active.get_mut(i) {
                if *a {
                    *a = false;
                    removed += 1;
                }
            }
        }
        self.d = self.d.saturating_sub(removed);
        before
    }

    /// Reshare a value held at degree `old_d` to the committee's current degree among the members still present: the first
    /// `old_d + 1` present members each deal their own share at the new degree, every dealing is checked as a Reed–Solomon word
    /// over the present members, and member j's new share is the Lagrange combination at 0 of what it received (Herzberg et al.'s
    /// proactive reshare, the shape of [`reshare`]). `Err(Fault::Liars([k]))`: dealer k's dealing is off its polynomial — it is
    /// eliminated in turn and the lowering re-runs from the same old shares. The simulation checks the dealing's word directly; the
    /// transport opens it masked by a fresh random sharing, so the check reveals nothing (NOT BUILT here: the transport piece).
    /// `cheat` lets a pin make one dealer send one wrong share.
    pub fn lower(&self, f: &Fp, s: &Shared, old_d: usize, rngs: &mut [Stream], cheat: Option<usize>) -> Result<Shared, Fault> {
        let idx = self.present();
        if idx.len() < old_d + 1 {
            return Err(Fault::TooFew);
        }
        let dealers = &idx[..=old_d];
        let xs: Vec<u64> = dealers.iter().map(|&i| (i + 1) as u64).collect();
        let w = Self::weights(f, &xs);
        let mut out = vec![0u64; self.n];
        for (&k, &wk) in dealers.iter().zip(&w) {
            let mut sub = self.deal(f, s[k], self.d, &mut rngs[k]);
            if cheat == Some(k) {
                if let Some(&last) = idx.last() {
                    sub[last] = f.add(sub[last], 1);
                }
            }
            match decode(self, f, &sub, self.d) {
                Ok(_) => {}
                // A dealing off its polynomial names the DEALER. In this one-process simulation every receiver reports the entry it
                // got, so the disagreement is the dealer's; on the transport a disputed entry is settled first by the dealer
                // broadcasting that receiver's share (BGW's complaint round: a false complaint costs one broadcast and reveals only
                // a share the complaining member already holds), and only a dealing still inconsistent after it names the dealer.
                Err(_) => return Err(Fault::Liars(vec![k])),
            }
            out = self.add(f, &out, &self.scale(f, &sub, wk));
        }
        Ok(out)
    }

    /// Deal `secret` at degree `deg` with the dealer's own randomness.
    pub fn deal(&self, f: &Fp, secret: u64, deg: usize, rng: &mut Stream) -> Shared {
        let coeffs: Vec<u64> = (0..deg).map(|_| rng.below(f.p)).collect();
        (1..=self.n as u64)
            .map(|x| {
                let mut acc = 0u64;
                for &c in coeffs.iter().rev() {
                    acc = f.mul(f.add(acc, c), x);
                }
                f.add(acc, secret % f.p)
            })
            .collect()
    }

    /// Lagrange weights at 0 for the points xs.
    pub fn weights(f: &Fp, xs: &[u64]) -> Vec<u64> {
        xs.iter()
            .enumerate()
            .map(|(i, &xi)| {
                let (mut num, mut den) = (1u64, 1u64);
                for (j, &xj) in xs.iter().enumerate() {
                    if i != j {
                        num = f.mul(num, xj);
                        den = f.mul(den, f.sub(xj, xi));
                    }
                }
                f.mul(num, f.inv(den))
            })
            .collect()
    }

    /// Reconstruct from the first `deg + 1` PRESENT members' shares (no check).
    pub fn open(&self, f: &Fp, s: &Shared, deg: usize) -> u64 {
        let idx = self.present();
        let take = &idx[..idx.len().min(deg + 1)];
        let xs: Vec<u64> = take.iter().map(|&i| (i + 1) as u64).collect();
        let w = Self::weights(f, &xs);
        take.iter().zip(&w).fold(0, |a, (&i, &wi)| f.add(a, f.mul(wi, s[i])))
    }

    pub fn add(&self, f: &Fp, a: &Shared, b: &Shared) -> Shared {
        a.iter().zip(b).map(|(&x, &y)| f.add(x, y)).collect()
    }
    pub fn sub(&self, f: &Fp, a: &Shared, b: &Shared) -> Shared {
        a.iter().zip(b).map(|(&x, &y)| f.sub(x, y)).collect()
    }
    pub fn scale(&self, f: &Fp, a: &Shared, c: u64) -> Shared {
        a.iter().map(|&x| f.mul(x, c)).collect()
    }
    pub fn add_const(&self, f: &Fp, a: &Shared, c: u64) -> Shared {
        a.iter().map(|&x| f.add(x, c)).collect()
    }

    /// A random value unknown to any d members: the sum of d + 1 PRESENT members' dealings (at least one is honest).
    pub fn random(&self, f: &Fp, deg: usize, rngs: &mut [Stream]) -> Shared {
        let mut acc = vec![0u64; self.n];
        for &i in self.present().iter().take(self.d + 1) {
            let r = &mut rngs[i];
            let v = r.below(f.p);
            acc = self.add(f, &acc, &self.deal(f, v, deg, r));
        }
        acc
    }

    /// A random double sharing ([r]_d, [r]_2d) of one value, dealt by d + 1 PRESENT members.
    pub fn double(&self, f: &Fp, rngs: &mut [Stream]) -> (Shared, Shared) {
        let (mut a, mut b) = (vec![0u64; self.n], vec![0u64; self.n]);
        for &i in self.present().iter().take(self.d + 1) {
            let r = &mut rngs[i];
            let v = r.below(f.p);
            a = self.add(f, &a, &self.deal(f, v, self.d, r));
            b = self.add(f, &b, &self.deal(f, v, 2 * self.d, r));
        }
        (a, b)
    }

    /// [x]·[y] at degree d (Damgård–Nielsen). `cheat` lets a test make one member send a wrong share; the opening finds it.
    pub fn mul(&self, f: &Fp, x: &Shared, y: &Shared, rngs: &mut [Stream], cheat: Option<usize>) -> Result<Shared, usize> {
        MULS.with(|m| m.set(m.get().wrapping_add(1)));
        let (rd, r2d) = self.double(f, rngs);
        let mut masked: Shared = (0..self.n).map(|i| f.sub(f.mul(x[i], y[i]), r2d[i])).collect();
        if let Some(c) = cheat {
            masked[c] = f.add(masked[c], 1);
        }
        let e = open_checked(self, f, &masked, 2 * self.d)?;
        Ok(self.add_const(f, &rd, e))
    }

    /// A uniform shared bit over `f`, unknown to any d members (squaring). `Err(i)`: member i lied in an opening (found by the
    /// Reed–Solomon check) and is excluded; `Err(usize::MAX)`: an opening no single removal explains. Never a crash: a liar costs
    /// the committee a re-run without it, never the process (pillar 11).
    pub fn random_bit(&self, f: &Fp, rngs: &mut [Stream]) -> Result<Shared, usize> {
        loop {
            let u = self.random(f, self.d, rngs);
            let u2 = self.mul(f, &u, &u, rngs, None)?;
            let v = open_checked(self, f, &u2, self.d)?;
            if v == 0 {
                continue;
            }
            // v = u² by a checked opening, so it is a square; a non-square can only come from an opening that lied past the check
            let Some(w) = f.sqrt(v) else { return Err(usize::MAX) };
            let half = f.inv(2);
            // [b] = ([u]·w^{-1} + 1) / 2
            let t = self.add_const(f, &self.scale(f, &u, f.inv(w)), 1);
            return Ok(self.scale(f, &t, half));
        }
    }
}

/// Why an opening over the present members gave no value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// These members' shares are off the polynomial, LOCATED by the decoder: they are eliminated and the step re-runs.
    Liars(Vec<usize>),
    /// The shares disagree and more members lie than the spare shares can locate: NOBODY is named (naming one there would blame an
    /// honest member, A-F218). The step re-runs; members that keep lying are located once the spares allow it.
    Undecodable,
    /// Fewer than deg + 1 members are present: nothing can be opened at this degree.
    TooFew,
}

/// The value at `x` of the polynomial through the points `(xs, ys)` (Lagrange, naive).
fn lagrange_at(f: &Fp, xs: &[u64], ys: &[u64], x: u64) -> u64 {
    let mut val = 0u64;
    for (a, (&xa, &ya)) in xs.iter().zip(ys).enumerate() {
        let (mut num, mut den) = (1u64, 1u64);
        for (b, &xb) in xs.iter().enumerate() {
            if a != b {
                num = f.mul(num, f.sub(x, xb));
                den = f.mul(den, f.sub(xa, xb));
            }
        }
        val = f.add(val, f.mul(ya, f.mul(num, f.inv(den))));
    }
    val
}

fn poly_at(f: &Fp, coeffs: &[u64], x: u64) -> u64 {
    coeffs.iter().rev().fold(0u64, |acc, &c| f.add(f.mul(acc, x), c))
}

/// Berlekamp–Welch (Welch & Berlekamp, US patent 4,633,470, 1986 — the borrowed decoder): the polynomial `P` of degree ≤ `deg`
/// that agrees with all but at most `t` of the points, when `xs.len() ≥ deg + 2t + 1`. It solves `Q(x_i) = y_i·E(x_i)` for a monic
/// error locator `E` of degree `t` and `Q` of degree ≤ `deg + t` (one linear system, Gaussian elimination over `f`), then `P = Q / E`.
/// `None`: no such polynomial (more than `t` errors).
fn berlekamp_welch(f: &Fp, xs: &[u64], ys: &[u64], deg: usize, t: usize) -> Option<Vec<u64>> {
    let nq = deg + t + 1;
    let cols = nq + t;
    // rows: [x^0 .. x^{deg+t} | −y·x^0 .. −y·x^{t−1} | y·x^t]
    let mut m: Vec<Vec<u64>> = xs
        .iter()
        .zip(ys)
        .map(|(&x, &y)| {
            let mut row = Vec::with_capacity(cols + 1);
            let mut p = 1u64;
            for _ in 0..nq {
                row.push(p);
                p = f.mul(p, x);
            }
            let mut p = 1u64;
            for _ in 0..t {
                row.push(f.sub(0, f.mul(y, p)));
                p = f.mul(p, x);
            }
            row.push(f.mul(y, p));
            row
        })
        .collect();
    // reduced row echelon form
    let mut pivots: Vec<usize> = Vec::new();
    let mut r = 0usize;
    for c in 0..cols {
        let Some(pr) = (r..m.len()).find(|&i| m[i][c] != 0) else { continue };
        m.swap(r, pr);
        let inv = f.inv(m[r][c]);
        for v in m[r].iter_mut() {
            *v = f.mul(*v, inv);
        }
        for i in 0..m.len() {
            if i != r && m[i][c] != 0 {
                let k = m[i][c];
                for j in 0..=cols {
                    let sub = f.mul(k, m[r][j]);
                    m[i][j] = f.sub(m[i][j], sub);
                }
            }
        }
        pivots.push(c);
        r += 1;
        if r == m.len() {
            break;
        }
    }
    // inconsistent: a zero row with a non-zero right side
    if m.iter().skip(r).any(|row| row[cols] != 0) {
        return None;
    }
    let mut sol = vec![0u64; cols];
    for (i, &c) in pivots.iter().enumerate() {
        sol[c] = m[i][cols];
    }
    let q = &sol[..nq];
    let mut e: Vec<u64> = sol[nq..].to_vec();
    e.push(1); // monic
    // P = Q / E by long division; the remainder must be zero
    let mut rem: Vec<u64> = q.to_vec();
    let mut p = vec![0u64; nq.saturating_sub(t).max(1)];
    for i in (0..p.len()).rev() {
        let coef = rem.get(i + t).copied().unwrap_or(0);
        p[i] = coef;
        for (j, &ej) in e.iter().enumerate() {
            if let Some(v) = rem.get_mut(i + j) {
                *v = f.sub(*v, f.mul(coef, ej));
            }
        }
    }
    if rem.iter().any(|&v| v != 0) || p.len() > deg + 1 {
        return None;
    }
    Some(p)
}

/// Open a degree-`deg` sharing from the PRESENT members' shares, every share checked as a Reed–Solomon word with
/// `m − deg − 1` spare shares (`m` present): up to `(m − deg − 1)/2` lying members are LOCATED by [`berlekamp_welch`] and returned
/// as `Fault::Liars`; a lie it cannot locate is `Fault::Undecodable` and names no one. An absent member is an erasure: its entry is
/// never read. Cost: the honest path checks the spare points against the interpolant of the first `deg + 1` (O(spare · deg²)); the
/// decoder runs only when a lie is detected — at most once per lying member an epoch, since a located liar is eliminated — and
/// solves one (deg + 2t + 1)-unknown system, O(m³).
pub fn decode(c: &Committee, f: &Fp, s: &Shared, deg: usize) -> Result<u64, Fault> {
    let idx = c.present();
    let m = idx.len();
    if m < deg + 1 {
        return Err(Fault::TooFew);
    }
    let xs: Vec<u64> = idx.iter().map(|&i| (i + 1) as u64).collect();
    let ys: Vec<u64> = idx.iter().map(|&i| s[i] % f.p).collect();
    let (bx, by) = (&xs[..=deg], &ys[..=deg]);
    if (deg + 1..m).all(|k| lagrange_at(f, bx, by, xs[k]) == ys[k]) {
        return Ok(lagrange_at(f, bx, by, 0));
    }
    let t = (m - deg - 1) / 2;
    if t == 0 {
        return Err(Fault::Undecodable);
    }
    let Some(p) = berlekamp_welch(f, &xs, &ys, deg, t) else { return Err(Fault::Undecodable) };
    let liars: Vec<usize> = idx.iter().zip(xs.iter().zip(&ys)).filter(|(_, (&x, &y))| poly_at(f, &p, x) != y).map(|(&i, _)| i).collect();
    if liars.is_empty() || liars.len() > t {
        return Err(Fault::Undecodable);
    }
    Err(Fault::Liars(liars))
}

/// [`decode`] in the one-index form the steps use: `Err(i)` names the first located liar (it is excluded and the step re-run),
/// `Err(usize::MAX)` names nobody (a lie the spares cannot locate, or too few present).
pub fn open_checked(c: &Committee, f: &Fp, s: &Shared, deg: usize) -> Result<u64, usize> {
    match decode(c, f, s, deg) {
        Ok(v) => Ok(v),
        Err(Fault::Liars(l)) => Err(l.first().copied().unwrap_or(usize::MAX)),
        Err(_) => Err(usize::MAX),
    }
}

/// Hand a shared value from committee `old` to committee `new` (resharing: Herzberg et al.'s proactive shape, the hand-off CHURP —
/// ePrint 2019/017 — makes dynamic). Each of the first `old.d + 1` members that answers deals its own share at degree `new.d` to the
/// new members; every dealing is checked as a Reed–Solomon word before it is used, so a member that deals an inconsistent sub-sharing
/// is FOUND (`Err(i)`) and the hand-off re-runs without it; new member j's share is the Lagrange combination of what it received.
/// The value never exists in one place; after the hand-off the old shares are deleted by their holders (fewer than `old.d + 1`
/// stale shares open nothing). `cheat` lets a pin make one old member deal a bad sub-sharing.
/// Survives: the committee's membership changes every period and on churn (K3's repair, for shares) with every note key intact.
pub fn reshare(old: &Committee, new: &Committee, f: &Fp, shares: &Shared, rngs: &mut [Stream], cheat: Option<usize>) -> Result<Shared, usize> {
    // the dealers are the first old.d + 1 PRESENT old members (an eliminated member deals nothing)
    let dealers: Vec<usize> = old.present().into_iter().take(old.d + 1).collect();
    if dealers.len() < old.d + 1 {
        return Err(usize::MAX);
    }
    let xs: Vec<u64> = dealers.iter().map(|&i| (i + 1) as u64).collect();
    let w = Committee::weights(f, &xs);
    let mut out = vec![0u64; new.n];
    for (&k, &wk) in dealers.iter().zip(&w) {
        let mut sub = new.deal(f, shares[k], new.d, &mut rngs[k]);
        if cheat == Some(k) {
            let last = new.n - 1;
            sub[last] = f.add(sub[last], 1);
        }
        // the new committee checks the dealing lies on one degree-new.d polynomial before it uses it
        if new.n > new.d + 1 && open_checked(new, f, &sub, new.d).is_err() {
            return Err(k);
        }
        out = new.add(f, &out, &new.scale(f, &sub, wk));
    }
    Ok(out)
}

/// A daBit: one uniform bit shared over BOTH fields, the XOR of d + 1 members' input bits computed in each field. `Err(i)`: member
/// i lied in a multiplication's opening (excluded and the step re-run, never a crash).
pub fn dabit(c: &Committee, fq: &Fp, fp: &Fp, rngs: &mut [Stream]) -> Result<(Shared, Shared), usize> {
    // the d + 1 contributors are PRESENT members (an eliminated member contributes nothing)
    let who: Vec<usize> = c.present().into_iter().take(c.d + 1).collect();
    let Some((&first, rest)) = who.split_first() else { return Err(usize::MAX) };
    let beta0 = rngs[first].bit();
    let mut acc_q = c.deal(fq, beta0, c.d, &mut rngs[first]);
    let mut acc_p = c.deal(fp, beta0, c.d, &mut rngs[first]);
    for &j in rest {
        let beta = rngs[j].bit();
        let sq = c.deal(fq, beta, c.d, &mut rngs[j]);
        let sp = c.deal(fp, beta, c.d, &mut rngs[j]);
        acc_q = xor(c, fq, &acc_q, &sq, rngs)?;
        acc_p = xor(c, fp, &acc_p, &sp, rngs)?;
    }
    Ok((acc_q, acc_p))
}

/// a ⊕ b = a + b − 2ab for shared bits.
pub fn xor(c: &Committee, f: &Fp, a: &Shared, b: &Shared, rngs: &mut [Stream]) -> Result<Shared, usize> {
    let ab = c.mul(f, a, b, rngs, None)?;
    Ok(c.sub(f, &c.add(f, a, b), &c.scale(f, &ab, 2)))
}

/// CBD(η) shares from 2η shared bits over Z_q: (b_1 + … + b_η) − (b'_1 + … + b'_η), linear in the bits.
pub fn cbd_from_bits(c: &Committee, f: &Fp, bits: &[Shared]) -> Shared {
    let eta = bits.len() / 2;
    let mut acc = vec![0u64; c.n];
    for (i, b) in bits.iter().enumerate() {
        acc = if i < eta { c.add(f, &acc, b) } else { c.sub(f, &acc, b) };
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rngs(n: usize, tag: &[u8]) -> Vec<Stream> {
        (0..n as u64).map(|i| Stream::new(tag, i)).collect()
    }

    #[test]
    fn a_product_of_two_shared_values_opens_to_the_product_in_both_fields() {
        let c = Committee::new(9, 3);
        for f in [Fp { p: Q_KEM }, Fp { p: P_KOALA }] {
            let mut r = rngs(9, b"mul");
            let x = c.deal(&f, 1234, c.d, &mut r[0]);
            let y = c.deal(&f, 777, c.d, &mut r[1]);
            let z = c.mul(&f, &x, &y, &mut r, None).unwrap();
            assert_eq!(c.open(&f, &z, c.d), f.mul(1234, 777));
        }
    }

    #[test]
    fn a_member_that_sends_a_wrong_share_is_found_and_the_product_is_refused() {
        let c = Committee::new(9, 3);
        let f = Fp { p: P_KOALA };
        let mut r = rngs(9, b"cheat");
        let x = c.deal(&f, 5, c.d, &mut r[0]);
        let y = c.deal(&f, 6, c.d, &mut r[1]);
        for liar in [0usize, 4, 8] {
            assert_eq!(c.mul(&f, &x, &y, &mut r, Some(liar)), Err(liar));
        }
    }

    #[test]
    fn a_liar_is_never_misnamed_when_the_product_word_has_one_spare_share() {
        // n = 2d + 2 (the decided d = n/2 - 1 shape): a product word of degree 2d has ONE share to spare, which DETECTS a lie but
        // cannot LOCATE it — every single removal leaves 2d + 1 points that fit some polynomial. Naming anyone there blames an
        // honest member (A-F218): the only right answers are the liar itself or "undecodable" (usize::MAX).
        let c = Committee::new(8, 3);
        let f = Fp { p: P_KOALA };
        let mut r = rngs(8, b"one-spare");
        let x = c.deal(&f, 5, c.d, &mut r[0]);
        let y = c.deal(&f, 6, c.d, &mut r[1]);
        for liar in [2usize, 5, 7] {
            let got = c.mul(&f, &x, &y, &mut r, Some(liar));
            assert!(got == Err(liar) || got == Err(usize::MAX), "liar {liar}: got {got:?} — an honest member named");
        }
    }

    #[test]
    fn poly_at_evaluates_low_to_high_coefficients() {
        let f = Fp { p: P_KOALA };
        // 3 + 2x + x^2 at 0, 1, 5
        assert_eq!([poly_at(&f, &[3, 2, 1], 0), poly_at(&f, &[3, 2, 1], 1), poly_at(&f, &[3, 2, 1], 5)], [3, 6, 38]);
        assert_eq!(poly_at(&f, &[], 9), 0);
    }

    #[test]
    fn berlekamp_welch_recovers_the_polynomial_through_t_errors_and_refuses_t_plus_one() {
        // P(x) = 11 + 4x + 9x^2 at x = 1..=9: deg 2, 9 points, so t = 3 errors are correctable
        let f = Fp { p: P_KOALA };
        let p = [11u64, 4, 9];
        let xs: Vec<u64> = (1..=9).collect();
        let clean: Vec<u64> = xs.iter().map(|&x| poly_at(&f, &p, x)).collect();
        assert_eq!(berlekamp_welch(&f, &xs, &clean, 2, 3), Some(p.to_vec()), "no error: the polynomial itself");
        let mut ys = clean.clone();
        for &i in &[1usize, 4, 8] {
            ys[i] = f.add(ys[i], 1000 + i as u64);
        }
        assert_eq!(berlekamp_welch(&f, &xs, &ys, 2, 3), Some(p.to_vec()), "three errors at t = 3: recovered");
        ys[6] = f.add(ys[6], 77);
        assert_ne!(berlekamp_welch(&f, &xs, &ys, 2, 3), Some(p.to_vec()), "four errors at t = 3: never the true polynomial");
    }

    #[test]
    fn a_gone_member_is_an_erasure_and_the_product_still_opens() {
        let mut c = Committee::new(9, 3);
        let f = Fp { p: P_KOALA };
        let mut r = rngs(9, b"gone");
        let x = c.deal(&f, 5, c.d, &mut r[0]);
        let y = c.deal(&f, 6, c.d, &mut r[1]);
        c.active[6] = false; // stops answering: its entries are never read again
        let xy = c.mul(&f, &x, &y, &mut r, None).unwrap();
        assert_eq!(open_checked(&c, &f, &xy, c.d), Ok(30));
    }

    #[test]
    fn eliminating_members_lowers_the_degree_and_products_still_open_and_locate_a_liar() {
        // n = 2d + 3: three members go silent; the degree falls 4 -> 1 and the 8 still present carry on
        let mut c = Committee::new(11, 4);
        assert!(c.locating());
        let f = Fp { p: P_KOALA };
        let mut r = rngs(11, b"elim");
        let x = c.deal(&f, 7, c.d, &mut r[0]);
        let y = c.deal(&f, 9, c.d, &mut r[1]);
        let old = c.eliminate(&[1, 5, 8]);
        assert_eq!((old, c.d, c.present().len()), (4, 1, 8));
        assert!(c.locating(), "2(d - e) + 3 <= n - e holds after every elimination");
        let x = c.lower(&f, &x, old, &mut r, None).unwrap();
        let y = c.lower(&f, &y, old, &mut r, None).unwrap();
        assert_eq!(open_checked(&c, &f, &x, c.d), Ok(7), "the lowered sharing opens at the new degree");
        let xy = c.mul(&f, &x, &y, &mut r, None).unwrap();
        assert_eq!(open_checked(&c, &f, &xy, c.d), Ok(63));
        assert_eq!(c.mul(&f, &x, &y, &mut r, Some(9)), Err(9), "a liar among those left is still located");
        assert_eq!(c.eliminate(&[1, 5]), 1, "a member already gone is not counted twice");
        assert_eq!(c.d, 1);
    }

    #[test]
    fn a_dealer_that_lies_in_the_lowering_is_named_and_the_lowering_reruns_without_it() {
        let mut c = Committee::new(11, 4);
        let f = Fp { p: Q_KEM };
        let mut r = rngs(11, b"lower-liar");
        let x = c.deal(&f, 1234, c.d, &mut r[0]);
        let old = c.eliminate(&[2]);
        assert_eq!(c.lower(&f, &x, old, &mut r, Some(0)), Err(Fault::Liars(vec![0])));
        // the liar leaves too; the lowering re-runs from the same old shares (still degree 4 among those present)
        c.eliminate(&[0]);
        let x2 = c.lower(&f, &x, old, &mut r, None).unwrap();
        assert_eq!(c.d, 2);
        assert_eq!(open_checked(&c, &f, &x2, c.d), Ok(1234));
    }

    #[test]
    fn shared_bits_are_bits_and_both_values_occur() {
        let c = Committee::new(9, 3);
        let f = Fp { p: Q_KEM };
        let mut r = rngs(9, b"bits");
        let mut ones = 0;
        for _ in 0..64 {
            let b = c.open(&f, &c.random_bit(&f, &mut r).unwrap(), c.d);
            assert!(b <= 1);
            ones += b;
        }
        assert!((16..=48).contains(&ones), "64 uniform bits, {ones} ones");
    }

    #[test]
    fn a_dabit_is_the_same_bit_in_the_kem_field_and_in_koalabear() {
        let c = Committee::new(9, 3);
        let (fq, fp) = (Fp { p: Q_KEM }, Fp { p: P_KOALA });
        let mut r = rngs(9, b"dabit");
        let mut seen = [0u32; 2];
        for _ in 0..32 {
            let (bq, bp) = dabit(&c, &fq, &fp, &mut r).unwrap();
            let (vq, vp) = (c.open(&fq, &bq, c.d), c.open(&fp, &bp, c.d));
            assert!(vq <= 1);
            assert_eq!(vq, vp);
            seen[vq as usize] += 1;
        }
        assert!(seen[0] > 0 && seen[1] > 0);
    }

    #[test]
    fn noise_from_shared_bits_stays_inside_cbd_2() {
        let c = Committee::new(9, 3);
        let f = Fp { p: Q_KEM };
        let mut r = rngs(9, b"cbd");
        for _ in 0..16 {
            let bits: Vec<Shared> = (0..4).map(|_| c.random_bit(&f, &mut r).unwrap()).collect();
            let v = c.open(&f, &cbd_from_bits(&c, &f, &bits), c.d);
            let centred = if v > Q_KEM / 2 { v as i64 - Q_KEM as i64 } else { v as i64 };
            assert!((-2..=2).contains(&centred), "{centred}");
        }
    }

    #[test]
    fn open_checked_opens_an_honest_word_and_names_the_one_wrong_share() {
        let c = Committee::new(9, 3);
        let f = Fp { p: P_KOALA };
        let mut r = rngs(9, b"open");
        let s = c.deal(&f, 4242, c.d, &mut r[0]);
        assert_eq!(open_checked(&c, &f, &s, c.d), Ok(4242));
        for liar in 0..9 {
            let mut bad = s.clone();
            bad[liar] = f.add(bad[liar], 7);
            assert_eq!(open_checked(&c, &f, &bad, c.d), Err(liar));
        }
    }

    #[test]
    fn resharing_to_a_new_committee_keeps_every_key() {
        let old = Committee::new(9, 3);
        let f = Fp { p: P_KOALA };
        let mut r = rngs(12, b"reshare");
        let key = c_deal(&old, &f, 987_654, &mut r);
        // to a larger committee with a higher threshold, then to a smaller one, then back: the key never changes
        for (n, d) in [(11usize, 4usize), (7, 2), (9, 3)] {
            let new = Committee::new(n, d);
            let moved = reshare(&old, &new, &f, &key, &mut r, None).unwrap();
            assert_eq!(new.open(&f, &moved, new.d), 987_654, "to ({n}, {d})");
            assert_eq!(open_checked(&new, &f, &moved, new.d), Ok(987_654));
        }
    }

    #[test]
    fn an_old_member_that_deals_a_bad_sub_sharing_is_found() {
        let old = Committee::new(9, 3);
        let new = Committee::new(11, 4);
        let f = Fp { p: P_KOALA };
        let mut r = rngs(12, b"reshare-cheat");
        let key = c_deal(&old, &f, 5, &mut r);
        for liar in 0..=old.d {
            assert_eq!(reshare(&old, &new, &f, &key, &mut r, Some(liar)), Err(liar));
        }
    }

    fn c_deal(c: &Committee, f: &Fp, v: u64, r: &mut [Stream]) -> Shared {
        c.deal(f, v, c.d, &mut r[0])
    }

    #[test]
    fn xor_of_two_shared_bits_is_their_xor_in_both_fields() {
        let c = Committee::new(9, 3);
        for f in [Fp { p: Q_KEM }, Fp { p: P_KOALA }] {
            let mut r = rngs(9, b"xor");
            for (a, b) in [(0u64, 0u64), (0, 1), (1, 0), (1, 1)] {
                let sa = c.deal(&f, a, c.d, &mut r[0]);
                let sb = c.deal(&f, b, c.d, &mut r[1]);
                assert_eq!(c.open(&f, &xor(&c, &f, &sa, &sb, &mut r).unwrap(), c.d), a ^ b);
            }
        }
    }
}

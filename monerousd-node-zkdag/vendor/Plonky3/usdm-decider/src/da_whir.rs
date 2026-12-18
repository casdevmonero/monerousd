// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ PERFECT-CHAIN B6 — ERASURE-CODED DATA AVAILABILITY BY THE PCS WE ALREADY RUN (docs/PERFECT-CHAIN-PLAN-20261122.md §22).
//!
//! A WHIR commitment IS a Reed–Solomon codeword of the committed data, at rate 1/4 under `CarrierParams::LIVE`
//! (`start_rate` 2), Merkle-committed; a WHIR opening at a Fiat–Shamir point proves the commitment is CLOSE to a real
//! codeword, which is exactly the property erasure-coded sampling needs and a plain chunk-Merkle root (`node::da`) lacks: a
//! producer cannot commit garbage that samples well but decodes to nothing. So a record payload's availability commitment
//! is the WHIR commitment of its bytes as field elements (3 bytes a KoalaBear word), and the producer proves proximity once
//! a block. A node then samples k codeword positions: if more than three quarters are withheld the data is lost, and each
//! sample lands on an available position with probability below 1/4, so k = 15 samples miss a withholding producer with
//! probability below 4^-15 < 10^-9 whatever the network's size.
//! PQ: Poseidon2 Merkle trees and WHIR (hash-based); KZG is refused (pre-quantum).
//! SCALE: the producer's work is one commitment and one opening of the payload; each node's per block is the bundle's
//! verify plus k samples — constant in the nodes, the height and the payments carried.
//! AI RESISTANT: (a) — the proximity is a proof every node checks; a sample is a Merkle opening.

use p3_challenger::{CanObserve, FieldChallenger};
use p3_field::PrimeCharacteristicRing;
use p3_multilinear_util::point::Point;
use serde::{Deserialize, Serialize};

use crate::hiding_decider::{Chl, Ea4, Fa4, Mmcs16};

/// ⭐ THE SALTS ARE PUBLIC: a payload is public data, and ANY node holding it must recompute the same codeword to answer a
/// sample (`sample`), so the commitment is a function of the payload alone. The money path's rounds draw private salts
/// (`light_commit::LightCommitProver::commit`); this one hides nothing, it proves availability.
const DA_SALT_SEED: u64 = 0xDA_5A_17_00;
/// ⭐ B6 (b) — THE TRANSCRIPT IS THE COMMITTED DOOR'S (`committed_air::challenger`, the permutation the SSA row runs,
/// `usdm_agg::ssa::SEED`), domain-separated by this word observed first, so a block's recursive root can verify the bundle
/// in circuit (`ledger_ssa::LightRoundSsa`) and no other round's transcript is this one's.
pub const DA_DOMAIN: u32 = 0x4441_5748; // "DAWH"
fn challenger(public_bind: &[Fa4]) -> Chl {
    let mut chl = crate::committed_air::challenger();
    chl.observe(Fa4::from_u32(DA_DOMAIN));
    for &f in public_bind {
        chl.observe(f);
    }
    chl
}
/// Bytes a field word carries (below 2^24 < p, so every byte string has one encoding).
pub const DA_WORD_BYTES: usize = 3;

fn payload_nvars(len: usize) -> usize {
    len.div_ceil(DA_WORD_BYTES).max(2).next_power_of_two().trailing_zeros() as usize
}

// Both representations share the word layout, including the short last word and column padding.
fn payload_column<T: Copy>(bytes: &[u8], zero: T, word: impl Fn(u32) -> T) -> (usize, Vec<T>) {
    const _: () = assert!(DA_WORD_BYTES == 3);
    let nvars = payload_nvars(bytes.len());
    let mut col = vec![zero; 1 << nvars];
    let mut chunks = bytes.chunks_exact(DA_WORD_BYTES);
    for (dst, c) in col.iter_mut().zip(chunks.by_ref()) {
        *dst = word(u32::from_le_bytes([c[0], c[1], c[2], 0]));
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut w = [0u8; 4];
        w[..tail.len()].copy_from_slice(tail);
        col[bytes.len() / DA_WORD_BYTES] = word(u32::from_le_bytes(w));
    }
    (nvars, col)
}

/// The payload as one column of `2^nvars` words: 3 bytes a word, little-endian, zero-padded. `nvars` is a function of the
/// payload's length alone (public: the record's fixed blob width).
#[must_use]
pub fn encode(bytes: &[u8]) -> (usize, Vec<Fa4>) {
    payload_column(bytes, Fa4::ZERO, Fa4::from_u32)
}

/// The availability bundle a block carries for its payload: one LIGHT ROUND (`light_commit`) over the payload's one column —
/// the commitment and the WHIR opening — and the payload polynomial's value at the transcript's point.
#[derive(Clone, Serialize, Deserialize)]
pub struct DaBundle {
    pub nvars: usize,
    pub round: crate::light_commit::LightRound,
    pub value: Ea4,
    /// ⭐ B6 piece 1 (audit layer 8) — `blake3` of the message's FRONTS PREFIX (its first [`FRONTS_SEGMENT_BYTES`]),
    /// observed after the commitment and before every point is drawn.
    pub fronts_digest: [u8; 32],
    /// The message's multilinear value at `(0^(nvars − FRONTS_VARS), r_F)`: the prefix's own value at `r_F`.
    pub fronts_value: Ea4,
}

/// ⭐ B6 piece 1 (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-AUDIT-20261123.md, layer 8) — THE FRONTS PREFIX: the first `2^FRONTS_VARS`
/// words of the committed message are a segment a node may hold WITHOUT the rest (the record's 256 note fronts and its real
/// count, laid out by the node, `block::da_notes_blob`). The bundle proves the segment's value at a point drawn after the
/// transcript observed its digest, so a node holding the segment checks it against the header root alone:
/// - a lying SERVER (a segment other than the committed one under the producer's digest) must find a blake3 collision;
/// - a lying PRODUCER (a digest of one segment, a commitment to another) must hit `MLE(S')(r_F) = MLE(S)(r_F)` at a point drawn
///   after both were fixed: probability ≤ FRONTS_VARS / |Ea4| (Schwartz–Zippel), and the WHIR opening holds the claim to C.
/// AI RESISTANT (a). SCALE: one blake3 of 12,288 B and 4,096 multiply-adds a block; constant in nodes, height and payments.
pub const FRONTS_VARS: usize = 12;
/// The prefix's bytes: `2^FRONTS_VARS` words of [`DA_WORD_BYTES`].
pub const FRONTS_SEGMENT_BYTES: usize = (1 << FRONTS_VARS) * DA_WORD_BYTES;

/// The digest the bundle binds: `blake3` over the message's first [`FRONTS_SEGMENT_BYTES`] (zero-padded).
#[must_use]
pub fn fronts_digest(bytes: &[u8]) -> [u8; 32] {
    let mut seg = vec![0u8; FRONTS_SEGMENT_BYTES];
    let n = bytes.len().min(FRONTS_SEGMENT_BYTES);
    seg[..n].copy_from_slice(&bytes[..n]);
    let mut h = blake3::Hasher::new();
    h.update(b"MUSD-da-fronts-v1");
    h.update(&seg);
    *h.finalize().as_bytes()
}

/// The digest as the transcript observes it: 3 bytes a word (11 words), the one spelling the native and the SSA verify share.
#[must_use]
pub fn digest_words(d: &[u8; 32]) -> Vec<Fa4> {
    d.chunks(DA_WORD_BYTES)
        .map(|c| {
            let mut w = [0u8; 4];
            w[..c.len()].copy_from_slice(c);
            Fa4::from_u32(u32::from_le_bytes(w))
        })
        .collect()
}

fn observe_digest(chl: &mut Chl, d: &[u8; 32]) {
    for w in digest_words(d) {
        chl.observe(w);
    }
}

fn fronts_point(nvars: usize, rf: &[Ea4]) -> Point<Ea4> {
    let mut v = vec![Ea4::ZERO; nvars - FRONTS_VARS];
    v.extend_from_slice(rf);
    Point::new(v)
}

fn commit_payload(bytes: &[u8], chl: &mut Chl) -> Option<(usize, crate::light_commit::LightCommitProver)> {
    let (nvars, col) = encode(bytes);
    let p = crate::light_commit::LightCommitProver::commit_public(vec![vec![col]], chl, DA_SALT_SEED)?;
    Some((nvars, p))
}

/// ⭐ THE PRODUCER: commit the payload and prove its proximity (`public_bind`: a fixed domain for the block's data root —
/// a bundle replayed under another block proves the same true statement about the same payload). `None` for an empty
/// payload or one past the light round's width.
#[must_use]
pub fn prove(bytes: &[u8], public_bind: &[Fa4]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        return None;
    }
    if crate::sim_double::armed() {
        return da_double_of(bytes, public_bind);
    }
    prove_real(bytes, public_bind)
}

/// [`prove`]'s real WHIR bundle, whatever the arm (the DA-DOUBLE measures the real length with it).
fn prove_real(bytes: &[u8], public_bind: &[Fa4]) -> Option<Vec<u8>> {
    let mut chl = challenger(public_bind);
    let (nvars, mut p) = commit_payload(bytes, &mut chl)?;
    if nvars < FRONTS_VARS {
        return None;
    }
    let fronts_digest = fronts_digest(bytes);
    observe_digest(&mut chl, &fronts_digest);
    let r: Vec<Ea4> = (0..nvars).map(|_| chl.sample_algebra_element()).collect();
    let value = p.eval_at(0, &[0], &Point::new(r), &mut chl)[0];
    let rf: Vec<Ea4> = (0..FRONTS_VARS).map(|_| chl.sample_algebra_element()).collect();
    let fronts_value = p.eval_at(0, &[0], &fronts_point(nvars, &rf), &mut chl)[0];
    let round = p.finish(&mut chl);
    postcard::to_allocvec(&DaBundle { nvars, round, value, fronts_digest, fronts_value }).ok()
}

/// ⭐ DA-DOUBLE (lane speed5-tests, 2026-12-09) — the simulator's double of the availability bundle, the shape of MINT-DOUBLE
/// (`whir_rec_block`) and SPARTAN-DOUBLE. Armed only in a `sim-double` test build ([`crate::sim_double::armed`], always `false` in
/// a node or wallet release). The producer computes exactly what the real bundle commits and the readers compare — the payload's
/// own commitment root (`commitment_root`, the same function a holder runs), its width `nvars` and its fronts digest — and skips
/// only the WHIR proximity rounds, and travels padded to the real bundle's measured length ([`DA_REAL_LEN`]). Every reader ([`verify`], [`verify_fronts`], [`bundle_root`], [`verify_sample`]) accepts the mark
/// only on an armed thread and refuses it everywhere else (fail closed). MEASURED why (12-09, 64e4ad9dc): the producer's
/// `da_bundle_of → prove → finish` was the fin-lock quick proof's hot frame; its CPU is lock-held, so the simulator charged it as
/// simulated time before every block left its producer, blocks reached the peer 70-100 simulated seconds late, the two nodes'
/// branches grew past the merge depth, and the fold reorganised 10-31 records deep from one fork point eleven times (A-F282's
/// open cause). AI RESISTANT: (b) a test instrument; soundness is never claimed from it. The real bundle's own pins
/// (`b6_*`) and every lying-prover test run unarmed and are unchanged.
const DA_DOUBLE_MARK: &[u8; 8] = b"DADOUBLE";

#[derive(Serialize, Deserialize)]
struct DaDouble {
    nvars: usize,
    root: [u8; 32],
    fronts_digest: [u8; 32],
}

fn da_double_of(bytes: &[u8], public_bind: &[Fa4]) -> Option<Vec<u8>> {
    let nvars = payload_nvars(bytes.len());
    if nvars < FRONTS_VARS {
        return None;
    }
    let root = commitment_root(bytes)?;
    let mut out = DA_DOUBLE_MARK.to_vec();
    out.extend(postcard::to_allocvec(&DaDouble { nvars, root, fronts_digest: fronts_digest(bytes) }).ok()?);
    // ⭐ THE REAL WIRE LENGTH, WITH NO REAL PROVE (lane speed5-tests, 2026-12-11; user that day: "why does da real len need a real
    // prover run?" and "a pass on there is a pass for real users holding real value"): the double travels padded to the real
    // bundle's length at its width ([`DA_REAL_LEN`], a constant the contract pin measured from the real prover), so a block crosses
    // the simulated wire at its real weight and the simulator never proves to learn it. The bind moves the transcript's draws,
    // never the bundle's shape.
    let _ = public_bind;
    if let Some(len) = da_real_len(nvars) {
        if out.len() < len {
            out.resize(len, 0);
        }
    }
    Some(out)
}

/// The real bundle's length at each payload width the chain lays (the node lays ONE: `block::da_nvars()`, its fixed blob of cover
/// and real note fronts, which read as random bytes). MEASURED by the node pin
/// `harness::netsim::tests::da_double_travels_at_the_real_bundles_length_at_the_chains_width` from the real prover on a random blob
/// of that width (the WHIR opening's words are value-sized varints, so a zero blob would weigh less than a real one); that pin
/// turns red the day the bundle's shape changes. A width outside the table carries the double's own bytes.
pub const DA_REAL_LEN: &[(usize, usize)] = &[(17, 75_411)]; // MEASURED 2026-12-11 by the pin below: 75,411 B in 115 ms

/// The real bundle's length at payload width `nvars` (see [`DA_REAL_LEN`]); `None` for a width the table does not hold.
#[must_use]
pub fn da_real_len(nvars: usize) -> Option<usize> {
    DA_REAL_LEN.iter().find(|(n, _)| *n == nvars).map(|(_, l)| *l)
}

/// A DA-DOUBLE bundle, read only on an armed thread: `Some(Ok(double))` for a well-formed one there, `Some(Err(()))` for the mark
/// anywhere else or malformed (the caller refuses), `None` when the bytes carry no mark (a real bundle).
fn da_double(bundle: &[u8]) -> Option<Result<DaDouble, ()>> {
    let rest = bundle.strip_prefix(DA_DOUBLE_MARK.as_slice())?;
    if !crate::sim_double::armed() {
        return Some(Err(()));
    }
    Some(postcard::take_from_bytes::<DaDouble>(rest).map(|(d, _)| d).map_err(|_| ()))
}

/// ⭐ EVERY NODE: the bundle commits a payload of `nvars` (the record's public width) and its commitment is close to a
/// codeword — the round's opening at the transcript's own point verifies. Fail-closed on anything else.
#[must_use]
pub fn verify(bytes: &[u8], nvars: usize, public_bind: &[Fa4]) -> bool {
    if let Some(d) = da_double(bytes) {
        return d.is_ok_and(|d| d.nvars == nvars && nvars >= FRONTS_VARS);
    }
    verified(bytes, nvars, public_bind).is_some()
}

/// The one verify: the bundle and its fronts point `r_F`, or `None`.
fn verified(bytes: &[u8], nvars: usize, public_bind: &[Fa4]) -> Option<(DaBundle, Vec<Ea4>)> {
    let b = postcard::from_bytes::<DaBundle>(bytes).ok()?;
    if b.nvars != nvars || nvars < FRONTS_VARS {
        return None;
    }
    let mut chl = challenger(public_bind);
    let mut v = crate::light_commit::LightCommitVerifier::begin(&[(nvars, 1)], &b.round, &mut chl)?;
    observe_digest(&mut chl, &b.fronts_digest);
    let r: Vec<Ea4> = (0..nvars).map(|_| chl.sample_algebra_element()).collect();
    v.add_claim_at(0, &[0], &[b.value], &Point::new(r), &mut chl);
    let rf: Vec<Ea4> = (0..FRONTS_VARS).map(|_| chl.sample_algebra_element()).collect();
    v.add_claim_at(0, &[0], &[b.fronts_value], &fronts_point(nvars, &rf), &mut chl);
    v.finish(&mut chl).then_some((b, rf))
}

/// ⭐ B6 piece 1 — A NODE HOLDING ONLY THE FRONTS PREFIX: the bundle verifies (proximity and both claims) AND `segment` (the
/// message's first [`FRONTS_SEGMENT_BYTES`], zero-padded) is the committed one — its digest is the bundle's and its
/// multilinear value at the bundle's `r_F` is the bundle's claim. Fail-closed on anything else.
#[must_use]
pub fn verify_fronts(bundle: &[u8], nvars: usize, public_bind: &[Fa4], segment: &[u8]) -> bool {
    if segment.len() > FRONTS_SEGMENT_BYTES {
        return false;
    }
    if let Some(d) = da_double(bundle) {
        return d.is_ok_and(|d| d.nvars == nvars && nvars >= FRONTS_VARS && fronts_digest(segment) == d.fronts_digest);
    }
    let Some((b, rf)) = verified(bundle, nvars, public_bind) else { return false };
    if fronts_digest(segment) != b.fronts_digest {
        return false;
    }
    let mut padded = segment.to_vec();
    padded.resize(FRONTS_SEGMENT_BYTES, 0);
    let (_, col) = encode(&padded);
    p3_multilinear_util::poly::Poly::new(col).eval_base(&Point::new(rf)) == b.fronts_value
}

#[cfg(all(test, feature = "sim-double"))]
std::thread_local! {
    // Count entries even on a warm cache. Another test can populate it before the sampler runs.
    static DIM_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The committed matrices' dimensions at a payload width and the number of sample positions: a public function of
/// `nvars` (an all-zero payload's codeword), computed once a width and kept (a handful of widths exist).
#[must_use]
pub fn sample_dims(nvars: usize) -> (Vec<p3_matrix::Dimensions>, usize) {
    #[cfg(all(test, feature = "sim-double"))]
    DIM_READS.with(|n| n.set(n.get() + 1));
    static DIMS: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<usize, (Vec<p3_matrix::Dimensions>, usize)>>> =
        std::sync::OnceLock::new();
    let m = DIMS.get_or_init(Default::default);
    if let Some(d) = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&nvars) {
        return d.clone();
    }
    let zero = vec![0u8; (1usize << nvars) * DA_WORD_BYTES];
    let d = commit_payload(&zero, &mut challenger(&[])).map(|(_, p)| p.position_dims()).unwrap_or_default();
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(nvars, d.clone());
    d
}

/// ⭐ A HOLDER ANSWERS A SAMPLE: codeword position `index` of the payload it holds, with its Merkle path.
#[must_use]
pub fn sample(bytes: &[u8], index: usize) -> Option<Vec<u8>> {
    #[cfg(feature = "sim-double")]
    if crate::sim_double::armed() {
        return commit_double::DoubleCommit::of(bytes)?.open(index);
    }
    let (_, p) = commit_payload(bytes, &mut challenger(&[]))?;
    postcard::to_allocvec(&p.open_position(index)?).ok()
}

/// ⭐ A SAMPLER CHECKS IT: the opened position is the commitment's own (a Merkle opening against the bundle's root).
#[must_use]
pub fn verify_sample(bundle: &[u8], index: usize, sample: &[u8]) -> bool {
    if let Some(d) = da_double(bundle) {
        return d.is_ok_and(|d| verify_sample_at_root(&d.root, d.nvars, index, sample));
    }
    let Ok(b) = postcard::from_bytes::<DaBundle>(bundle) else { return false };
    let Ok(op) = postcard::from_bytes::<p3_commit::BatchOpening<Fa4, Mmcs16>>(sample) else { return false };
    let (dims, positions) = sample_dims(b.nvars);
    if index >= positions {
        return false;
    }
    crate::light_commit::LightCommitVerifier::verify_position(&[(b.nvars, 1)], &b.round.commitment, &dims, index, &op)
}

/// ⭐ B6 — the codeword positions a payload of `nvars` commits: what a sampler draws its indices below.
#[must_use]
pub fn positions(nvars: usize) -> usize {
    // A-F331. An armed sampler needs only the range. At these widths the one payload
    // column stacks without padding. CodewordRows::new expands its degree bound by
    // the light round's inverse rate. Keep the full range, including repeated rows
    // of the commitment double, without committing a zero payload in each process.
    #[cfg(feature = "sim-double")]
    if crate::sim_double::armed()
        && (FRONTS_VARS..=crate::light_commit::LIGHT_FAST_MAX_ARITY).contains(&nvars)
    {
        return rows_needed(nvars) << crate::light_commit::light_params(nvars).start_rate;
    }
    sample_dims(nvars).1
}

/// ⭐ B6 — the commitment a header root names (the inverse of [`root_of_commitment`]). `None` for a lane past the field.
#[must_use]
pub fn commitment_of_root(root: &[u8; 32]) -> Option<<Mmcs16 as p3_commit::Mmcs<Fa4>>::Commitment> {
    use p3_field::PrimeField32;
    let mut lanes = [Fa4::ZERO; 8];
    for (i, l) in lanes.iter_mut().enumerate() {
        let v = u32::from_le_bytes(root[4 * i..4 * i + 4].try_into().ok()?);
        if v >= Fa4::ORDER_U32 {
            return None;
        }
        *l = Fa4::new(v);
    }
    Some(p3_symmetric::MerkleCap::new(vec![lanes]))
}

/// ⭐ B6 — A SAMPLER'S CHECK with the header root alone (no bundle, no payload): position `index` of the codeword the root
/// commits opens to `sample`. The bundle's proximity proof (checked at admission) is what makes this mean recoverable.
#[must_use]
pub fn verify_sample_at_root(root: &[u8; 32], nvars: usize, index: usize, sample: &[u8]) -> bool {
    #[cfg(feature = "sim-double")]
    if let Some(v) = commit_double::verify(root, nvars, index, sample) {
        return v; // a DA-COMMIT-DOUBLE row: checked only on an armed thread, refused everywhere else
    }
    let Some(c) = commitment_of_root(root) else { return false };
    let Ok(op) = postcard::from_bytes::<p3_commit::BatchOpening<Fa4, Mmcs16>>(sample) else { return false };
    let (dims, positions) = sample_dims(nvars);
    if index >= positions {
        return false;
    }
    crate::light_commit::LightCommitVerifier::verify_position(&[(nvars, 1)], &c, &dims, index, &op)
}

/// ⭐ B6 — A HOLDER'S COMMITTED PAYLOAD, kept to answer many samples with one commit (a node memoizes a few).
pub struct Holder(HolderKind);

enum HolderKind {
    Real(std::sync::Arc<crate::light_commit::LightCommitProver>),
    /// The simulator's DA-COMMIT-DOUBLE ([`commit_double`]), built only on an armed thread of a `sim-double` test build.
    #[cfg(feature = "sim-double")]
    Double(std::sync::Arc<commit_double::DoubleCommit>),
}

impl Holder {
    /// Commit the payload once.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Option<Self> {
        #[cfg(feature = "sim-double")]
        {
            if crate::sim_double::armed() {
                return commit_double::DoubleCommit::of(bytes).map(|d| Self(HolderKind::Double(std::sync::Arc::new(d))));
            }
            return sim_shared_commit(bytes).map(|p| Self(HolderKind::Real(p)));
        }
        #[cfg(not(feature = "sim-double"))]
        commit_payload(bytes, &mut challenger(&[])).map(|(_, p)| Self(HolderKind::Real(std::sync::Arc::new(p))))
    }

    /// Position `index` and its Merkle path, as [`sample`] answers.
    #[must_use]
    pub fn sample(&self, index: usize) -> Option<Vec<u8>> {
        match &self.0 {
            HolderKind::Real(p) => postcard::to_allocvec(&p.open_position(index)?).ok(),
            #[cfg(feature = "sim-double")]
            HolderKind::Double(d) => d.open(index),
        }
    }

    /// The real commitment this holder keeps; `None` for the simulator's double.
    #[must_use]
    pub fn real(&self) -> Option<&std::sync::Arc<crate::light_commit::LightCommitProver>> {
        match &self.0 {
            HolderKind::Real(p) => Some(p),
            #[cfg(feature = "sim-double")]
            HolderKind::Double(_) => None,
        }
    }
}

/// ⭐ DA-COMMIT-DOUBLE (lane speed5-tests, 2026-12-11) — the simulator's double of the payload COMMITMENT, the last real DA work a
/// simulated block paid after DA-DOUBLE (the bundle) and the one-commit memo. MEASURED (the `sample` files of every slow test of the
/// ecosystem run of 203bccf6f, 2026-12-11): `commit_payload` was the largest compute frame (16,265 inclusive samples, through
/// `block::da_notes_root_of → commitment_root` in `begin_produce` and the peer's header check) and Poseidon2's permutation the
/// largest self time (about half of all non-waiting samples), the codeword's DFT and its Poseidon2 Merkle tree on every block.
///
/// WHAT IT KEEPS, reader by reader (each held by `tests::da_commit_double_*`, armed against unarmed on one payload):
/// - [`commitment_root`]: a pure function of the bytes (blake3 over the payload's rows), so a producer's lying header root is
///   refused by the peer's recomputation exactly as before; eight canonical lanes, so [`commitment_of_root`] reads it.
/// - [`Holder::sample`] / [`sample`] and [`verify_sample_at_root`]: position `i` opens row `i mod n` of the payload (`n` =
///   [`rows_needed`]) with its Merkle path; a wrong row, path, index or root is refused.
/// - [`reconstruct`]: the payload back from rows covering every residue mod `n`, re-committed to the root. Stricter than the real
///   decoder (any `n` rows), never looser: a reconstruction the double admits, the real code admits; the node asks rows in
///   contiguous pages from position 0 (`da.rs` `da_rebuild_asks`), so its first `n` rows cover every residue.
/// - [`positions`] and [`rows_needed`]: unchanged (the real codeword's shape).
/// WHAT IT DROPS: the Reed–Solomon redundancy (rows past `n` repeat rows below it) and Poseidon2; both are proven by the real
/// commitment's own pins (`b6_*`), which run unarmed. A sample carries [`commit_double::ROW_MARK`], so an unarmed reader refuses it
/// (fail closed), as DA-DOUBLE's bundle mark does. Test builds of the simulator only (feature `sim-double`, armed per thread); a
/// node's or a wallet's release has none of it. AI RESISTANT: (b) a test instrument; soundness is never claimed from it.
/// cons: none — nothing is persisted and no store is added: a double holder lives only where a real one did (the node's bounded
/// holder memo, `da.rs` `da_holder_memo`), and its size is f(the fixed blob width), never f(history): 2^17 words (512 KiB) and
/// 2^15 hashes (1 MiB) at the record's shape, under the real codeword and Poseidon2 tree it replaces.
#[cfg(feature = "sim-double")]
mod commit_double {
    use super::{payload_column, positions, rows_needed, Fa4};
    use p3_field::PrimeField32;

    // Every packed word is already canonical. Keep only the u32 column in the simulator.
    const _: () = assert!((1u32 << (8 * super::DA_WORD_BYTES)) < Fa4::ORDER_U32);

    /// The first bytes of a double's row opening: no real opening starts with them (a postcard `BatchOpening` starts with a
    /// varint count of 1).
    pub(super) const ROW_MARK: &[u8; 8] = b"DADBLROW";

    // One pair of public domains per tree or opening. reset() preserves only the
    // domain, so rows and siblings never inherit a previous message. No state
    // is retained between requests, forks or restarts.
    struct TreeHashes {
        leaves: blake3::Hasher,
        parents: blake3::Hasher,
    }

    impl TreeHashes {
        fn new() -> Self {
            Self {
                leaves: blake3::Hasher::new_derive_key("MUSD da commit double leaf v1"),
                parents: blake3::Hasher::new_derive_key("MUSD da commit double node v1"),
            }
        }

        // Both callers use the first fold's fixed width. Pack one complete
        // row on the stack and feed the same little-endian bytes in one call.
        fn leaf(&mut self, word: impl Fn(usize) -> u32) -> [u8; 32] {
            let mut bytes = [0u8; 4 * ROW_WORDS];
            for (c, dst) in bytes.chunks_exact_mut(4).enumerate() {
                dst.copy_from_slice(&word(c).to_le_bytes());
            }
            *self.leaves.reset().update(&bytes).finalize().as_bytes()
        }

        fn node(&mut self, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            *self.parents.reset().update(a).update(b).finalize().as_bytes()
        }
    }

    /// 32 bytes as eight canonical lanes (each below the field order), the shape of a real header root.
    fn canonical(d: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..8 {
            let mut w = [0u8; 4];
            w.copy_from_slice(&d[4 * i..4 * i + 4]);
            out[4 * i..4 * i + 4].copy_from_slice(&(u32::from_le_bytes(w) % Fa4::ORDER_U32).to_le_bytes());
        }
        out
    }

    const ROW_WORDS: usize = 1 << crate::light_commit::LIGHT_COMMIT_PARAMS.first_fold;

    /// The row width (`2^first_fold` words) and `n` at a payload width; `None` below the first fold.
    fn shape(nvars: usize) -> Option<(usize, usize)> {
        let f = crate::light_commit::LIGHT_COMMIT_PARAMS.first_fold;
        (nvars >= f).then(|| (ROW_WORDS, rows_needed(nvars)))
    }

    /// One payload's rows (row `j` = words `c·n + j` for every column `c`, the real table's layout) and their Merkle levels.
    pub(super) struct DoubleCommit {
        nvars: usize,
        n: usize,
        width: usize,
        words: Vec<u32>,
        levels: Vec<Vec<[u8; 32]>>,
    }

    impl DoubleCommit {
        pub(super) fn of(bytes: &[u8]) -> Option<Self> {
            let (nvars, words) = payload_column(bytes, 0u32, |v| v);
            let (width, n) = shape(nvars)?;
            let mut hashes = TreeHashes::new();
            let mut level: Vec<[u8; 32]> = (0..n)
                .map(|j| hashes.leaf(|c| words[c * n + j]))
                .collect();
            let mut levels = Vec::new();
            while level.len() > 1 {
                let next = level.chunks_exact(2).map(|c| hashes.node(&c[0], &c[1])).collect();
                levels.push(std::mem::replace(&mut level, next));
            }
            levels.push(level);
            Some(Self { nvars, n, width, words, levels })
        }

        pub(super) fn root(&self) -> Option<[u8; 32]> {
            self.levels.last()?.first().map(canonical)
        }

        pub(super) fn open(&self, index: usize) -> Option<Vec<u8>> {
            if index >= positions(self.nvars) {
                return None;
            }
            let mut j = index % self.n;
            let row: Vec<u32> = (0..self.width).map(|c| self.words[c * self.n + j]).collect();
            let mut path = Vec::with_capacity(self.levels.len());
            for lvl in &self.levels[..self.levels.len() - 1] {
                path.push(*lvl.get(j ^ 1)?);
                j >>= 1;
            }
            let mut out = ROW_MARK.to_vec();
            out.extend(postcard::to_allocvec(&(row, path)).ok()?);
            Some(out)
        }
    }

    #[test]
    fn row_and_parent_hashes_match_fresh_contexts_at_every_level() {
        for len in [48, 49, 193, 4096, 393216] {
            let bytes: Vec<u8> = (0..len).map(|i: usize| (i * 71 + (i >> 8)) as u8).collect();
            let tree = DoubleCommit::of(&bytes).expect("a payload with enough words for one row");
            let mut level: Vec<_> = (0..tree.n)
                .map(|j| {
                    let mut h = blake3::Hasher::new_derive_key("MUSD da commit double leaf v1");
                    for c in 0..tree.width {
                        h.update(&tree.words[c * tree.n + j].to_le_bytes());
                    }
                    *h.finalize().as_bytes()
                })
                .collect();
            for actual in &tree.levels {
                assert_eq!(&level, actual);
                if level.len() > 1 {
                    level = level.chunks_exact(2).map(|pair| {
                        let mut h = blake3::Hasher::new_derive_key("MUSD da commit double node v1");
                        *h.update(&pair[0]).update(&pair[1]).finalize().as_bytes()
                    }).collect();
                }
            }
            assert_eq!(level.len(), 1);
            assert_eq!(tree.root(), Some(canonical(&level[0])));
        }
    }

    /// The row a double opening carries, when it verifies at `index` against `root`; `None` for anything else. Read only on an
    /// armed thread.
    fn verified_row(root: &[u8; 32], nvars: usize, index: usize, sample: &[u8]) -> Option<Vec<u32>> {
        let rest = sample.strip_prefix(ROW_MARK.as_slice())?;
        if !crate::sim_double::armed() || index >= positions(nvars) {
            return None;
        }
        let (width, n) = shape(nvars)?;
        let (row, path) = postcard::from_bytes::<(Vec<u32>, Vec<[u8; 32]>)>(rest).ok()?;
        if row.len() != width || path.len() != n.trailing_zeros() as usize || row.iter().any(|w| *w >= Fa4::ORDER_U32) {
            return None;
        }
        let mut j = index % n;
        let mut hashes = TreeHashes::new();
        let mut h = hashes.leaf(|c| row[c]);
        for s in &path {
            h = if j & 1 == 0 { hashes.node(&h, s) } else { hashes.node(s, &h) };
            j >>= 1;
        }
        (canonical(&h) == *root).then_some(row)
    }

    /// `Some(verdict)` for a double opening (refused unless this thread is armed), `None` for bytes that carry no mark.
    pub(super) fn verify(root: &[u8; 32], nvars: usize, index: usize, sample: &[u8]) -> Option<bool> {
        sample.starts_with(ROW_MARK).then(|| verified_row(root, nvars, index, sample).is_some())
    }

    /// The payload's `2^nvars · 3` bytes from verified rows covering every residue mod `n`, re-committed to `root`.
    pub(super) fn reconstruct(root: &[u8; 32], nvars: usize, samples: &[(usize, Vec<u8>)]) -> Option<Vec<u8>> {
        let (width, n) = shape(nvars)?;
        let mut held: Vec<Option<Vec<u32>>> = vec![None; n];
        for (i, s) in samples {
            if held[*i % n].is_none() {
                held[*i % n] = verified_row(root, nvars, *i, s);
            }
        }
        let mut bytes = Vec::with_capacity((width * n) * super::DA_WORD_BYTES);
        for c in 0..width {
            for r in &held {
                let v = *r.as_ref()?.get(c)?;
                if v >= 1 << (8 * super::DA_WORD_BYTES) {
                    return None; // a word no byte string encodes
                }
                bytes.extend_from_slice(&v.to_le_bytes()[..super::DA_WORD_BYTES]);
            }
        }
        (super::commitment_root(&bytes).as_ref() == Some(root)).then_some(bytes)
    }
}

/// ⭐ B6 piece 4 — the rows a reconstruction needs: one column polynomial's degree bound, `2^(nvars − first_fold)` (an eighth of
/// the codeword's rows at the record's shape, MEASURED 2^13 of 2^16).
#[must_use]
pub fn rows_needed(nvars: usize) -> usize {
    1 << nvars.saturating_sub(crate::light_commit::LIGHT_COMMIT_PARAMS.first_fold)
}

/// ⭐⭐ PERFECT-CHAIN B6 piece 4 (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-AUDIT-20261123.md, layer 9) — RECONSTRUCTION: the
/// committed message from ANY quarter of its codeword's rows, checked against the header root alone.
///
/// READ: row i of the codeword evaluates every one of the `2^f` column polynomials at `ω^i`, `ω` of order `2^(k+ρ)`
/// (`sumcheck/src/commit.rs:195`), and column c of the Prefix-order table holds message words `c·2^k .. c·2^k + 2^k − 1`
/// (`commit.rs:172`). So with `S` the rows held (`|S| ≥ 2^k`) and `E` the rest, `Z = Π_{e∈E}(x − ω^e)`: `f·Z` is known at every
/// `ω^i` (zero on E), one IDFT gives its coefficients (degree `< 2^k + |E| ≤ 2^(k+ρ)`), and `f = (f·Z)/Z` on a coset off the
/// domain (two coset DFTs and one coset IDFT). Every sample is verified against `root` before it is used (a lying sample is
/// dropped, never decoded), and the decoded message must re-commit to `root`, so nothing but the committed message is ever
/// returned — whatever the samples, and whatever this reading of the layout. Returns the message's `2^nvars · 3` bytes.
/// AI RESISTANT (a): a Merkle opening per sample and the root's recomputation. SCALE: `O(|S|·|E|)` products for the locator
/// (≤ 2^28 at 2^15 rows) and `3 · 2^f` DFTs of `2^(k+ρ)` points; no term in nodes or height.
#[must_use]
pub fn reconstruct(root: &[u8; 32], nvars: usize, samples: &[(usize, Vec<u8>)]) -> Option<Vec<u8>> {
    use p3_dft::TwoAdicSubgroupDft;
    use p3_field::{Field, PrimeField32, TwoAdicField};
    #[cfg(feature = "sim-double")]
    if crate::sim_double::armed() {
        return commit_double::reconstruct(root, nvars, samples);
    }
    let f = crate::light_commit::LIGHT_COMMIT_PARAMS.first_fold;
    if nvars < f || nvars < FRONTS_VARS {
        return None;
    }
    let log_k = nvars - f;
    // MEASURED (b6_p4_read_the_codeword_layout): the round's start rate is the light round's own for this arity (`light_params`),
    // 2^16 rows at the record's 2^17 words — rate 1/8, not `LIGHT_COMMIT_PARAMS.start_rate`'s 1/4 — so the rows are read from the
    // commitment's own dimensions
    let (dims, positions) = sample_dims(nvars);
    if !positions.is_power_of_two() || dims.first().map(|d| d.width) != Some(1 << f) {
        return None; // the codeword is not the shape this decoder reads: fail closed, never a guess
    }
    let log_h = positions.trailing_zeros() as usize;
    if log_h < log_k {
        return None;
    }
    let (n, big) = (1usize << log_k, 1usize << log_h);
    let mut rows: std::collections::BTreeMap<usize, Vec<Fa4>> = std::collections::BTreeMap::new();
    for (i, smp) in samples {
        if *i >= big || rows.contains_key(i) || !verify_sample_at_root(root, nvars, *i, smp) {
            continue;
        }
        let Ok(op) = postcard::from_bytes::<p3_commit::BatchOpening<Fa4, Mmcs16>>(smp) else { continue };
        if let Some(vals) = op.opened_values.first().filter(|v| v.len() == 1 << f) {
            rows.insert(*i, vals.clone());
        }
    }
    if rows.len() < n {
        return None;
    }
    // exactly the rows the degree bound needs (the locator costs |S|·|E|: the fewest held rows are the cheapest)
    while rows.len() > n {
        rows.pop_last();
    }
    let omega = Fa4::two_adic_generator(log_h);
    let pts: Vec<Fa4> = omega.powers().take(big).collect();
    let erased: Vec<usize> = (0..big).filter(|i| !rows.contains_key(i)).collect();
    let mut z = vec![Fa4::ZERO; big];
    for (&i, _) in &rows {
        let mut p = Fa4::ONE;
        for &e in &erased {
            p *= pts[i] - pts[e];
        }
        z[i] = p;
    }
    let dft = p3_dft::Radix2Dit::<Fa4>::default();
    let shift = Fa4::GENERATOR;
    let zc = dft.idft(z.clone());
    let ze_inv = p3_field::batch_multiplicative_inverse(&dft.coset_dft(zc, shift));
    let mut words = vec![Fa4::ZERO; 1 << nvars];
    for c in 0..1usize << f {
        let g: Vec<Fa4> = (0..big).map(|i| rows.get(&i).map_or(Fa4::ZERO, |r| r[c] * z[i])).collect();
        let ge = dft.coset_dft(dft.idft(g), shift);
        let fe: Vec<Fa4> = ge.iter().zip(&ze_inv).map(|(a, b)| *a * *b).collect();
        let coeffs = dft.coset_idft(fe, shift);
        if coeffs[n..].iter().any(|x| *x != Fa4::ZERO) {
            return None; // not a codeword of degree < 2^k on the held rows
        }
        words[c * n..(c + 1) * n].copy_from_slice(&coeffs[..n]);
    }
    let mut bytes = Vec::with_capacity(words.len() * DA_WORD_BYTES);
    for w in &words {
        let v = w.as_canonical_u32();
        if v >= 1 << (8 * DA_WORD_BYTES) {
            return None; // a word no byte string encodes
        }
        bytes.extend_from_slice(&v.to_le_bytes()[..DA_WORD_BYTES]);
    }
    (commitment_root(&bytes).as_ref() == Some(root)).then_some(bytes)
}

/// ⭐ PERFECT-CHAIN B6 — THE HEADER'S DATA ROOT: a WHIR commitment's eight lanes as 32 canonical little-endian bytes
/// (injective: each lane is below the field order). The block's `output_notes_root` from the upgrade; every node reads it
/// from the bundle (`bundle_root`), a holder recomputes it from bytes (`commitment_root`), and the two are one value
/// (`b6_a_holders_root_is_the_bundles`).
#[must_use]
/// `None` unless the cap is the one digest this DA tree commits (cap height 0, `Mmcs16::new(.., 0, ..)`).
pub fn root_of_commitment(c: &<Mmcs16 as p3_commit::Mmcs<Fa4>>::Commitment) -> Option<[u8; 32]> {
    use p3_field::PrimeField32;
    let cap: &[[Fa4; 8]] = c.as_ref();
    let [lanes] = cap else { return None };
    let mut out = [0u8; 32];
    for (i, l) in lanes.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&l.as_canonical_u32().to_le_bytes());
    }
    Some(out)
}

/// ⭐ B6 — A HOLDER'S ROOT: the committed codeword of the payload it holds (public salts), as the header root. One commit, no
/// opening. cons: one DFT and one Merkle tree of the payload per call; the node memoizes it per record.
#[must_use]
pub fn commitment_root(bytes: &[u8]) -> Option<[u8; 32]> {
    // ⭐ DA-ROOT MEMO (lane speed5-tests, 2026-12-09) — the root is a pure function of the payload (public salts, a fresh
    // challenger whose state is discarded), and in ONE simulator process every node recomputes it for every block (the producer's
    // part roots and notes root, each peer's header check): MEASURED (`sample` of a slash quick proof, 12-09) `commit_payload` was
    // ~40% of the step thread. Remembered by a blake3 of the payload, bounded (256 payloads); test builds of the simulator only
    // (feature `sim-double`, never a node's build). A different payload never shares a key.
    #[cfg(feature = "sim-double")]
    {
        type Memo = std::sync::Mutex<std::collections::VecDeque<([u8; 32], Option<[u8; 32]>)>>;
        static MEMO: std::sync::OnceLock<Memo> = std::sync::OnceLock::new();
        const MEMO_MAX: usize = 256;
        // an armed thread's root is the double's (DA-COMMIT-DOUBLE): its key is its own, so a real pin in the same binary never
        // reads a double's root, nor a simulated node a real one
        let key = if crate::sim_double::armed() {
            *blake3::Hasher::new_derive_key("MUSD da commit double root key v1").update(bytes).finalize().as_bytes()
        } else {
            *blake3::hash(bytes).as_bytes()
        };
        let memo = MEMO.get_or_init(Default::default);
        if let Some(r) = memo.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().find(|(k, _)| *k == key).map(|(_, r)| *r) {
            return r;
        }
        let r = commitment_root_uncached(bytes);
        let mut m = memo.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        m.push_back((key, r));
        while m.len() > MEMO_MAX {
            m.pop_front();
        }
        return r;
    }
    #[cfg(not(feature = "sim-double"))]
    commitment_root_uncached(bytes)
}

/// [`commitment_root`] computed: one commit of the payload.
fn commitment_root_uncached(bytes: &[u8]) -> Option<[u8; 32]> {
    #[cfg(feature = "sim-double")]
    {
        if crate::sim_double::armed() {
            return commit_double::DoubleCommit::of(bytes)?.root();
        }
        return root_of_commitment(sim_shared_commit(bytes)?.commitment());
    }
    #[cfg(not(feature = "sim-double"))]
    {
        let (_, p) = commit_payload(bytes, &mut challenger(&[]))?;
        root_of_commitment(p.commitment())
    }
}

/// ⭐ ONE COMMIT A PAYLOAD IN THE SIMULATOR (lane speed5-tests, 2026-12-11) — the public-salt commitment of a payload is a pure
/// function of its bytes, and in ONE simulator process every simulated node commits the same block's payload: the producer, each
/// peer's header check ([`commitment_root`]) and each serve of a sample ([`Holder::of`]). This keeps the commitment itself, shared by
/// both, and a payload being committed is committed ONCE: a second caller waits for the first's result (an in-flight cell, never a
/// second build). MEASURED (`sample` of the eclipse quick proof in the ecosystem run of fab46a808, 2026-12-11): five node threads
/// stood at once in `commit_salted < commit_payload < commitment_root < block::da_notes_root_of`, all of them on one block, and a
/// sixth in `Holder::sample` built the same commitment again. Test builds of the simulator only (feature `sim-double`, never a node's
/// build); bounded ([`SIM_COMMITS`] commitments, each a codeword and its Merkle tree); a different payload never shares a key
/// (blake3 of its bytes). The commitment, its root and every opening are the real ones, byte for byte.
#[cfg(feature = "sim-double")]
const SIM_COMMITS: usize = 8;

#[cfg(feature = "sim-double")]
type SharedCommit = std::sync::Arc<std::sync::OnceLock<Option<std::sync::Arc<crate::light_commit::LightCommitProver>>>>;

#[cfg(feature = "sim-double")]
static SIM_COMMIT_BUILDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The key of each payload [`sim_shared_commit`] built, in this test binary: a pin counts ITS payload's builds, so another test
/// committing at the same time (the global [`SIM_COMMIT_BUILDS`] counts those too) never moves its count. Test builds only.
#[cfg(all(test, feature = "sim-double"))]
static SIM_COMMIT_BUILT: std::sync::Mutex<Vec<[u8; 32]>> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "sim-double")]
fn sim_shared_commit(bytes: &[u8]) -> Option<std::sync::Arc<crate::light_commit::LightCommitProver>> {
    type Memo = std::sync::Mutex<std::collections::VecDeque<([u8; 32], SharedCommit)>>;
    static MEMO: std::sync::OnceLock<Memo> = std::sync::OnceLock::new();
    let key = *blake3::hash(bytes).as_bytes();
    let cell = {
        let mut m = MEMO.get_or_init(Default::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(c) = m.iter().find(|(k, _)| *k == key).map(|(_, c)| c.clone()) {
            c
        } else {
            let c = SharedCommit::default();
            m.push_back((key, c.clone()));
            while m.len() > SIM_COMMITS {
                m.pop_front();
            }
            c
        }
    };
    cell.get_or_init(|| {
        SIM_COMMIT_BUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        SIM_COMMIT_BUILT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(key);
        commit_payload(bytes, &mut challenger(&[])).map(|(_, p)| std::sync::Arc::new(p))
    })
    .clone()
}

/// ⭐ B6 — WHAT A BUNDLE COMMITS: `(nvars, root)`, read without the payload (a sampler admits a block by this and the bundle's
/// proof, `verify`). `None` for bytes that are not a bundle.
#[must_use]
pub fn bundle_root(bundle: &[u8]) -> Option<(usize, [u8; 32])> {
    if let Some(d) = da_double(bundle) {
        return d.ok().map(|d| (d.nvars, d.root));
    }
    let b = postcard::from_bytes::<DaBundle>(bundle).ok()?;
    Some((b.nvars, root_of_commitment(&b.round.commitment)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_words_match_the_padded_bytes() {
        use p3_field::PrimeField32;
        for len in [0usize, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 48, 49, 196607, 196608, 196609, 393216] {
            let mut bytes: Vec<_> = (0..len).map(|i| 255 - (i % 251) as u8).collect();
            let (vars, fields) = encode(&bytes);
            let (width, words) = payload_column(&bytes, 0u32, |v| v);
            assert_eq!(width, vars);
            assert_eq!(words.len(), len.div_ceil(3).max(2).next_power_of_two());
            assert_eq!(words.len(), 1 << vars);
            assert!(fields.iter().map(PrimeField32::as_canonical_u32).eq(words.iter().copied()));
            bytes.resize(3 * words.len(), 0);
            for (word, chunk) in words.iter().zip(bytes.chunks_exact(3)) {
                assert_eq!(word.to_le_bytes(), [chunk[0], chunk[1], chunk[2], 0]);
            }
        }
    }

    /// A-F331. The sampler draws from the whole native codeword even when the simulator
    /// holds fewer distinct rows. Compare to the native MMCS at the fronts, pair and record widths.
    #[cfg(feature = "sim-double")]
    #[test]
    fn sim_sampling_range_matches_native_without_building_a_zero_commitment() {
        let widths = [FRONTS_VARS, 14, encode(&vec![0; PAYLOAD_BYTES]).0];
        crate::sim_double::arm(true);
        DIM_READS.with(|n| n.set(0));
        let start = std::time::Instant::now();
        let ranges = widths.map(positions);
        let elapsed = start.elapsed();
        let reads = DIM_READS.with(|n| n.replace(0));
        crate::sim_double::arm(false);
        let native = widths.map(|nv| sample_dims(nv).1);
        eprintln!("[da-range] widths {widths:?}, native {native:?}, armed {ranges:?}, reads {reads}, wall {elapsed:?}");
        assert_eq!(ranges, native);
        for (nv, count) in widths.into_iter().zip(native) {
            assert!(count > rows_needed(nv));
            assert_eq!(positions(nv), count);
        }
        assert_eq!(DIM_READS.with(|n| n.get()), 2 * widths.len(), "unarmed readers still use native dimensions");
        assert_eq!(reads, 0, "armed range lookup reached the native dimension cache");
    }

    /// ⭐ ONE COMMIT A PAYLOAD IN THE SIMULATOR — eight threads asking at once for one payload's root and its holder build ONE
    /// commitment, and the root and every opening are the uncached commit's own bytes. RED FIRST: the memo without its in-flight cell
    /// (a lookup, then a build outside the lock) builds one commitment per thread that missed, so the count reads more than 1.
    /// Meter: `SIM_COMMIT_BUILT`, this payload's builds read before and after (this test is the only one that commits this payload;
    /// the global count raced every other test that commits at the same time, MEASURED 2026-12-11: 2 with the commitment double's
    /// pin beside it).
    #[cfg(feature = "sim-double")]
    #[test]
    fn sim_one_commit_a_payload_whoever_asks_at_once() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i.wrapping_mul(2_246_822_519) >> 9) as u8).collect();
        let key = *blake3::hash(&payload).as_bytes();
        let built = || SIM_COMMIT_BUILT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().filter(|k| **k == key).count();
        let before = built();
        let roots: Vec<Option<[u8; 32]>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|i| {
                    let payload = &payload;
                    s.spawn(move || if i % 2 == 0 { commitment_root(payload) } else { Holder::of(payload).and_then(|h| root_of_commitment(h.real()?.commitment())) })
                })
                .collect();
            hs.into_iter().map(|h| h.join().expect("a thread")).collect()
        });
        assert_eq!(built() - before, 1, "one payload, one commitment");
        let (_, p) = commit_payload(&payload, &mut challenger(&[])).expect("the payload commits");
        let want = root_of_commitment(p.commitment());
        assert!(want.is_some() && roots.iter().all(|r| *r == want), "the shared root is the uncached commit's");
        let h = Holder::of(&payload).expect("a holder");
        assert_eq!(h.sample(5), postcard::to_allocvec(&p.open_position(5).expect("position 5")).ok(), "the shared opening is the uncached one");
    }

    /// ⭐ B6 — the root a holder recomputes from bytes is the root the producer's bundle commits; another payload's is not.
    #[test]
    fn b6_a_holders_root_is_the_bundles() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        let b = prove(&payload, &[Fa4::from_u32(1)]).expect("the bundle proves");
        let t0 = std::time::Instant::now();
        let held = commitment_root(&payload).expect("a one-digest cap");
        eprintln!("[b6-root] a holder's root of a {} B payload in {} ms", payload.len(), t0.elapsed().as_millis());
        assert_eq!(bundle_root(&b), Some((encode(&payload).0, held)), "⛔ a holder's root is not the bundle's");
        let mut other = payload.clone();
        other[100] ^= 1;
        assert_ne!(commitment_root(&other), Some(held), "⛔ two payloads share a root");
    }

    /// ⭐ DA-DOUBLE contract: armed, the double commits exactly what the real bundle commits (its root and width, the
    /// fronts prefix and a holder's samples check alike, another payload's root differs); unarmed, every reader
    /// refuses it while the real bundle still verifies. CONTROL: with the mark accepted unarmed, the last block fails.
    #[cfg(feature = "sim-double")]
    #[test]
    fn da_double_commits_what_the_real_bundle_commits_and_is_refused_unarmed() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES + FRONTS_SEGMENT_BYTES).map(|i| (i.wrapping_mul(2_654_435_761) >> 9) as u8).collect();
        let (nvars, _) = encode(&payload);
        let real = prove(&payload, &[]).expect("the real bundle proves (unarmed)");
        let seg = &payload[..FRONTS_SEGMENT_BYTES];
        crate::sim_double::arm(true);
        // armed, a holder's honest sample is the commitment every armed reader holds (DA-COMMIT-DOUBLE's row)
        let s = sample(&payload, 3).expect("a holder answers a sample");
        let d = prove(&payload, &[]).expect("the double proves");
        assert!(d.starts_with(DA_DOUBLE_MARK), "CALIBRATION: armed, the bundle is the double");
        // DECLARED AMENDMENT (DA-COMMIT-DOUBLE, 2026-12-11; the property is unchanged): the double's root is the one every armed
        // reader recomputes from the payload (`commitment_root` on this thread, the commitment double); its width is the real one's
        assert_eq!(bundle_root(&d), Some((nvars, commitment_root(&payload).expect("an armed root"))), "⛔ the double commits another root than an armed holder recomputes");
        assert_eq!(bundle_root(&d).map(|r| r.0), bundle_root(&real).map(|r| r.0), "⛔ the double commits another width than the real bundle");
        assert!(verify(&d, nvars, &[]), "⛔ the double is refused armed");
        assert!(!verify(&d, nvars + 1, &[]), "⛔ the double verifies at another width");
        assert!(verify_fronts(&d, nvars, &[], seg), "⛔ the double refuses its own fronts prefix");
        let mut bad = seg.to_vec();
        bad[0] ^= 1;
        assert!(!verify_fronts(&d, nvars, &[], &bad), "⛔ the double admits another fronts prefix");
        assert!(verify_sample(&d, 3, &s), "⛔ the double refuses a holder's honest sample");
        let mut other = payload.clone();
        other[100] ^= 1;
        assert!(!verify_sample(&d, 3, &sample(&other, 3).expect("a sample")), "⛔ the double admits another payload's sample");
        assert_ne!(bundle_root(&prove(&other, &[]).expect("a double")), bundle_root(&d), "⛔ two payloads' doubles share a root");
        crate::sim_double::arm(false);
        assert!(!verify(&d, nvars, &[]), "⛔ the double verifies on an unarmed thread");
        assert!(bundle_root(&d).is_none(), "⛔ an unarmed reader reads the double's root");
        assert!(!verify_fronts(&d, nvars, &[], seg), "⛔ an unarmed reader admits the double's fronts");
        assert!(!verify_sample(&d, 3, &s), "⛔ an unarmed reader admits a sample against the double");
        assert!(verify(&real, nvars, &[]) && verify_fronts(&real, nvars, &[], seg), "⛔ the real bundle no longer verifies");
    }

    /// ⭐ B6 piece 1 — the fronts prefix verifies against the bundle with nothing else of the payload; a segment with one
    /// byte changed, a longer segment, and a bundle whose digest names another segment (a lying producer) all refuse.
    #[test]
    fn b6_p1_the_fronts_prefix_verifies_alone_and_refuses_another_segment() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES + FRONTS_SEGMENT_BYTES).map(|i| (i.wrapping_mul(2_654_435_761) >> 9) as u8).collect();
        let (nvars, _) = encode(&payload);
        let b = prove(&payload, &[]).expect("the bundle proves");
        let seg = &payload[..FRONTS_SEGMENT_BYTES];
        assert!(verify(&b, nvars, &[]), "⛔ the honest bundle does not verify");
        assert!(verify_fronts(&b, nvars, &[], seg), "⛔ the honest fronts prefix does not verify");
        let mut other = seg.to_vec();
        other[40] ^= 1;
        assert!(!verify_fronts(&b, nvars, &[], &other), "⛔ another segment passed under the bundle");
        let mut long = seg.to_vec();
        long.push(0);
        assert!(!verify_fronts(&b, nvars, &[], &long), "⛔ a segment past the prefix passed");
        let mut lie: DaBundle = postcard::from_bytes(&b).expect("a bundle");
        lie.fronts_digest = fronts_digest(&other);
        let lie = postcard::to_allocvec(&lie).expect("encodes");
        assert!(!verify_fronts(&lie, nvars, &[], &other), "⛔ a producer's digest of another segment passed");
        assert!(!verify(&lie, nvars, &[]), "⛔ a bundle whose digest was swapped still verifies");
    }

    /// ⭐ B6 piece 4 — a production payload is rebuilt from a quarter of its rows (every fourth, and a random quarter), from
    /// all of them, and refused from fewer than a quarter and from a quarter with one row lied about (dropped, then too few).
    #[test]
    fn b6_p4_a_payload_is_rebuilt_from_any_quarter_of_its_rows() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        let (nvars, col) = encode(&payload);
        let root = commitment_root(&payload).expect("a root");
        let holder = Holder::of(&payload).expect("a holder");
        let (_, positions) = sample_dims(nvars);
        let quarter = rows_needed(nvars);
        let mut want = vec![0u8; col.len() * DA_WORD_BYTES];
        want[..payload.len()].copy_from_slice(&payload);
        let take = |idx: &[usize]| -> Vec<(usize, Vec<u8>)> { idx.iter().map(|&i| (i, holder.sample(i).expect("a row"))).collect() };
        let t0 = std::time::Instant::now();
        let every_fourth: Vec<usize> = (0..positions).step_by(4).collect();
        assert_eq!(reconstruct(&root, nvars, &take(&every_fourth)).as_deref(), Some(&want[..]), "⛔ every fourth row did not rebuild the payload");
        eprintln!("[b6-p4] rebuilt from {quarter} of {positions} rows in {:?}", t0.elapsed());
        let mut rnd: Vec<usize> = (0..positions).map(|i| (i * 7919 + 17) % positions).collect();
        rnd.truncate(quarter);
        assert_eq!(reconstruct(&root, nvars, &take(&rnd)).as_deref(), Some(&want[..]), "⛔ a scattered quarter did not rebuild it");
        // MEASURED: the codeword's rate is 1/8 (2^16 rows), so `quarter` here is the degree bound, an eighth of the rows
        assert!(reconstruct(&root, nvars, &take(&every_fourth[..quarter - 1])).is_none(), "⛔ fewer rows than the degree bound rebuilt a payload");
        let mut lied = take(&every_fourth[..quarter]);
        let m = lied[0].1.len();
        lied[0].1[m / 2] ^= 1;
        assert!(reconstruct(&root, nvars, &lied).is_none(), "⛔ a lying row was decoded (it must be dropped, leaving too few)");
        let mut lied_more = take(&every_fourth[..quarter + 1]);
        lied_more[0].1[m / 2] ^= 1;
        assert_eq!(reconstruct(&root, nvars, &lied_more).as_deref(), Some(&want[..]), "⛔ a lying row was not dropped while enough honest rows remain");
    }

    /// ⭐ B6 piece 4 READ — which (row point, coefficient order) the codeword's rows follow: printed, so the decoder reads the
    /// layout from a measurement, never an assumption. Fails only if none of the four readings matches.
    #[test]
    fn b6_p4_read_the_codeword_layout() {
        use p3_field::{Field, TwoAdicField};
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        let (nvars, col) = encode(&payload);
        let holder = Holder::of(&payload).expect("a holder");
        let f = crate::light_commit::LIGHT_COMMIT_PARAMS.first_fold;
        let (log_k, log_h) = (nvars - f, sample_dims(nvars).1.trailing_zeros() as usize);
        let (n, w) = (1usize << log_k, 1usize << f);
        let om = Fa4::two_adic_generator(log_h);
        let rev = |i: usize| (i.reverse_bits() >> (usize::BITS as usize - log_h)) as u64;
        let mut hits = Vec::new();
        for (name, pre) in [("prefix", true), ("suffix", false)] {
            for (rname, r) in [("natural", false), ("bitrev", true)] {
                let ok = [1usize, 5, 77].iter().all(|&i| {
                    let op: p3_commit::BatchOpening<Fa4, Mmcs16> = postcard::from_bytes(&holder.sample(i).expect("row")).expect("decodes");
                    let row = &op.opened_values[0];
                    let x = om.exp_u64(if r { rev(i) } else { i as u64 });
                    (0..w.min(row.len())).all(|c| {
                        let mut acc = Fa4::ZERO;
                        let mut p = Fa4::ONE;
                        for t in 0..n {
                            let idx = if pre { c * n + t } else { t * w + c };
                            acc += col[idx] * p;
                            p *= x;
                        }
                        acc == row[c]
                    })
                });
                eprintln!("[b6-p4-read] coeffs {name}, rows {rname}: {ok}");
                if ok {
                    hits.push((name, rname));
                }
            }
        }
        let op: p3_commit::BatchOpening<Fa4, Mmcs16> = postcard::from_bytes(&holder.sample(0).expect("row")).expect("decodes");
        eprintln!("[b6-p4-read] row width {} (2^f = {w}), rows {}", op.opened_values[0].len(), sample_dims(nvars).1);
        assert!(!hits.is_empty(), "⛔ no reading of the layout matches the codeword");
    }

    /// The production payload: one record's notes, 256 × 1,153 bytes (`cover::BLOCK_FIXED_NOTE_COUNT` × the PQ note).
    const PAYLOAD_BYTES: usize = 256 * 1153;

    /// ⭐ B6 MEASURE — a production record payload's availability bundle: proven, verified, timed and sized; a bundle under
    /// another block's binding, another width, and a flipped byte all refuse.
    #[test]
    fn b6_a_record_payloads_availability_bundle_proves_verifies_and_refuses_lies() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let bind = [Fa4::from_u32(7), Fa4::from_u32(11)];
        let (nvars, _) = encode(&payload);
        let t0 = std::time::Instant::now();
        let b = prove(&payload, &bind).expect("the bundle proves");
        let pt = t0.elapsed();
        let t1 = std::time::Instant::now();
        assert!(verify(&b, nvars, &bind), "⛔ the honest bundle does not verify");
        let vt = t1.elapsed();
        eprintln!("[b6] payload {PAYLOAD_BYTES} B -> 2^{nvars} words; bundle {} B, prove {pt:?}, verify {vt:?}", b.len());
        assert!(!verify(&b, nvars, &[Fa4::from_u32(7), Fa4::from_u32(12)]), "⛔ a bundle passed under another block's binding");
        assert!(!verify(&b, nvars + 1, &bind), "⛔ a bundle passed at another width");
        let mut bad = b.clone();
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert!(!verify(&bad, nvars, &bind), "⛔ a flipped byte passed");
        // SAMPLING: a holder recomputes the producer's codeword from the payload alone (public salts) and answers 15
        // positions; each verifies against the bundle's root; a position of another payload, a moved index and a flipped
        // byte refuse. The per-node bytes a block = 15 samples, whatever the network's size.
        let (_, positions) = sample_dims(nvars);
        let t2 = std::time::Instant::now();
        let mut bytes = 0usize;
        for k in 0..15usize {
            let idx = (k * 7919 + 13) % positions;
            let s = sample(&payload, idx).expect("a holder answers");
            assert!(verify_sample(&b, idx, &s), "⛔ an honest sample at {idx} does not verify");
            assert!(!verify_sample(&b, (idx + 1) % positions, &s), "⛔ a sample passed at a moved index");
            bytes += s.len();
        }
        eprintln!("[b6] 15 samples of {positions} positions: {bytes} B in all, {:?} (each re-derives the codeword here)", t2.elapsed());
        let mut other = payload.clone();
        other[0] ^= 1;
        let s = sample(&other, 3).expect("another payload's sample");
        assert!(!verify_sample(&b, 3, &s), "⛔ another payload's sample passed under this root");
        let mut s = sample(&payload, 3).expect("a sample");
        let m = s.len();
        s[m / 2] ^= 1;
        assert!(!verify_sample(&b, 3, &s), "⛔ a flipped sample byte passed");
    }

    /// ⭐ PILLAR 11 PIN (lane eco, 2026-12-06) — [`crate::light_commit::LightCommitProver::open_position`] IS A SAMPLE: a holder's
    /// committed round opens every probed position to what [`verify_sample`] accepts against the producer's bundle, its opening is
    /// byte for byte the holder's [`Holder::sample`], [`crate::light_commit::LightCommitProver::position_dims`] counts the positions
    /// the sampler draws below, and the first position past the codeword opens to nothing. LYING — the opening at a moved index
    /// is refused.
    /// TWO-PARTY-REVIEWED: the holder and the sampler are the two parties, both here (prove → bytes → verify_sample).
    #[test]
    fn pillar11_open_position_is_the_sample_the_sampler_accepts() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i.wrapping_mul(2_654_435_761) >> 7) as u8).collect();
        let (nvars, _) = encode(&payload);
        let b = prove(&payload, &[Fa4::from_u32(3)]).expect("the bundle proves");
        let holder = Holder::of(&payload).expect("a holder commits");
        let real = holder.real().expect("an unarmed thread holds the real commitment");
        let (dims, positions) = real.position_dims();
        assert_eq!((dims, positions), sample_dims(nvars), "⛔ the holder's positions are not the sampler's");
        assert!(positions > 2, "a codeword of positions");
        for idx in [0, 1, positions / 2, positions - 1] {
            let op = real.open_position(idx).expect("a position inside the codeword opens");
            let s = postcard::to_allocvec(&op).expect("an opening serializes");
            assert_eq!(Some(s.clone()), holder.sample(idx), "the holder's sample is its opening");
            assert!(verify_sample(&b, idx, &s), "⛔ an honest opening at {idx} does not verify");
            assert!(!verify_sample(&b, (idx + 1) % positions, &s), "⛔ the opening at {idx} passed at a moved index");
        }
        assert!(real.open_position(positions).is_none(), "⛔ a position past the codeword opened");
    }

    /// ⭐ DA-COMMIT-DOUBLE — armed, every DA reader gives the verdict the real commitment gives on the same payload and the same
    /// tampering: a root is a function of the bytes (one byte moves it), each holder's row verifies at its position, a moved byte,
    /// index or root is refused, a position past the codeword opens nothing, rows covering every residue rebuild the payload
    /// and a tampered row rebuilds nothing; disarmed, a double row is refused (fail closed). The real side runs the same cases
    /// unarmed. RED FIRST: `verified_row` without its path check (`then_some(row)` on any row) admits the moved byte below.
    /// Prints the wall of one real commit against one double commit at the record's shape.
    #[cfg(feature = "sim-double")]
    #[test]
    fn da_commit_double_keeps_every_readers_verdict_and_an_unarmed_reader_refuses_it() {
        let payload: Vec<u8> = (0..PAYLOAD_BYTES).map(|i| (i.wrapping_mul(2_246_822_519) >> 11) as u8).collect();
        let mut moved = payload.clone();
        moved[777] ^= 1;
        let (nvars, _) = encode(&payload);
        let (n, rows) = (rows_needed(nvars), positions(nvars));
        let picks = [0, 1, n - 1, n, n + 5, rows - 1];
        let tamper = |s: &[u8]| -> Vec<u8> {
            let mut t = s.to_vec();
            let at = t.len() / 2;
            t[at] ^= 1;
            t
        };
        // the real verdicts, unarmed
        let t = std::time::Instant::now();
        let real_root = commitment_root_uncached(&payload).expect("the real root");
        let real_ms = t.elapsed().as_millis();
        let real = Holder::of(&payload).expect("a real holder");
        assert!(real.real().is_some(), "unarmed, the holder is the real commitment");
        for &i in &picks {
            let s = real.sample(i).expect("a real row");
            assert!(verify_sample_at_root(&real_root, nvars, i, &s), "the real row at {i} verifies");
            assert!(!verify_sample_at_root(&real_root, nvars, i, &tamper(&s)), "a moved byte of the real row at {i} is refused");
        }
        assert!(real.sample(rows).is_none(), "no real position past the codeword");

        crate::sim_double::arm(true);
        let t = std::time::Instant::now();
        let root = commitment_root_uncached(&payload).expect("the double's root");
        let double_ms = t.elapsed().as_millis();
        eprintln!("[da-commit-double] one commit at nvars {nvars}: real {real_ms} ms, double {double_ms} ms");
        assert_eq!(commitment_root(&payload), Some(root), "the memoized root is the double's own");
        assert_ne!(commitment_root(&moved), Some(root), "⛔ one moved byte kept the double's root");
        assert!(commitment_of_root(&root).is_some(), "the double's root is eight canonical lanes");
        let holder = Holder::of(&payload).expect("a double holder");
        assert!(holder.real().is_none(), "armed, the holder is the double");
        for &i in &picks {
            let s = holder.sample(i).expect("a double row");
            assert_eq!(sample(&payload, i), Some(s.clone()), "the free sample is the holder's at {i}");
            assert!(verify_sample_at_root(&root, nvars, i, &s), "the double's row at {i} verifies");
            assert!(!verify_sample_at_root(&root, nvars, i, &tamper(&s)), "⛔ a moved byte of the double's row at {i} passed");
            assert!(!verify_sample_at_root(&root, nvars, (i + 1) % rows, &s), "⛔ the double's row at {i} passed at a moved index");
            assert!(!verify_sample_at_root(&real_root, nvars, i, &s), "⛔ the double's row passed against another root");
            assert!(!verify_sample_at_root(&root, nvars, rows + i, &s), "⛔ a position past the codeword verified");
        }
        assert!(holder.sample(rows).is_none(), "no double position past the codeword");
        let low: Vec<(usize, Vec<u8>)> = (0..n).map(|i| (i, holder.sample(i).expect("a row"))).collect();
        let high: Vec<(usize, Vec<u8>)> = (n..2 * n).map(|i| (i, holder.sample(i).expect("a row"))).collect();
        let got = reconstruct(&root, nvars, &low).expect("rows covering every residue rebuild the payload");
        assert_eq!(&got[..payload.len()], payload.as_slice(), "the rebuilt payload is the committed one");
        assert!(got[payload.len()..].iter().all(|b| *b == 0), "past the payload, the encoding's zero padding");
        assert_eq!(reconstruct(&root, nvars, &high).as_deref(), Some(got.as_slice()), "any covering rows rebuild the same payload");
        let mut lied = low.clone();
        lied[3].1 = tamper(&lied[3].1);
        assert!(reconstruct(&root, nvars, &lied).is_none(), "⛔ a tampered row with no honest copy rebuilt a payload");
        assert!(reconstruct(&real_root, nvars, &low).is_none(), "⛔ the double's rows rebuilt against another root");

        crate::sim_double::arm(false);
        let s = low[5].1.clone();
        assert!(!verify_sample_at_root(&root, nvars, 5, &s), "⛔ an unarmed reader admitted a double's row");
        assert!(reconstruct(&root, nvars, &low).is_none(), "⛔ an unarmed reader rebuilt from a double's rows");
    }
}

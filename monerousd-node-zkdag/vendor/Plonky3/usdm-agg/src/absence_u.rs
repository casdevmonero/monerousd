// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ THE UNIVERSAL CARRIER FAMILY (A-F114 phase 3, lane speed5, 2026-11-22; docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md).
//!
//! User 2026-11-22: *"we need a single universal merge program with child constants bound into the claims."* The
//! structural carrier (`absence_ssa`) names a merge's program by its children's, so a merge at depth d carries a claim about
//! every program below it and its proof grows a claim a level. Here a FAMILY of three programs (the record LEAF, the one
//! MERGE, the list RESHAPE) is laid at one shape, every one of them verifies a child of ANY of the three with one circuit,
//! and every claim of a tree is about ONE table, so a node carries exactly one claim at any depth (pin u1 MEASURED it).
//!
//! * **ONE TABLE.** The three programs' fixed columns, stacked in four slots (leaf, merge, reshape, zero), are one
//!   multilinear table with two top variables `(k1, k0)`. A child's deferred claim at `y` is a claim at `(k1, k0, y)`, and
//!   every claim folds into ONE; the root checks it natively against the stacked table. The kind bits are the prover's;
//!   `k1·k0 = 0` keeps them off the zero slot, and a child whose proof is not valid for the program they name fails the
//!   root's check, so a false kind admits nothing.
//! * **CHILD CONSTANTS, BOUND.** A child's public part (address, multiplicity and, for a constant, its value) is LOADED
//!   (`ssa_inner::emit_ssa_child_loaded`), hashed in circuit and asserted equal to `D0 + k0·(D1 − D0) + k1·(D2 − D0)`, the
//!   digest of the program the bits name. `D0, D1, D2` ride every statement down the tree and up to the root, which checks
//!   them against the programs it rebuilds. They are statement values, so no program contains its own hash.
//! * **A LEAF CARRIES ONE TRUE CLAIM** (its parent cannot tell it is a leaf): the table at the zero point.
//! * **RESHAPE** restates a child over a list of the same length in which any slot may be replaced, the replaced slots'
//!   bits forced to zero at both ends: it needs no proof beyond the child (dropping an entry only drops claims; an entry
//!   stated uncreated is only ever checked less, and the spend wrapper refuses an unset bit). A wallet's notes join, and its
//!   spent notes leave, its one fixed-length list this way.
//! * **THE SPEND WRAPPER** (outside the family) verifies one family child the same way and exposes only the nullifier, the
//!   binder, the leaf commitment and the chain end.
//!
//! COST, STATED (RAM, in process): one `Family` per list shape. Each program's fixed table is `NFIXED` (289) × 2^15 rows ×
//! 4 B = 37.9 MB, so ~152 MB for the three programs and the wrapper; the stacked table only a PROVER's fold reads is
//! 289 × 2^17 × 4 B = 151.5 MB, built on a prover's first fold (`Family::comb`) and never by a verifier. Every term is
//! f(fixed constants) (the list shape, NFIXED, 2^15 rows), the same at any height, and nothing is written to disk: each
//! `to_allocvec` here returns a proof's bytes to its caller.
//! §9.6: (2) the proof by the SSA door, every node below in circuit; (3) none created; (4) the node checks the end against
//! its window and the records after it; (5) one SSA verify plus three program MLEs; (7) a fixed proof size; (8) (a).

use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use usdm_decider::hiding_decider::{Ea4, Fa4};

use crate::absence_ssa::{abs_io, base, bit, lanes_of_u32, lanes_u32, nfs_digest, Entry, Lanes};
use crate::span_chain::{SpanLeafVals, SpanRecord};
use crate::fold_claims::{emit_fold, Claim, Cols};
use crate::ssa::{lay_family_cache, lay_uniform, Addr, Builder, Ext, FamilyLayout, Program, NFIXED, RATE, ZERO};
use crate::ssa_inner::{emit_ssa_child_loaded, ssa_gate_program, LoadedPub};
use crate::tree_ssa::{e4, sponge_addrs, sponge_words, u4};
use crate::verify_whir_ssa::WhirOnSsa;

/// The family's programs, by kind.
pub const LEAF: u8 = 0;
pub const MERGE: u8 = 1;
pub const RESHAPE: u8 = 2;
const KINDS: usize = 3;
/// Top variables of the stacked table (four slots: three programs and a zero slot).
const KBITS: usize = 2;

/// A family member's statement: `io ‖ D0 ‖ D1 ‖ D2 ‖ claim digest`.
pub const STMT_LANES: usize = (2 + KINDS) * RATE;

/// The one claim a node carries: the stacked table at `y` (`nvars + 2` coordinates) is `v` (every fixed column).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UClaim {
    pub y: Vec<[u32; 4]>,
    pub v: Vec<[u32; 4]>,
}

impl UClaim {
    /// The claim's base lanes (`y` then `v`, limb 0 first): what a parent loads and hashes to the claim digest.
    #[must_use]
    pub fn lanes(&self) -> Vec<Fa4> {
        self.y.iter().chain(&self.v).flat_map(|l| l.iter().map(|&x| Fa4::from_u32(x))).collect()
    }
    fn digest(&self) -> Lanes {
        sponge_words(&self.lanes())
    }
}

/// A family proof: the SSA proof, its kind, its abs statement, its one claim.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UProof {
    pub proof: Vec<u8>,
    pub kind: u8,
    pub shape: Shape,
    pub nfs_d: [u32; RATE],
    pub c_start: [u32; RATE],
    pub c_end: [u32; RATE],
    pub f_start: Vec<bool>,
    pub f_end: Vec<bool>,
    pub claim: UClaim,
}

/// One family: its three programs at one shape, their public digests, the leaf's true claim, the spend wrapper's program,
/// and (for provers) the stacked table.
pub struct Family {
    pub shape: Shape,
    pub nvars: usize,
    pub pub_len: usize,
    pub progs: Vec<Program>,
    pub digests: Vec<Lanes>,
    pub leaf_claim: UClaim,
    pub wrap: Program,
    comb: std::sync::OnceLock<std::sync::Arc<crate::ssa::FixedRows>>,
    // One deterministic public fold per program family. Never stores a spend, a statement or a verdict.
    #[cfg(feature = "sim-double")]
    pub(crate) leaf_fold: crate::fold_claims::PublicFold,
    /// ⭐⭐ A-F120 K1 — the keeper's enrolment program at this family's shape (statement-only, blinded as the wrapper), laid on the first
    /// keeper verify: one a family, held where the family is (its cache is bounded by the doors naming their one shape).
    enrol: std::sync::OnceLock<Option<std::sync::Arc<Program>>>,
    /// ⭐⭐ A-F120 K1d — the keeper's CLAIM enrolment program, laid on first use, one a family (as `enrol`).
    enrol_claim: std::sync::OnceLock<Option<std::sync::Arc<Program>>>,
}

impl Family {
    /// The stacked table (leaf, merge, reshape, then zero rows: `2^(nvars + 2)` rows) as its laid rows, built once on first use.
    /// ⭐ PHONE-RAM (2026-11-27): it was `NFIXED` dense columns of `2^(nvars + 2)` (~149 MB) held here AND cloned into the program
    /// cache by [`comb_program`]; the rows are the three programs' own, moved down `i x 2^nvars`, shared by both.
    pub(crate) fn comb(&self) -> &crate::ssa::FixedRows {
        self.comb_arc()
    }

    fn comb_arc(&self) -> &std::sync::Arc<crate::ssa::FixedRows> {
        self.comb.get_or_init(|| {
            let tables: Vec<&crate::ssa::FixedRows> = self.progs.iter().map(|p| &*p.table).collect();
            // an unreadable member spill stacks NO table (every claim against it refuses); a readable one spills again
            let stacked = crate::ssa::FixedRows::stacked(&tables, self.nvars).unwrap_or_default();
            let kept = crate::ssa::spill_dir().filter(|_| !stacked.slots.is_empty()).and_then(|d| stacked.spilled_to(&d)).unwrap_or(stacked);
            std::sync::Arc::new(kept)
        })
    }
    /// The stacked table at `y` (first coordinates `k1, k0`), natively from the three programs.
    fn comb_at(&self, y: &[Ea4]) -> Option<Vec<Ea4>> {
        if y.len() != self.nvars + KBITS {
            return None;
        }
        let (k1, k0, rest) = (y[0], y[1], &y[KBITS..]);
        let w = [(Ea4::ONE - k1) * (Ea4::ONE - k0), (Ea4::ONE - k1) * k0, k1 * (Ea4::ONE - k0)];
        let mut out = vec![Ea4::ZERO; NFIXED];
        for (i, p) in self.progs.iter().enumerate() {
            for (o, f) in out.iter_mut().zip(p.fixed_at(rest)) {
                *o += w[i] * f;
            }
        }
        Some(out)
    }
    fn digest_words(&self) -> Vec<Fa4> {
        self.digests.iter().flat_map(|d| d.iter().copied()).collect()
    }
}

/// ⭐ A-F114 (B′) — THE ONE SHAPE A SPEND'S WRAPPER IS ADMITTED AT, as the prover crate names it. ⭐ PERFECT-CHAIN B1: one
/// entry over one whole span in the span form (`span_chain`): 0 tag chunks (tags enter by the span's sorted root),
/// [`crate::span_chain::LEAF_DEPTH`] (a record's leaf tree), [`crate::span_chain::SPAN_FIXED_RECORDS`] records a leaf. The
/// node's `canon_chain::SPEND_SHAPE` is derived from its own constants and asserted equal to this one, so the tree and the
/// door can never admit two shapes.
/// ⭐ PERFECT-CHAIN B4b (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md): the admitted shape is the EPOCH CHAIN's leaf —
/// one entry, [`crate::span_chain::TAIL_DEPTH`] (a creation walks to the epoch's record-leaf root), [`crate::epoch_chain::LEAF_EPOCHS`]
/// epochs a leaf. The span form's shape [`SPAN_FORM_SHAPE`] stays buildable for its own pins; no door admits it.
pub const ADMITTED_SPEND_SHAPE: Shape = EPOCH_LEAF_SHAPE;
/// The epoch chain's leaf shape `(1, 0, TAIL_DEPTH, LEAF_EPOCHS)`.
pub const EPOCH_LEAF_SHAPE: Shape = (1, 0, crate::span_chain::TAIL_DEPTH, crate::epoch_chain::LEAF_EPOCHS);
/// B1's span-form shape (one entry over one epoch of 512 records followed record by record).
pub const SPAN_FORM_SHAPE: Shape = (1, 0, crate::span_chain::LEAF_DEPTH, crate::span_chain::EPOCH_FIXED_RECORDS);
/// ⭐ A-F232 (lane eco, 2026-12-06, docs/WALLET-WRAPPER-MEM-DEEP-AUDIT-20261206.md) — the peak physical footprint, in MB, of
/// one wrapper prove (the family, a span leaf, one spend at [`SPAN_FORM_SHAPE`] under [`WRAP_PARAMS`]) in a process of its
/// own: the bound `af232_one_wrapper_prove_holds_its_stated_peak` holds every build to. Computed from the fixed design
/// BEFORE it was measured: the working set outside the commitment (the family, the witness, the span leaf: 1,085 MB at
/// u7's commit, `ab_fp0.log` 165 s) + the base commitment's leaf digest layer (2^24 rows × 32 B = 512 MB) + ONE 256 MB
/// coset in flight (`p3_merkle_tree::STREAMED_COSET_BUDGET_BYTES`) + its GPU output beside it (256 MB, `p3_dft::accel`'s
/// two-buffer contract) = 2,109 MB, and 195 MB (9 %) for the platform allocator's retention. Before the fix the same
/// prove peaked at 2,915 MB (GPU off) and 3.9 GB (GPU on). This is a DESKTOP bound, not a phone's: the device target and
/// the two holders still above it (the 1 GB outside the commitment and the 512 MB leaf layer) are the audit's open rows.
pub const WRAPPER_PROVE_PEAK_MB: u64 = 2_304;
const _: () = assert!(crate::span_chain::TAIL_DEPTH != crate::span_chain::LEAF_DEPTH, "the two leaf forms never share a shape");

/// ⭐ A-F114 (B′) — THE FAMILY'S STACKED TABLE AS ONE PROGRAM, for a parent that carries a wrapper's own deferred claim
/// (`USpend.claim`) instead of checking it natively. Its fixed columns are the family's `comb` (leaf, merge, reshape, then
/// zero rows, each `2^nvars`), at `nvars + KBITS`: a big-endian MLE over that stack weighs the three programs by
/// `(1−k1)(1−k0)`, `(1−k1)k0`, `k1(1−k0)`, exactly [`Family::comb_at`], so the tree's generic root check
/// (`Program::fixed_at`) decides the same claim `verify_spend` decides. No public part, no statement: it is never proven,
/// only evaluated.
#[must_use]
pub fn comb_program(fam: &Family) -> Program {
    Program { rows: 0, nvars: fam.nvars + KBITS, table: fam.comb_arc().clone(), dense: None, public: Vec::new(), statement: Vec::new(), quarter: false }
}

/// A program's public part as its parent binds it: per entry `(address, multiplicity, value)`, the value zero for a
/// statement entry (the first `STMT_LANES`, which are the parent's own lanes), in the program's canonical order.
#[must_use]
pub fn pub_digest(prog: &Program) -> Lanes {
    let words: Vec<Fa4> = prog
        .public
        .iter()
        .enumerate()
        .flat_map(|(j, &(a, v, m))| [Fa4::from_u32(a), Fa4::from_u64(m), if j < STMT_LANES { Fa4::ZERO } else { v }])
        .collect();
    sponge_words(&words)
}

fn claim_lanes_len(nvars: usize) -> usize {
    4 * (nvars + KBITS + NFIXED)
}

/// The shared parts every node of a tree holds: the three program digests, loaded once.
struct Shared {
    ds: Vec<[Addr; RATE]>,
}

/// ⭐ ONE FAMILY CHILD, VERIFIED IN CIRCUIT: its kind bits, its carried claim, its statement `io ‖ D0 ‖ D1 ‖ D2 ‖ claim
/// digest`, its public part loaded and bound to the digest its bits name, its proof by the loaded door; its three claims
/// (carried, and the two deferred, at `(k1, k0, ·)`) pushed onto `claims`.
#[allow(clippy::too_many_arguments)]
fn emit_family_child(
    b: &mut Builder,
    fam: Option<&Family>,
    nvars: usize,
    pub_len: usize,
    sh: &Shared,
    io: [Addr; RATE],
    kid: Option<&UProof>,
    claims: &mut Vec<Claim>,
) -> Result<(), String> {
    let gate = ssa_gate_program().ok_or("the universal gate does not trace")?;
    let kind = kid.map_or(0, |k| k.kind);
    if usize::from(kind) >= KINDS {
        return Err("a child of no family kind".into());
    }
    let k1 = b.load_ext(Ea4::from(bit(kind & 2 != 0)));
    let k0 = b.load_ext(Ea4::from(bit(kind & 1 != 0)));
    for x in [k1, k0] {
        let nx = b.sub(Ext::ZERO, x);
        b.assert_mul_add_zero(x, x, nx);
    }
    b.assert_mul_add_zero(k1, k0, Ext::ZERO); // never the zero slot
    let cl_v: Vec<Fa4> = kid.map_or(vec![Fa4::ZERO; claim_lanes_len(nvars)], |k| k.claim.lanes());
    if cl_v.len() != claim_lanes_len(nvars) {
        return Err("a child's claim is not the family's shape".into());
    }
    let cla = b.load(&cl_v);
    let cd = sponge_addrs(b, &cla);
    let ext = |j: usize| Ext([cla[4 * j], cla[4 * j + 1], cla[4 * j + 2], cla[4 * j + 3]]);
    let np = nvars + KBITS;
    claims.push(Claim { point: (0..np).map(ext).collect(), cols: Cols::All, vals: (np..np + NFIXED).map(ext).collect() });
    let mut stmt: Vec<Addr> = io.to_vec();
    for d in &sh.ds {
        stmt.extend_from_slice(d);
    }
    stmt.extend_from_slice(&cd);
    if let Some(k) = kid.filter(|k| crate::tree_ssa::sim_double_armed() && k.proof.starts_with(CARRIER_MARK_TAG)) {
        // CARRIER-DOUBLE: a marked child is read natively, only as the marker of exactly the statement computed above for it; its
        // carried claim is pushed as a real child's is (the claim lies on the family's fixed table, so the fold stays true), and
        // no WHIR verifier is laid for bytes that are not a proof
        let vals: Vec<Fa4> = stmt.iter().map(|a| b.val(*a)).collect();
        return if k.proof == carrier_mark(&vals) { Ok(()) } else { Err("a marked child of another statement".into()) };
    }
    let cprog = fam.filter(|_| kid.is_some()).map(|f| &f.progs[usize::from(kind)]);
    let mut entries: Vec<LoadedPub> = Vec::with_capacity(pub_len);
    let mut words: Vec<Addr> = Vec::with_capacity(3 * pub_len);
    for j in 0..pub_len {
        let (a, v, m) = cprog.and_then(|p| p.public.get(j).copied()).unwrap_or((0, Fa4::ZERO, 0));
        let aa = b.load(&[Fa4::from_u32(a)])[0];
        let ma = b.load(&[Fa4::from_u64(m)])[0];
        let va = if j < STMT_LANES { stmt[j] } else { b.load(&[v])[0] };
        words.extend([aa, ma, if j < STMT_LANES { ZERO } else { va }]);
        entries.push(LoadedPub { addr: base(aa), m: base(ma), val: va });
    }
    let pd = sponge_addrs(b, &words);
    for l in 0..RATE {
        let d0 = base(sh.ds[0][l]);
        let d10 = b.sub(base(sh.ds[1][l]), d0);
        let d20 = b.sub(base(sh.ds[2][l]), d0);
        let t = b.mul_add(k0, d10, d0);
        let want = b.mul_add(k1, d20, t);
        b.assert_eq(base(pd[l]), want);
    }
    let d = emit_ssa_child_loaded(b, nvars, &entries, &gate, kid.map(|k| &k.proof[..]), &mut WhirOnSsa)?;
    let pre = |p: &[Ext]| -> Vec<Ext> { [k1, k0].into_iter().chain(p.iter().copied()).collect() };
    claims.push(Claim { point: pre(&d.x), cols: Cols::Bus, vals: d.fx.clone() });
    claims.push(Claim { point: pre(&d.r), cols: Cols::All, vals: d.fr.clone() });
    Ok(())
}

/// Fold a node's claims into its one, and write its statement `io ‖ D0 ‖ D1 ‖ D2 ‖ claim digest` (public, last).
fn finish(b: &mut Builder, fam: Option<&Family>, nvars: usize, with: bool, sh: &Shared, io: &[Addr], claims: &[Claim]) -> Result<UClaim, String> {
    use crate::fold_claims::FixedSrc;
    let fixed = fam.filter(|_| with).map(|f| {
        #[cfg(feature = "sim-double")]
        let source = FixedSrc::Family(f);
        #[cfg(not(feature = "sim-double"))]
        let source = FixedSrc::Rows(f.comb());
        source
    });
    let f = emit_fold(b, claims, nvars + KBITS, fixed)?;
    let ev = |e: &Ext| u4(b.ext_val(*e));
    let out = UClaim { y: f.y.iter().map(ev).collect(), v: f.v.iter().map(ev).collect() };
    let fl: Vec<Addr> = f.y.iter().chain(&f.v).flat_map(|e| e.0).collect();
    let cd_own = sponge_addrs(b, &fl);
    let mut own: Vec<Addr> = io.to_vec();
    for d in &sh.ds {
        own.extend_from_slice(d);
    }
    own.extend_from_slice(&cd_own);
    let vals: Vec<Fa4> = own.iter().map(|&a| if with { b.val(a) } else { Fa4::ZERO }).collect();
    let st = b.public_vals(&vals);
    for l in 0..own.len() {
        b.assert_eq(base(own[l]), base(st[l]));
    }
    Ok(out)
}

fn load_shared(b: &mut Builder, fam: Option<&Family>, with: bool) -> Shared {
    let ds = (0..KINDS)
        .map(|i| {
            let v = fam.filter(|_| with).map_or([Fa4::ZERO; RATE], |f| f.digests[i]);
            b.load(&v).try_into().expect("eight lanes")
        })
        .collect();
    Shared { ds }
}

/// The leaf's builder in the family: the structural leaf plus the four statement lanes it does not read.
/// A leaf's values: the span form's (B1) or the epoch chain's (B4b), by the family's shape.
#[derive(Clone, Copy)]
pub enum LeafVals<'a> {
    Span(&'a SpanLeafVals<'a>),
    Epoch(&'a crate::epoch_chain::EpochLeafVals<'a>),
}

fn leaf_u_builder(shape: Shape, vals: Option<(LeafVals<'_>, &[Fa4], &Lanes)>, prepared: Option<&crate::epoch_chain::PreparedEpoch>) -> Result<(Builder, Lanes, Lanes, Lanes, Vec<bool>), String> {
    let (k, t, o, sp) = shape;
    let (mut b, list, cs, ce, fe) = if (t, o, sp) == (0, crate::span_chain::TAIL_DEPTH, crate::epoch_chain::LEAF_EPOCHS) {
        let v = match vals.map(|v| v.0) {
            None => None,
            Some(LeafVals::Epoch(e)) => Some(e),
            Some(LeafVals::Span(_)) => return Err("span-form values for an epoch-chain leaf".into()),
        };
        crate::epoch_chain::leaf_for_lists(k, v, prepared)?
    } else if (t, o, sp) == (0, crate::span_chain::LEAF_DEPTH, crate::span_chain::EPOCH_FIXED_RECORDS) {
        let v = match vals.map(|v| v.0) {
            None => None,
            Some(LeafVals::Span(s)) => Some(s),
            Some(LeafVals::Epoch(_)) => return Err("epoch-chain values for a span-form leaf".into()),
        };
        crate::span_chain::span_leaf_builder(k, v)?
    } else {
        return Err(format!("shape {shape:?} is neither the epoch chain's (k, 0, TAIL_DEPTH, LEAF_EPOCHS) nor the span form's (k, 0, LEAF_DEPTH, EPOCH_FIXED_RECORDS)"));
    };
    let ds: Vec<Fa4> = vals.map_or(vec![Fa4::ZERO; KINDS * RATE], |v| v.1.to_vec());
    let cd = vals.map_or([Fa4::ZERO; RATE], |v| *v.2);
    b.public_vals(&ds);
    b.public_vals(&cd);
    Ok((b, list, cs, ce, fe))
}

fn abs_io_addrs(b: &mut Builder, nd: &[Addr], s: &[Addr], e: &[Addr], f0: &[Addr], f1: &[Addr]) -> [Addr; RATE] {
    let w: Vec<Addr> = nd.iter().chain(s).chain(e).chain(f0).chain(f1).copied().collect();
    sponge_addrs(b, &w)
}

/// The merge's builder: two children of the family whose spans and bits meet.
fn merge_u_builder(fam: Option<&Family>, shape: Shape, nvars: usize, pub_len: usize, kids: Option<[&UProof; 2]>) -> Result<(Builder, UClaim), String> {
    let k = shape.0;
    let mut b = Builder::new();
    let with = kids.is_some();
    let zero = [Fa4::ZERO; RATE];
    let none = vec![false; k];
    let lb = |v: &[bool]| v.iter().map(|&x| bit(x)).collect::<Vec<_>>();
    let (nd, a_s, mid, b_e, fa, fm, fb) = match kids {
        Some([l, r]) => (
            lanes_of_u32(&l.nfs_d).ok_or("non-canonical")?,
            lanes_of_u32(&l.c_start).ok_or("non-canonical")?,
            lanes_of_u32(&l.c_end).ok_or("non-canonical")?,
            lanes_of_u32(&r.c_end).ok_or("non-canonical")?,
            l.f_start.clone(),
            l.f_end.clone(),
            r.f_end.clone(),
        ),
        None => (zero, zero, zero, zero, none.clone(), none.clone(), none),
    };
    let sh = load_shared(&mut b, fam, with);
    let nda = b.load(&nd);
    let asa = b.load(&a_s);
    let mida = b.load(&mid);
    let bea = b.load(&b_e);
    let faa = b.load(&lb(&fa));
    let fma = b.load(&lb(&fm));
    let fba = b.load(&lb(&fb));
    let mut claims = Vec::new();
    let io_l = abs_io_addrs(&mut b, &nda, &asa, &mida, &faa, &fma);
    emit_family_child(&mut b, fam, nvars, pub_len, &sh, io_l, kids.map(|k| k[0]), &mut claims)?;
    let io_r = abs_io_addrs(&mut b, &nda, &mida, &bea, &fma, &fba);
    emit_family_child(&mut b, fam, nvars, pub_len, &sh, io_r, kids.map(|k| k[1]), &mut claims)?;
    let io_own = abs_io_addrs(&mut b, &nda, &asa, &bea, &faa, &fba);
    let c = finish(&mut b, fam, nvars, with, &sh, &io_own, &claims)?;
    Ok((b, c))
}

/// The reshape's values: the child, its list, the new list, which slots are replaced.
struct ReshapeVals<'a> {
    child: &'a UProof,
    old: &'a [Entry],
    new: &'a [Entry],
    replaced: &'a [bool],
    /// ⭐ B4b — per slot: RELABELLED (a keeper's entry `(nf, keeper_leaf())` restated as `(nf, leaf)`), and the bit it states
    /// at both ends.
    relabel: &'a [bool],
    bits: &'a [bool],
}

/// ⭐ PERFECT-CHAIN B4b (docs/PERFECT-CHAIN-B4-DELEGATION-DEEP-AUDIT-20261123.md, layer 5) — THE KEEPER'S LEAF: the domain image a
/// keeper's list holds in place of a note's leaf. A keeper follows `(nf, keeper_leaf())` like any entry: absence is checked by
/// the note's own epoch tags (they depend on `nf` alone), and the entry is never created (no record outputs a domain image),
/// so a keeper never learns which output made the note. A wallet RELABELS the keeper's proof to its own `(nf, leaf)`.
#[must_use]
pub fn keeper_leaf() -> Lanes {
    sponge_words(&[Fa4::from_u32(0x4B45_4550), Fa4::from_u32(0x4C45_4631)]) // "KEEP" "LEF1"
}

/// The reshape's builder: one child over `old`, restated over `new` where a slot is either kept (the same entry, its bits)
/// or replaced (any entry, its bits forced to zero at both ends).
fn reshape_u_builder(fam: Option<&Family>, shape: Shape, nvars: usize, pub_len: usize, vals: Option<&ReshapeVals<'_>>) -> Result<(Builder, UClaim), String> {
    let k = shape.0;
    let mut b = Builder::new();
    let with = vals.is_some();
    let zero = [Fa4::ZERO; RATE];
    let words_of = |es: &[Entry]| -> Vec<Fa4> { es.iter().flat_map(crate::absence_ssa::entry_words).collect() };
    if let Some(v) = vals {
        if v.old.len() != k || v.new.len() != k || v.replaced.len() != k || v.child.nfs_d != lanes_u32(&nfs_digest(v.old)) {
            return Err("the reshape's values are not its kind's".into());
        }
    }
    let sh = load_shared(&mut b, fam, with);
    let oa = b.load(&vals.map_or(vec![Fa4::ZERO; k * crate::absence_ssa::ENTRY_W], |v| words_of(v.old)));
    let na = b.load(&vals.map_or(vec![Fa4::ZERO; k * crate::absence_ssa::ENTRY_W], |v| words_of(v.new)));
    let old_d = sponge_addrs(&mut b, &oa);
    let new_d = sponge_addrs(&mut b, &na);
    let cs = vals.map_or(Some(zero), |v| lanes_of_u32(&v.child.c_start)).ok_or("non-canonical")?;
    let ce = vals.map_or(Some(zero), |v| lanes_of_u32(&v.child.c_end)).ok_or("non-canonical")?;
    let csa = b.load(&cs);
    let cea = b.load(&ce);
    let fsa = b.load(&vals.map_or(vec![Fa4::ZERO; k], |v| v.child.f_start.iter().map(|&x| bit(x)).collect()));
    let fea = b.load(&vals.map_or(vec![Fa4::ZERO; k], |v| v.child.f_end.iter().map(|&x| bit(x)).collect()));
    let mut fs_new: Vec<Addr> = Vec::with_capacity(k);
    let mut fe_new: Vec<Addr> = Vec::with_capacity(k);
    let kl = b.load(&keeper_leaf());
    for j in 0..k {
        let s = b.load_ext(Ea4::from(bit(vals.is_some_and(|v| v.replaced[j]))));
        let ns = b.sub(Ext::ZERO, s);
        b.assert_mul_add_zero(s, s, ns);
        // ⭐ B4b — RELABEL (r) and its stated bit (x): booleans, never with a replace
        let r = b.load_ext(Ea4::from(bit(vals.is_some_and(|v| v.relabel[j]))));
        let x = b.load_ext(Ea4::from(bit(vals.is_some_and(|v| v.relabel[j] && v.bits[j]))));
        for y in [r, x] {
            let ny = b.sub(Ext::ZERO, y);
            b.assert_mul_add_zero(y, y, ny);
        }
        b.assert_mul_add_zero(s, r, Ext::ZERO);
        let sr = b.add(s, r);
        let keep = b.sub(Ext::ONE, sr);
        let keep_or_r = b.sub(Ext::ONE, s);
        // a kept slot is the same entry, lane for lane; a relabelled one keeps its nullifier lanes, and its old leaf is the
        // keeper's leaf (so only a keeper's entry, never a created note, is restated)
        for l in 0..2 * RATE {
            let d = b.sub(base(na[j * crate::absence_ssa::ENTRY_W + l]), base(oa[j * crate::absence_ssa::ENTRY_W + l]));
            if l < RATE {
                b.assert_mul_add_zero(keep_or_r, d, Ext::ZERO);
            } else {
                b.assert_mul_add_zero(keep, d, Ext::ZERO);
                let dk = b.sub(base(oa[j * crate::absence_ssa::ENTRY_W + l]), base(kl[l - RATE]));
                b.assert_mul_add_zero(r, dk, Ext::ZERO);
            }
        }
        // a relabelled slot's child bits are zero (a keeper's entry is never created) and it states `x` at both ends: an
        // ASSUMPTION a merge discharges with the wallet's own carrier, and the wrapper refuses as a start (A-F119)
        b.assert_mul_add_zero(r, base(fsa[j]), Ext::ZERO);
        b.assert_mul_add_zero(r, base(fea[j]), Ext::ZERO);
        let rx = b.mul(r, x);
        // its bits: kept, relabelled to `x`, or zero
        fs_new.push(b.mul_add(keep, base(fsa[j]), rx).0[0]);
        fe_new.push(b.mul_add(keep, base(fea[j]), rx).0[0]);
    }
    let mut claims = Vec::new();
    let io_c = abs_io_addrs(&mut b, &old_d, &csa, &cea, &fsa, &fea);
    emit_family_child(&mut b, fam, nvars, pub_len, &sh, io_c, vals.map(|v| v.child), &mut claims)?;
    let io_own = abs_io_addrs(&mut b, &new_d, &csa, &cea, &fs_new, &fe_new);
    let c = finish(&mut b, fam, nvars, with, &sh, &io_own, &claims)?;
    Ok((b, c))
}

/// The wrapper's values.
struct WrapVals<'a> {
    entries: &'a [Entry],
    j: usize,
    carrier: &'a UProof,
    blind: Lanes,
    tail: &'a Tail,
    /// ⭐⭐ SAT-PRIV step 3 — the spent leaf is a DUMMY leg B's constant `K` (`whir_rec_block::dummy_leaf`): membership is exempt.
    dummy: bool,
}

/// ⭐⭐ SAT-PRIV step 3 — the lanes of the DUMMY LEAF `K` the wrapper compares a dummy's leaf with (lanes 0..4, ≈ 124 bits: a REAL
/// note's leaf equal to K on them is a preimage of K under its own opening, which no gate computes).
pub const DUMMY_LANES: usize = 4;

/// ⭐ B1b (plan §20) — THE TAIL OF A SPEND: the open epoch's window root `R` (the node computes it from its own window, from
/// the carrier's end to the spend's newest record) and, when the note was made IN the open epoch (`made` true), its leaf's
/// walk to `R` ([`crate::span_chain::tail_path`]). Every spend carries one, so a note made before the carrier's end and one
/// made after it give wrappers of the same shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tail {
    pub r_root: Lanes,
    pub made: bool,
    pub index: u64,
    pub path: Vec<Lanes>,
    /// The spent note's `(nullifier, leaf)` when the tail made it (it is in no carrier list); `None` when the carrier did.
    pub spent: Option<Entry>,
}

impl Tail {
    /// The tail of a spend whose note the carrier already holds made: `R` stated, the walk multiplied away (`t = 0`).
    /// ⛔ ITS WALK IS LAID WITH FULL-SIZE VALUES, NEVER ZEROS. MEASURED 2026-11-22 (u8): with a zero walk every carrier-made
    /// wrapper serialized to exactly 356,759 B and every tail-made one to 356,808 B (spread 1 B within each kind): the
    /// proof's field values are varints, so the size alone told an observer the spent note was under an epoch old
    /// (DIGITAL CASH: a timing leak). The walk here is `R`'s own sponge images, values of the same size as a real path.
    #[must_use]
    pub fn held(r_root: Lanes) -> Self {
        let path = (0..crate::span_chain::TAIL_STAR_DEPTH)
            .map(|i| {
                let mut w: Vec<Fa4> = r_root.to_vec();
                w.push(Fa4::from_u32(0x5441_494C)); // "TAIL"
                w.push(Fa4::from_u32(i as u32));
                sponge_words(&w)
            })
            .collect();
        let index = u64::from(r_root[0].as_canonical_u32()) & ((1 << crate::span_chain::TAIL_STAR_DEPTH) - 1);
        Self { r_root, made: false, index, path, spent: None }
    }

    /// The tail of a spend of a note made in the open epoch: `R`, the note's walk index and path (`span_chain::tail_path`).
    #[must_use]
    pub fn made(r_root: Lanes, spent: Entry, index: u64, path: Vec<Lanes>) -> Self {
        Self { r_root, made: true, index, path, spent: Some(spent) }
    }
}

/// ⭐ B7 (constant shape, plan §1 P3) — EVERY SPEND WRAPPER ON THE WIRE IS THIS MANY BYTES: a 4-byte length, the wrapper's
/// postcard, zeros to the end. MEASURED why (u8, 2026-11-22): postcard writes field values as varints, so a wrapper's size
/// followed the values it carried — carrier-made spends serialized to exactly 356,755 B and tail-made ones to 356,802 B,
/// and a wrapper's child claim (one carrier's) set its size, so a size could tell a young note from an old one and could
/// pair two spends of one carrier. Every admitted wrapper measured 356,755-356,809 B; this bound leaves 11.8 KB of room. A
/// wrapper that does not fit is never made (fail closed), and the door takes exactly this size with all-zero padding (one
/// encoding). cons: ~3.3 % more bytes a spend (≈ 11.8 KB).
/// ⭐ V8-W (2026-11-24): re-pinned at the wrapper's rate 1/16 — measured 205,761 B (`v8w_the_wrapper_is_measured_at_each_rate`)
/// with the same ~11 KB of room the 1/4 bound kept (it was 368,640 over 356,755-356,809 B).
pub const SPEND_WIRE_BYTES: usize = 217_088;

/// The wire size of a wrapper of `shape`: [`SPEND_WIRE_BYTES`] for the one shape the door admits, and a fixed larger bound for
/// the list shapes only the prover's own pins lay (MEASURED: a two-entry list's wrapper is 372,913-372,953 B, past the
/// admitted bound), which no door takes.
#[must_use]
pub fn spend_wire_bytes(shape: Shape) -> usize {
    if shape == ADMITTED_SPEND_SHAPE { SPEND_WIRE_BYTES } else { 2 * SPEND_WIRE_BYTES }
}

/// The wire form of a wrapper's postcard bytes at its shape's size: `None` when it does not fit.
#[must_use]
pub fn spend_to_wire(postcard_bytes: &[u8], shape: Shape) -> Option<Vec<u8>> {
    let size = spend_wire_bytes(shape);
    if postcard_bytes.len() + 4 > size {
        return None;
    }
    let mut w = u32::try_from(postcard_bytes.len()).ok()?.to_le_bytes().to_vec();
    w.extend_from_slice(postcard_bytes);
    w.resize(size, 0);
    Some(w)
}

/// The wrapper's postcard bytes inside a wire form: `None` unless it is exactly [`SPEND_WIRE_BYTES`] long, its length fits,
/// and every padding byte is zero (one encoding).
#[must_use]
pub fn spend_from_wire(wire: &[u8]) -> Option<&[u8]> {
    if wire.len() != SPEND_WIRE_BYTES && wire.len() != 2 * SPEND_WIRE_BYTES {
        return None;
    }
    let n = u32::from_le_bytes(wire[..4].try_into().ok()?) as usize;
    if n + 4 > wire.len() || wire[4 + n..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(&wire[4..4 + n])
}

/// Decode a wrapper from its wire form.
#[must_use]
pub fn decode_spend(wire: &[u8]) -> Option<USpend> {
    postcard::from_bytes(spend_from_wire(wire)?).ok()
}

/// ⭐ B4 — the spend's statement digest: `sponge(lc ‖ c_end ‖ R)`. The note's nullifier is in no statement: the wrapper
/// opens `lc` to it privately, its spend gate publishes its epoch tag, and the carrier proves that tag absent per epoch.
#[must_use]
pub fn spend_io_b4(leaf_commit: &Lanes, c_end: &Lanes, r_root: &Lanes, beta: Fa4) -> Lanes {
    let words: Vec<Fa4> = leaf_commit.iter().chain(c_end).chain(r_root).copied().chain(core::iter::once(beta)).collect();
    sponge_words(&words)
}

fn lanes_digest(l: &Lanes) -> usdm_decider::poseidon2_compress::Digest {
    core::array::from_fn(|i| u64::from(l[i].as_canonical_u32()))
}
fn digest_lanes(d: &usdm_decider::poseidon2_compress::Digest) -> Lanes {
    core::array::from_fn(|i| Fa4::from_u64(d[i]))
}

/// The spend wrapper's builder: one family child (the list carrier), the spent entry selected by a hidden mark with its
/// created bit set, its leaf bound to the spend's member tuple by `P(P(leaf, binder), blind)`, one claim.
fn wrap_u_builder(fam: Option<&Family>, shape: Shape, nvars: usize, pub_len: usize, vals: Option<&WrapVals<'_>>) -> Result<(Builder, UClaim), String> {
    let k = shape.0;
    let mut b = Builder::new();
    let with = vals.is_some();
    let zero = [Fa4::ZERO; RATE];
    let (nf_v, leaf_v, lc_v, ce_v, blind_v, beta_v) = match vals {
        Some(v) => {
            // the spent note: the list's entry `j` when the carrier made it, the tail's own when the open epoch did (B1b)
            let (nf, leaf, beta) = match (v.tail.made, v.tail.spent) {
                (true, Some(e)) => e,
                (true, None) => return Err("a tail-made spend names no note".into()),
                (false, _) => *v.entries.get(v.j).ok_or("the spent entry is not in the list")?,
            };
            // ⭐ B4: the binder IS the note's nullifier (the spend gate's `P(P(leaf, nf), blind)`), private here
            let inner = usdm_decider::poseidon2_compress::compress(&lanes_digest(&leaf), &lanes_digest(&nf));
            let lc = usdm_decider::poseidon2_compress::compress(&inner, &lanes_digest(&v.blind));
            (nf, leaf, digest_lanes(&lc), lanes_of_u32(&v.carrier.c_end).ok_or("non-canonical")?, v.blind, beta)
        }
        None => (zero, zero, zero, zero, zero, Fa4::ZERO),
    };
    let sh = load_shared(&mut b, fam, with);
    let nfa = b.load(&nf_v);
    let lca = b.load(&lc_v);
    let cea = b.load(&ce_v);
    let ew: Vec<Fa4> = vals.map_or(vec![Fa4::ZERO; k * crate::absence_ssa::ENTRY_W], |v| v.entries.iter().flat_map(crate::absence_ssa::entry_words).collect());
    let ea = b.load(&ew);
    let list_d = sponge_addrs(&mut b, &ea);
    let cs_v = vals.map_or(Some(zero), |v| lanes_of_u32(&v.carrier.c_start)).ok_or("non-canonical")?;
    let csa = b.load(&cs_v);
    let fsa = b.load(&vals.map_or(vec![Fa4::ZERO; k], |v| v.carrier.f_start.iter().map(|&x| bit(x)).collect()));
    let fea = b.load(&vals.map_or(vec![Fa4::ZERO; k], |v| v.carrier.f_end.iter().map(|&x| bit(x)).collect()));
    let la = b.load(&leaf_v);
    // ⭐ B4 layer 7 — the spent entry's bucket, stated in the io: the node holds it to the gate's published tag
    let ba = b.load(&[beta_v]);
    // ⭐ B1b — THE TAIL (plan §20): `R` (stated), the made-in-the-open-epoch bit `t` (hidden, boolean), and the leaf's walk of
    // TAIL_DEPTH levels; `t = 1` ⇒ the walk reaches `R`. Laid on EVERY spend (one shape); with `t = 0` it is multiplied away.
    let tail_v = vals.map_or_else(|| Tail::held([Fa4::ZERO; RATE]), |v| v.tail.clone());
    // ⭐ CERT-SETTLE-CARRY T2: the tail walks to R* = comp(R, W) — the open epoch's records AND the unfolded window of a recent block
    // (`span_chain::tail_root_star`), one level more, so a note of a grafted, unfolded block walks it like a record's (which half is
    // private: the walk's index bit at `TAIL_DEPTH`)
    if tail_v.path.len() != crate::span_chain::TAIL_STAR_DEPTH {
        return Err("a tail walk of another depth".into());
    }
    let ra = b.load(&tail_v.r_root);
    // `t` needs no booleanity row: it enters only as `t·(walk − R) = 0` and `(1 − t)·(entry − spent) = 0`, and a `t` outside
    // {0, 1} must satisfy BOTH, which is strictly stronger than either (MEASURED why rows matter: the wrapper must stay
    // inside 2^14 rows or it is laid at 2^17 and proves 3× slower, u7 2026-11-22: 16,385 rows, 46 s)
    let ta = base(b.load(&[bit(tail_v.made)])[0]);
    // ⭐⭐ SAT-PRIV step 3 — THE DUMMY EXEMPTION (BORROWED: Zcash Orchard proves a spent note's membership only when its value is not
    // zero, inside the ZK proof). `z` (hidden) may be 1 only for the DUMMY LEAF `K` (`whir_rec_block::dummy_leaf`): `z·(la_l − K_l) = 0`
    // on lanes 0..DUMMY_LANES, and no gate's opening reaches K. When `z = 1` the tail, list, end-bit and start-bit laws are multiplied
    // away (a dummy is in no record) — the cross-bind is NOT: the wrapper still vouches for exactly the gate's lc, whose leaf is K only
    // on a dummy leg B of value 0. `z` needs no booleanity row: it enters only as `z·(la − K) = 0` and as the factor `1 − z`; a
    // `z ∉ {0, 1}` meets the first only at the dummy leaf and keeps every law in force through the second. Cost: 11 multiply-adds.
    let za = base(b.load(&[bit(vals.is_some_and(|v| v.dummy))])[0]);
    {
        let kd = usdm_decider::whir_rec_block::dummy_leaf();
        for l in 0..DUMMY_LANES {
            let k = b.konst_ext(-Ea4::from(Fa4::from_u64(kd[l])));
            let d = b.add(base(la[l]), k);
            b.assert_mul_add_zero(za, d, Ext::ZERO);
        }
    }
    let one_z = b.sub(Ext::ONE, za);
    let ta_g = b.mul(ta, one_z); // the tail's law, off for a dummy
    let one_t = b.sub(Ext::ONE, ta);
    let one_t = b.mul(one_t, one_z); // the list's laws, off for a dummy
    {
        let pa = b.load(&[Fa4::from_u64(tail_v.index)])[0];
        let mut walk: [Addr; RATE] = la[..RATE].try_into().map_err(|_| "eight lanes")?;
        let mut ix = pa;
        for s in &tail_v.path {
            let sib: [Addr; RATE] = b.load(s)[..RATE].try_into().map_err(|_| "eight lanes")?;
            let (nx, i2, _) = b.comp(walk, sib, ix, crate::ssa::ONE, Fa4::ONE, None);
            walk = nx;
            ix = i2;
        }
        // no leftover-index row: the root a walk reaches depends only on the low TAIL_DEPTH bits it consumed, and the index
        // is never stated, so higher bits change nothing the statement binds
        let _ = ix;
        for l in 0..RATE {
            let d = b.sub(base(walk[l]), base(ra[l]));
            b.assert_mul_add_zero(ta_g, d, Ext::ZERO); // t = 1 ⇒ the leaf's walk reaches R (⭐⭐ a dummy: no walk)
        }
    }
    // ⭐ A-F114 — ONE SLOT, NO SELECTOR (the admitted shape is one entry, `ADMITTED_SPEND_SHAPE.0 == 1`): the spent entry can
    // only be entry 0, so the selector the k-slot form proves (`m_i` boolean, `Σ m_i = 1`, the selected lanes) is the
    // constant 1, and what it proves is exactly: entry 0's nullifier and leaf are the statement's, and its end bit is set.
    // MEASURED why it matters (u7, 2026-11-22): the k-slot form laid 16,386 rows, two over the 2^14 a blinded wrapper must
    // fit in to stay inside 2^15, so the wrapper was laid at 2^16 (prove 6.69 s); ~55 ALU operations become 17.
    // ⭐ B1b: each holds when the note's creation is the CARRIER's (`t = 0`); a note made in the open epoch (`t = 1`) is not in
    // the carrier's list at all, its creation is the walk above, and its absence after the carrier's end is the node's own
    // window check (`canon_absence_refusal`: `spent_after(nf, end)`).
    if k == 1 {
        // entry 0 IS the spent note, by digest: the list digest is `sponge(entry nf ‖ entry leaf)` for one entry, so equal
        // digests are equal pairs (Poseidon2 collision resistance, the assumption every digest here rests on). MEASURED why
        // a digest and not 16 lane checks: the wrapper's rows are its multiply-adds (u0: 65,537 at 4 a row = 16,385 rows,
        // ONE over 2^14), and two permutations sit in other columns while 16 lane checks cost 32 multiply-adds.
        let spent_words: Vec<Addr> = nfa.iter().chain(la.iter()).chain(ba.iter()).copied().collect();
        let spent_d = sponge_addrs(&mut b, &spent_words);
        for l in 0..RATE {
            let d = b.sub(base(list_d[l]), base(spent_d[l]));
            b.assert_mul_add_zero(one_t, d, Ext::ZERO);
        }
        let unset = b.sub(Ext::ONE, base(fea[0]));
        b.assert_mul_add_zero(one_t, unset, Ext::ZERO);
        // ⛔ A-F119 — THE CARRIER STARTED UNCREATED: `F_start` is the carrier's ASSUMPTION (a merge discharges it with its left
        // child's `F_end`), so a wrapper that reads only `F_end` takes a one-epoch leaf that ASSUMED the note made (`F_start =
        // 1`) over real records as proof the note exists: any made-up `(nf, leaf)` spends (inflation). The spent entry's bit
        // must be unset at the carrier's start, so its `F_end` can only come from the record that made it. cons: one
        // multiply-add (65,521 → 65,522, still 16,381 rows inside 2^14).
        if !lie_skips_start() {
            b.assert_mul_add_zero(one_t, base(fsa[0]), Ext::ZERO);
        }
        if vals.is_some_and(|v| v.j != 0) {
            return Err("a one-slot list spends only its entry 0".into());
        }
    }
    let mut msum = Ext::ZERO;
    let mut acc_nf = [Ext::ZERO; RATE];
    let mut acc_leaf = [Ext::ZERO; RATE];
    let mut acc_beta = Ext::ZERO;
    let mut acc_bit = Ext::ZERO;
    let mut acc_start = Ext::ZERO;
    for i in 0..k {
        if k == 1 {
            break; // the one-slot form above
        }
        let m = b.load_ext(Ea4::from(bit(vals.is_some_and(|v| v.j == i && !v.tail.made))));
        let nm = b.sub(Ext::ZERO, m);
        b.assert_mul_add_zero(m, m, nm);
        msum = b.add(msum, m);
        for l in 0..RATE {
            let dn = b.sub(base(ea[i * crate::absence_ssa::ENTRY_W + l]), base(nfa[l]));
            acc_nf[l] = b.mul_add(m, dn, acc_nf[l]);
            let dl = b.sub(base(ea[i * crate::absence_ssa::ENTRY_W + RATE + l]), base(la[l]));
            acc_leaf[l] = b.mul_add(m, dl, acc_leaf[l]);
        }
        let db = b.sub(base(ea[i * crate::absence_ssa::ENTRY_W + 2 * RATE]), base(ba[0]));
        acc_beta = b.mul_add(m, db, acc_beta);
        let unset = b.sub(Ext::ONE, base(fea[i]));
        acc_bit = b.mul_add(m, unset, acc_bit);
        acc_start = b.mul_add(m, base(fsa[i]), acc_start); // ⛔ A-F119: the spent slot started uncreated
    }
    if k != 1 {
        b.assert_eq(msum, one_t); // one slot spent when the carrier made the note (t = 0), none when the tail did
        for l in 0..RATE {
            b.assert_eq(acc_nf[l], Ext::ZERO);
            b.assert_eq(acc_leaf[l], Ext::ZERO);
        }
        b.assert_eq(acc_bit, Ext::ZERO);
        b.assert_eq(acc_beta, Ext::ZERO);
        b.assert_eq(acc_start, Ext::ZERO);
    }
    let bla = b.load(&blind_v);
    let e8 = |a: &[Addr]| -> [Ext; 8] { core::array::from_fn(|i| base(a[i])) };
    let inner = crate::prod_perm_ssa::production_compress(&mut b, e8(&la), e8(&nfa));
    let lc = crate::prod_perm_ssa::production_compress(&mut b, inner, e8(&bla));
    for l in 0..RATE {
        b.assert_eq(lc[l], base(lca[l]));
    }
    let mut claims = Vec::new();
    let io_c = abs_io_addrs(&mut b, &list_d, &csa, &cea, &fsa, &fea);
    emit_family_child(&mut b, fam, nvars, pub_len, &sh, io_c, vals.map(|v| v.carrier), &mut claims)?;
    let sw: Vec<Addr> = lca.iter().chain(cea.iter()).chain(ra.iter()).chain(ba.iter()).copied().collect();
    let io_own = sponge_addrs(&mut b, &sw);
    let c = finish(&mut b, fam, nvars, with, &sh, &io_own, &claims)?;
    Ok((b, c))
}

#[cfg(test)]
thread_local! {
    /// ⛔ A-F119 TAMPER ONLY: a LYING PROVER that lays the wrapper without the start-bit row (tests only; never compiled in).
    static LIE_SKIP_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn lie_skips_start() -> bool {
    LIE_SKIP_START.with(std::cell::Cell::get)
}

#[cfg(not(test))]
const fn lie_skips_start() -> bool {
    false
}

/// ⭐ A-F114 — a family's shape: `(entries, tag chunks, output chunks, records a leaf spans)`. ⭐ PERFECT-CHAIN B1: the one
/// leaf is the span form's (`span_chain::span_leaf_builder`), so a shape is `(entries, 0, LEAF_DEPTH, SPAN_FIXED_RECORDS)`
/// and any other is refused when its family is built; the chunked leaf (`absence_ssa::span_leaf_builder`, ≈ 2^11 rows ×
/// entries × records) is no longer laid by the family.
pub type Shape = (usize, usize, usize, usize);

/// The statement-only builders of the three programs at `(n, p)`.
fn builders(shape: Shape, n: usize, p: usize) -> Result<Vec<Builder>, String> {
    let (lb, ..) = leaf_u_builder(shape, None, None)?;
    let (mb, _) = merge_u_builder(None, shape, n, p, None)?;
    let (rb, _) = reshape_u_builder(None, shape, n, p, None)?;
    Ok(vec![lb, mb, rb])
}

type FamilySlots = [std::sync::Mutex<Option<std::sync::Arc<Family>>>; FAMILY_FIXPOINTS.len()];

/// The family of `shape = (entries, tag chunks, output chunks)`: its three programs iterated to ONE shape (the merge and
/// the reshape verify a child of the family's own shape), then their digests, the leaf's claim and the wrapper.
/// One independent slot per fixed program shape, unchanged across reorgs and rebuilt on restart.
/// Hold its lock only for a local layout or Arc clone. An error leaves it empty for retry. Other
/// shapes still take the full search and cannot grow the resident set of programs.
pub fn family(shape: Shape) -> Result<std::sync::Arc<Family>, String> {
    static SLOTS: FamilySlots = [const { std::sync::Mutex::new(None) }; FAMILY_FIXPOINTS.len()];
    family_in(shape, &SLOTS)
}

fn family_in(shape: Shape, slots: &FamilySlots) -> Result<std::sync::Arc<Family>, String> {
    use std::sync::Arc;
    let Some(i) = FAMILY_FIXPOINTS.iter().position(|f| f.0 == shape) else {
        return build_family(shape, None);
    };
    let mut slot = slots[i].lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(f) = slot.as_ref() {
        return Ok(Arc::clone(f));
    }
    let (_, n, p) = FAMILY_FIXPOINTS[i];
    let f = build_family(shape, Some((n, p)))?;
    *slot = Some(Arc::clone(&f));
    Ok(f)
}

fn build_family(shape: Shape, known: Option<(usize, usize)>) -> Result<std::sync::Arc<Family>, String> {
    let programs = |bs: &[Builder], nvars, pub_len| -> Result<Vec<Program>, String> {
        bs.iter()
            .map(|b| lay_family_cache(b, FamilyLayout::Uniform { nvars, pub_len })).collect()
    };
    // ⭐ FAMILY-FIXPOINT-KNOWN (lane speed5-tests, 2026-12-11; the real-work inventory's `ssa::lay_min_placed < absence_u::family`
    // root, 20.9 % of run 401dcdc7c's busy samples): the search below lays the three programs once a round, up to 8 rounds, only to
    // find `(nvars, pub_len)`, a constant of the shape. For a shape in [`FAMILY_FIXPOINTS`] the programs are laid ONCE at the recorded
    // pair and kept when every one lays at exactly `nvars` — the search's own stop condition (`lay_uniform` refuses more than
    // `pub_len` public entries), so the family is byte for byte the one the search builds (`family_fixpoints_are_the_searchs` pins the
    // pair to the search). A pair that does not hold falls through to the search.
    if let Some((n, p)) = known {
        let bs = builders(shape, n, p)?;
        if let Ok(progs) = programs(&bs, n, p) {
            if progs.iter().all(|pr| pr.nvars == n) {
                return family_at(shape, n, p, progs);
            }
        }
    }
    let (n, p) = family_fixpoint(shape)?;
    let bs = builders(shape, n, p)?;
    // ⭐ PHONE-RAM: the family's programs are read by verifiers and by the stacked table only (its provers lay their own,
    // `prove_node`), so it keeps their rows, never dense columns (capture A's "absence family 149" MB)
    family_at(shape, n, p, programs(&bs, n, p)?)
}

/// The recorded `(shape, nvars, pub_len)` fixpoints of the shapes a node builds ([`family`]); each pinned to the search.
pub const FAMILY_FIXPOINTS: [(Shape, usize, usize); 2] = [(EPOCH_LEAF_SHAPE, FIX_EPOCH_LEAF.0, FIX_EPOCH_LEAF.1), (SPAN_FORM_SHAPE, FIX_SPAN_FORM.0, FIX_SPAN_FORM.1)];
const FIX_EPOCH_LEAF: (usize, usize) = (15, 233);
const FIX_SPAN_FORM: (usize, usize) = (15, 233);

/// The search: the three programs iterated to ONE `(nvars, pub_len)` (the merge and the reshape verify a child of the family's own
/// shape).
fn family_fixpoint(shape: Shape) -> Result<(usize, usize), String> {
    let (mut n, mut p) = (crate::ssa::MIN_NVARS, STMT_LANES);
    for _ in 0..8 {
        let bs = builders(shape, n, p)?;
        let mut n2 = n;
        let mut p2 = STMT_LANES;
        for bl in &bs {
            let (_, pr) = crate::ssa::lay(bl)?;
            n2 = n2.max(pr.nvars);
            p2 = p2.max(pr.public.len());
        }
        if n2 == n && p2 <= p {
            return Ok((n, p));
        }
        n = n2;
        p = p2;
    }
    Err("the family's shape does not reach a fixpoint in 8 rounds".into())
}

/// Build the digests, leaf claim and wrapper without publishing an incomplete layout.
fn family_at(shape: Shape, n: usize, p: usize, progs: Vec<Program>) -> Result<std::sync::Arc<Family>, String> {
    let digests: Vec<Lanes> = progs.iter().map(pub_digest).collect();
    let empty_prog = Program { rows: 0, nvars: 0, table: std::sync::Arc::default(), dense: Some(std::sync::Arc::new(Vec::new())), public: Vec::new(), statement: Vec::new(), quarter: false };
    let mut fam = Family {
        shape, nvars: n, pub_len: p, progs, digests, leaf_claim: UClaim { y: Vec::new(), v: Vec::new() },
        wrap: empty_prog, comb: std::sync::OnceLock::new(), enrol: std::sync::OnceLock::new(), enrol_claim: std::sync::OnceLock::new(),
        #[cfg(feature = "sim-double")]
        leaf_fold: crate::fold_claims::PublicFold::default(),
    };
    let y0 = vec![Ea4::ZERO; n + KBITS];
    let v0 = fam.comb_at(&y0).ok_or("the zero point")?;
    fam.leaf_claim = UClaim { y: y0.iter().map(|e| u4(*e)).collect(), v: v0.iter().map(|e| u4(*e)).collect() };
    let (wb, _) = wrap_u_builder(None, shape, n, p, None)?;
    fam.wrap = lay_family_cache(&wb, FamilyLayout::Blinded)?;
    Ok(std::sync::Arc::new(fam))
}

fn prove_node(b: &Builder, fam: &Family) -> Option<Vec<u8>> {
    // ⛔ WALLET-EPOCH-LEAF (lane speed5-b4, 2026-11-26): every refusal names itself. MEASURED (m22 on ef64019c): "[epoch-leaf] not proven
    // at the prover: the trace did not prove" 57 times, no further reason — the builder's own mismatch (it names the phase and the
    // checked lane) was dropped here. DIGITAL-CASH-PRIVACY-REVIEWED: the phase name and the lane's ADDRESS only — the mismatch's
    // field values are cut, so no witness value (an amount, an opening, a key lane) is ever written to a log.
    if let Some(m) = &b.mismatch {
        let phase = m.split(']').next().unwrap_or("").trim_start_matches('[');
        let addr = m.split("its address ").nth(1).and_then(|r| r.split_whitespace().next()).unwrap_or("?");
        eprintln!("[prove-node] ⛔ the builder's trace breaks a constraint in phase [{phase}] at lane address {addr}");
        return None;
    }
    if crate::tree_ssa::sim_double_armed() {
        // CARRIER-DOUBLE: the marker of exactly the statement the builder laid (every native check above has passed)
        let svals: Vec<Fa4> = b.statement.iter().map(|a| b.val(*a)).collect();
        return Some(carrier_mark(&svals));
    }
    let (rows, prog) = match lay_uniform(b, fam.nvars, fam.pub_len) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("[prove-node] ⛔ the trace does not lay in its family: {e:?}");
            return None;
        }
    };
    if prog.nvars != fam.nvars {
        eprintln!("[prove-node] ⛔ the program has {} variables, its family {}", prog.nvars, fam.nvars);
        return None;
    }
    let cols = match crate::ssa::execute(b, &rows, &prog) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[prove-node] ⛔ the trace does not execute: {e:?}");
            return None;
        }
    };
    let proof = crate::ssa_door::prove(&prog, cols);
    if proof.is_none() {
        eprintln!("[prove-node] ⛔ the prover refused an executed trace");
    }
    proof
}

/// ⭐ PERFECT-CHAIN B1 — prove a leaf over ONE whole aligned span (`span_chain::whole_span`) in the family of
/// `(k, 0, LEAF_DEPTH, SPAN_FIXED_RECORDS)`. `None` for anything else, or when the span carries an entry's nullifier.
#[must_use]
pub fn prove_span(entries: &[Entry], c_start: Lanes, f_start: &[bool], recs: &[SpanRecord]) -> Option<Vec<u8>> {
    if !crate::span_chain::whole_epoch(recs) {
        return None;
    }
    let shape = (entries.len(), 0, crate::span_chain::LEAF_DEPTH, recs.len());
    let fam = family(shape).ok()?;
    let v = SpanLeafVals { entries, c_start, f_start, recs, force_created: None };
    let cd = fam.leaf_claim.digest();
    let dw = fam.digest_words();
    let (b, list, cs, ce, fe) = leaf_u_builder(shape, Some((LeafVals::Span(&v), &dw, &cd)), None).ok()?;
    let proof = prove_node(&b, &fam)?;
    postcard::to_allocvec(&UProof { proof, kind: LEAF, shape, nfs_d: lanes_u32(&list), c_start: lanes_u32(&cs), c_end: lanes_u32(&ce), f_start: f_start.to_vec(), f_end: fe, claim: fam.leaf_claim.clone() }).ok()
}

/// ⭐ PERFECT-CHAIN B4b — prove a leaf over 1 ..= [`crate::epoch_chain::LEAF_EPOCHS`] consecutive whole epochs of the EPOCH
/// CHAIN from `g_start`, in the family of [`EPOCH_LEAF_SHAPE`] (with `entries.len()` entries). `None` for anything else, or
/// when an epoch carries an entry's tag for that epoch (the carrier drops a spent note before it proves).
#[must_use]
pub fn prove_epochs(entries: &[Entry], g_start: Lanes, f_start: &[bool], epochs: &[crate::epoch_chain::EpochRec]) -> Option<Vec<u8>> {
    prove_epoch_lists(entries, g_start, f_start, epochs, None)
}

impl crate::epoch_chain::PreparedEpoch {
    /// Prove one list at this close. All entries, flags and proving calls stay local to the list.
    #[must_use]
    pub fn prove_epochs(&self, entries: &[Entry], g_start: Lanes, f_start: &[bool]) -> Option<Vec<u8>> {
        prove_epoch_lists(entries, g_start, f_start, std::slice::from_ref(self.epoch()), Some(self))
    }
}

fn prove_epoch_lists(entries: &[Entry], g_start: Lanes, f_start: &[bool], epochs: &[crate::epoch_chain::EpochRec], prepared: Option<&crate::epoch_chain::PreparedEpoch>) -> Option<Vec<u8>> {
    // ⛔ WALLET-EPOCH-LEAF (lane speed5-b4, 2026-11-26): a refusal says which stage refused and why, once per call. MEASURED: the m22
    // payer logged "the epoch's leaf did not prove" every pass with no reason, because the builder's own error was dropped by `.ok()?`
    // (a verifier discarding what it learned, A-F57's class). DIGITAL-CASH-PRIVACY-REVIEWED: stage names, counts and the builder's
    // message — shape errors over public epoch structure, never a note, tag, amount, key or owner.
    let refuse = |stage: &str, why: String| {
        eprintln!("[epoch-leaf] ⛔ not proven at {stage}: {why} ({} entr(ies), {} epoch(s))", entries.len(), epochs.len());
        // ⛔ WALLET-EPOCH-LEAF — OPT-IN CAPTURE FOR AN OFFLINE REPLAY (test rigs only). With `MONEROUSD_EPOCH_DUMP` naming a folder, the
        // exact inputs of a refused leaf are written there (postcard of (entries, g_start, f_start, epochs)) so a pin replays them under
        // the debug builder in seconds. Unset (every real wallet), nothing is written. DIGITAL-CASH-PRIVACY-REVIEWED: the inputs are this
        // wallet's own carrier state; the capture exists only when the operator of a TEST wallet asks for it, and stays on its machine.
        // LOCAL-STORAGE-REQUIRED: a diagnostic of a refusal the proof cannot explain itself (the native walk passes, the circuit's fails):
        // its exact inputs are the only way to replay it; never read back by a node or wallet, never authority.
        // bound: one file per process, overwritten in place (a few KB: one epoch's records), and only while the variable is set.
        if let Some(dir) = std::env::var_os("MONEROUSD_EPOCH_DUMP") {
            if let Ok(bytes) = postcard::to_allocvec(&(entries.to_vec(), g_start, f_start.to_vec(), epochs.to_vec())) {
                let p = std::path::Path::new(&dir).join(format!("epoch-leaf-{}.bin", std::process::id()));
                let _ = std::fs::write(&p, bytes);
                eprintln!("[epoch-leaf] the refused inputs were written for an offline replay ({})", p.display());
            }
        }
        None
    };
    if !crate::epoch_chain::consecutive(epochs) {
        return refuse("the epoch order", "the epochs are not consecutive".to_string());
    }
    let shape = (entries.len(), 0, EPOCH_LEAF_SHAPE.2, EPOCH_LEAF_SHAPE.3);
    let fam = match family(shape) {
        Ok(f) => f,
        Err(e) => return refuse("the proof family", format!("{e:?}")),
    };
    let v = crate::epoch_chain::EpochLeafVals { entries, g_start, f_start, epochs, force_created: None };
    let cd = fam.leaf_claim.digest();
    let dw = fam.digest_words();
    let (b, list, gs, ge, fe) = match leaf_u_builder(shape, Some((LeafVals::Epoch(&v), &dw, &cd)), prepared) {
        Ok(x) => x,
        Err(e) => return refuse("the leaf builder", format!("{e:?}")),
    };
    let Some(proof) = prove_node(&b, &fam) else { return refuse("the prover", "the trace did not prove".to_string()) };
    postcard::to_allocvec(&UProof { proof, kind: LEAF, shape, nfs_d: lanes_u32(&list), c_start: lanes_u32(&gs), c_end: lanes_u32(&ge), f_start: f_start.to_vec(), f_end: fe, claim: fam.leaf_claim.clone() }).ok()
}

/// The epoch chain's value after `epochs` from `g` (`epoch_chain::step_g`, each in turn). `None` past a bound.
#[must_use]
pub fn step_g(g: &Lanes, epochs: &[crate::epoch_chain::EpochRec]) -> Option<Lanes> {
    epochs.iter().try_fold(*g, |g, e| crate::epoch_chain::step_g(&g, e))
}

/// Merge two family proofs whose spans and bits meet, with the ONE merge program.
#[must_use]
pub fn prove_merge(left: &[u8], right: &[u8]) -> Option<Vec<u8>> {
    let l: UProof = postcard::from_bytes(left).ok()?;
    let r: UProof = postcard::from_bytes(right).ok()?;
    if l.shape != r.shape || l.nfs_d != r.nfs_d || l.c_end != r.c_start || l.f_end != r.f_start {
        return None;
    }
    let fam = family(l.shape).ok()?;
    let (b, claim) = merge_u_builder(Some(&fam), l.shape, fam.nvars, fam.pub_len, Some([&l, &r])).ok()?;
    let proof = prove_node(&b, &fam)?;
    postcard::to_allocvec(&UProof { proof, kind: MERGE, shape: l.shape, nfs_d: l.nfs_d, c_start: l.c_start, c_end: r.c_end, f_start: l.f_start, f_end: r.f_end, claim }).ok()
}

/// Restate a carrier over `old` as one over `new`, where the `replaced` slots take new entries uncreated at both ends (a
/// note joins an empty slot before the record that makes it; a spent note's slot is cleared). Kept slots must be equal.
#[must_use]
pub fn prove_reshape(child: &[u8], old: &[Entry], new: &[Entry], replaced: &[bool]) -> Option<Vec<u8>> {
    let c: UProof = postcard::from_bytes(child).ok()?;
    let fam = family(c.shape).ok()?;
    if old.len() != new.len() || old.len() != replaced.len() || old.iter().zip(new).zip(replaced).any(|((o, n), r)| !*r && o != n) {
        return None; // a kept slot that changed: no statement covers it
    }
    let none = vec![false; old.len()];
    let v = ReshapeVals { child: &c, old, new, replaced, relabel: &none, bits: &none };
    let (b, claim) = reshape_u_builder(Some(&fam), c.shape, fam.nvars, fam.pub_len, Some(&v)).ok()?;
    let proof = prove_node(&b, &fam)?;
    let fs: Vec<bool> = c.f_start.iter().zip(replaced).map(|(f, r)| *f && !*r).collect();
    let fe: Vec<bool> = c.f_end.iter().zip(replaced).map(|(f, r)| *f && !*r).collect();
    postcard::to_allocvec(&UProof { proof, kind: RESHAPE, shape: c.shape, nfs_d: lanes_u32(&nfs_digest(new)), c_start: c.c_start, c_end: c.c_end, f_start: fs, f_end: fe, claim }).ok()
}

/// ⭐ PERFECT-CHAIN B4b — RELABEL a keeper's proof: every slot `j` with `relabel[j]` holds `(nf, keeper_leaf(), Fa4::ZERO)` in `child`'s list
/// and `(nf, leaf, Fa4::ZERO)` in `new`, its bits stated `bits[j]` at both ends; every other slot is kept. The one RESHAPE program proves
/// it (no new kind). `None` for anything else.
#[must_use]
pub fn prove_relabel(child: &[u8], old: &[Entry], new: &[Entry], relabel: &[bool], bits: &[bool]) -> Option<Vec<u8>> {
    let c: UProof = postcard::from_bytes(child).ok()?;
    let fam = family(c.shape).ok()?;
    let k = old.len();
    if new.len() != k || relabel.len() != k || bits.len() != k {
        return None;
    }
    for j in 0..k {
        let ok = if relabel[j] { old[j].0 == new[j].0 && old[j].1 == keeper_leaf() && !c.f_start[j] && !c.f_end[j] } else { old[j] == new[j] };
        if !ok {
            return None;
        }
    }
    let replaced = vec![false; k];
    let v = ReshapeVals { child: &c, old, new, replaced: &replaced, relabel, bits };
    let (b, claim) = reshape_u_builder(Some(&fam), c.shape, fam.nvars, fam.pub_len, Some(&v)).ok()?;
    let proof = prove_node(&b, &fam)?;
    let pick = |f: &[bool]| -> Vec<bool> { (0..k).map(|j| if relabel[j] { bits[j] } else { f[j] }).collect() };
    postcard::to_allocvec(&UProof { proof, kind: RESHAPE, shape: c.shape, nfs_d: lanes_u32(&nfs_digest(new)), c_start: c.c_start, c_end: c.c_end, f_start: pick(&c.f_start), f_end: pick(&c.f_end), claim }).ok()
}

/// ⭐ THE CARRIER DOOR: the family proof `bytes` proves the list `list_d` absent, from `c_start` (bits `f_start`) to `c_end`
/// (bits `f_end`), from each entry's making on. Native: the one claim against the stacked table, the statement with the
/// family's real program digests (which bind every child's constants at every level below), the SSA door.
/// ⛔ A-F114 (2026-11-22): the door NAMES the one shape it admits (`shape`), and a proof of any other shape is refused
/// BEFORE its family is built. Without it the proof's own bytes chose the shape: a hostile `(10^6, …)` made a verifying
/// node lay that family's programs (unbounded work, §9.6 (5)) and keep them in the family cache for ever (unbounded
/// memory, the NO GROWTH pillar), one entry per shape a peer cared to name.
#[must_use]
pub fn verify(bytes: &[u8], shape: Shape, list_d: &Lanes, c_start: &Lanes, f_start: &[bool], c_end: &Lanes, f_end: &[bool]) -> bool {
    let Ok(u) = postcard::from_bytes::<UProof>(bytes) else { return false };
    if u.shape != shape {
        return false; // a shape this door does not admit: no family is built for it
    }
    let Ok(fam) = family(u.shape) else { return false };
    if usize::from(u.kind) >= KINDS || f_start.len() != u.shape.0 || f_end.len() != u.shape.0 {
        return false;
    }
    if u.nfs_d != lanes_u32(list_d) || u.c_start != lanes_u32(c_start) || u.c_end != lanes_u32(c_end) || u.f_start != f_start || u.f_end != f_end {
        return false;
    }
    if !claim_shaped(&fam, &u.claim) {
        return false;
    }
    let io = abs_io(list_d, c_start, c_end, f_start, f_end);
    let svals: Vec<Fa4> = io.iter().copied().chain(fam.digest_words()).chain(u.claim.digest()).collect();
    let prog = &fam.progs[usize::from(u.kind)];
    if crate::tree_ssa::sim_double_armed() && u.proof == carrier_mark(&svals) {
        // CARRIER-DOUBLE: the marker of exactly this statement (another statement, or a flipped byte, is no marker and meets the verifier)
        return prog.statement.len() == STMT_LANES;
    }
    claim_holds(&fam, &u.claim)
        && prog.statement.len() == STMT_LANES
        && crate::ssa_door::verify(&u.proof, &crate::tree_ssa::stated_view(prog, &svals))
}

/// A claim of the family's shape (its point and its values the right lengths): the cheap half of [`claim_holds`], checked before a
/// marker is read.
fn claim_shaped(fam: &Family, c: &UClaim) -> bool {
    c.y.len() == fam.nvars + KBITS && c.v.len() == NFIXED
}

/// The claim lies on the family's stacked table (`comb_at`, a native evaluation over all three programs' rows).
/// ⭐ CLAIM-AFTER-MARK (lane speed5-tests, 2026-12-11; the real-work inventory's `FixedRows::row_with < Program::fixed_at` and
/// `Family::comb_at` roots, 5.7 % of run 401dcdc7c's busy samples): each verifier reads the double's marker FIRST and runs this only on
/// the real path. A marker binds the statement `io ‖ D0 ‖ D1 ‖ D2 ‖ claim digest`, so a changed claim is no marker and meets this check
/// and the real verifier exactly as before; a real proof's verdict is unchanged (`claim_after_mark_*` pins).
fn claim_holds(fam: &Family, c: &UClaim) -> bool {
    if !claim_shaped(fam, c) {
        return false;
    }
    let y: Vec<Ea4> = c.y.iter().map(e4).collect();
    let v: Vec<Ea4> = c.v.iter().map(e4).collect();
    fam.comb_at(&y) == Some(v)
}

/// ⭐ A-F114 — THE WRAPPER IS PUBLISHED, SO IT IS BLINDED (DIGITAL CASH; audit 17:40 → 18:30). The wrapper is the one proof
/// of a spend every node sees, and its witness holds the spent leaf, its binder and blind, and the list. The SSA door
/// opens unmasked evaluations of the committed table (`ssa_door.rs`: `slot_at_x`, the zerocheck's row at `r`, GKR, the
/// WHIR opening), so the table is laid one variable TALLER than `lay` gives ([`lay_wrap`]): every laid row sits in one
/// half, and every committed cell no laid row occupies is fresh OS randomness
/// ([`blind_padding`]). BORROWED: the spend carrier's blinded rows (`committed_air::prove_air_blinded_bytes`, §BE-1/§BI:
/// "doubles the height, fills the new half with fresh OS randomness"). It costs no constraint: every SSA law is
/// multiplied by a fixed selector and every bus leaf's numerator is a fixed multiplicity (`ssa::ssa_residuals_with`,
/// `ssa::bus_leaves`), all zero on a padding row, so a random padding row is read by nothing. Prover and verifier lay the
/// same program (a lay is a function of the operation list alone); rows are bit-reversed (`ssa::row_at`), so the random
/// half is the one whose LAST row bit is 1. cons: the wrapper's table doubles (2^15 → 2^16 rows
/// at `SPEND_SHAPE`), so its prove time roughly doubles (MEASURED by u7) and its opening gains one round. The carrier's
/// leaves and merges never leave the spender and stay unblinded. NOT CONFIRMED: that blinded rows make the GKR bus's
/// layer claims simulatable (§BE-1 accepted them for the row-local zerocheck; the SSA bus is GKR).
fn lay_wrap(b: &Builder) -> Result<(Vec<crate::ssa::RowPlan>, Program), String> {
    // the smallest table whose QUARTER holds every laid row, placed by `ssa::place_row` (a function of the operation list alone)
    crate::ssa::lay_at_quarter(b, crate::ssa::MIN_NVARS)
}

/// Fill every committed cell of every row NO laid row occupies with fresh OS randomness. A laid row `li` sits at
/// `ssa::row_at(li, nvars)` (bit-reversed), never at `li`: MEASURED 2026-11-22, randomizing indices past `real_rows`
/// overwrote real rows and the door refused every wrapper (u2, u3, u7). Laid one variable taller ([`lay_wrap`]), every
/// `li < 2^(nvars-1)` reverses to an EVEN position, so the whole odd half (last row bit 1) is randomness: the §BE-1 split
/// along one variable. FAIL-CLOSED: no entropy, no proof (a wrapper that looks blinded and is not would leak as much as an
/// unblinded one, with nobody looking).
fn blind_padding(cols: &mut [Vec<Fa4>], real_rows: usize, nvars: usize) -> Option<()> {
    use rand::{RngExt, SeedableRng};
    let t = 1usize << nvars;
    if cols.iter().any(|c| c.len() != t) {
        return None;
    }
    if 4 * real_rows > t {
        return None; // the real rows must fit the blinded quarter
    }
    let mut occupied = vec![false; t];
    for li in 0..real_rows {
        occupied[crate::ssa::place_row(li, nvars, true)] = true;
    }
    // every laid row in the quarter whose first and last row bits are 0 (`ssa::place_row`; the row_at bit reversal within it)
    if (0..t).any(|r| occupied[r] && (r % 2 == 1 || r >= t / 2)) {
        return None;
    }
    let mut rng = rand::rngs::SmallRng::try_from_rng(&mut rand::rngs::SysRng::default()).ok()?;
    for c in cols.iter_mut() {
        for (r, v) in c.iter_mut().enumerate() {
            if !occupied[r] {
                *v = Fa4::from_u64(u64::from(rng.random::<u32>()));
            }
        }
    }
    Some(())
}

/// A spend wrapper over a family carrier.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct USpend {
    pub proof: Vec<u8>,
    pub shape: Shape,
    pub claim: UClaim,
}

/// Prove the spend of entry `j` from the family carrier `carrier` (its end bit for `j` set), or — with `tail.made` — of a
/// note made in the open epoch, whose leaf is `entries[j].1`'s place taken by `leaf` (B1b: the note is in no carrier list
/// yet; `entries` and `j` then name the carrier's own list, whatever it holds, and `leaf`/`nf` are the spent note's).
#[must_use]
pub fn prove_spend(entries: &[Entry], j: usize, carrier: &[u8], blind: Lanes, tail: &Tail) -> Option<Vec<u8>> {
    let (raw, shape) = prove_spend_raw_at(entries, j, carrier, blind, tail, WRAP_PARAMS)?;
    spend_to_wire(&raw, shape)
}

/// ⭐ SOLSTICE V8-W — the WHIR parameters every spend wrapper is proven and verified under: the wrapper's prover ([`prove_spend`]),
/// its door ([`verify_spend`]) and the canon leaf's in-circuit child (`tree_ssa::kind_params(Kind::AbsenceWrap)`) read this one
/// constant, so no prover chooses them. The wrapper is proven AHEAD of the tap (V9), so its prove time is off the send path
/// while its bytes cross a link on every hop (A-F134): a lower rate (more redundancy, fewer queries for the same proven bits)
/// trades background prove time for wire bytes. The rate is set from the sweep's measurement
/// (`v8w_the_wrapper_is_measured_at_each_rate`), never guessed.
/// MEASURED (`v8w_the_wrapper_is_measured_at_each_rate`, 2026-11-24, measured-logs/v8w_wrap_rates-20261124.log): rate 1/4
/// 356,776 B in 5.7 s · 1/8 253,800 B in 8.4 s · **1/16 205,761 B in 15.6 s** (verify 299 ms) · 1/32 does not fit the field's
/// two-adicity. 1/16: 151 KB (42 %) less on every hop a payment crosses; cons: 2.7× the wrapper's background prove time (off the
/// tap, V9) and +125 ms a verify at the pool door. Same Johnson-bound 100 proven bits (only the rate moves; `WhirConfig` re-sizes
/// the queries). FORMAT: every wrapper's bytes change (the one Solstice upgrade).
/// ⛔ WRAP-GRIND (lane speed5-b4, 2026-11-26): and under the LEAF's proven regime (`JohnsonBoundDKT26`, machine-checked in Lean:
/// `p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26`) with its query grind (`tree_ssa::LEAF_POW_BITS`, 24), because the
/// canon leaf verifies this wrapper IN CIRCUIT and a grind past `ssa::NLOW` (24) has no Bits row. MEASURED: under `JohnsonBound` at 1/16
/// the wrapper (16 variables, 24 stacked) asked a 27-bit STARTING fold grind ("[child] ⛔ a child's fold grind 27 bits passes a Bits
/// row"), which the growth step-down cannot lower, so no payment's leaf (the dummy's first) could prove. That is the class the regime's
/// own doc records for a 1/16 leaf. Same 100 proven bits; only the scoring of the Johnson error moves. FORMAT (Solstice: every wrapper's
/// bytes change). cons: ≈ 2^24 hashes a round on the payer (MEASURED ≈ 1 s a round for the leaf), off the tap like the wrapper.
pub const WRAP_PARAMS: usdm_decider::committed_air::CarrierParams = usdm_decider::committed_air::CarrierParams {
    start_rate: 4,
    regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26,
    pow_bits: crate::tree_ssa::LEAF_POW_BITS,
    ..crate::ssa_door::PARAMS
};

/// [`prove_spend`]'s wrapper postcard under `params` (no wire padding) and its shape: the sweep measures each rate with it.
#[must_use]
pub fn prove_spend_raw_at(
    entries: &[Entry],
    j: usize,
    carrier: &[u8],
    blind: Lanes,
    tail: &Tail,
    params: usdm_decider::committed_air::CarrierParams,
) -> Option<(Vec<u8>, Shape)> {
    prove_spend_vals_at(entries, j, carrier, blind, tail, false, params)
}

/// ⭐⭐ SAT-PRIV step 3 — PROVE A DUMMY LEG B's WRAPPER: the spent leaf is the constant `K` (`whir_rec_block::dummy_leaf`), its
/// nullifier `nf = P(seed, K)` and its bucket word `beta` (the payment's key word), over the payer's own family carrier (`entries`,
/// `carrier`: the list its leg A's wrapper reads) and the open epoch's `R`. The dummy is in no record, so the wrapper's membership laws
/// are exempt (`z = 1`); its statement `[lc, c_end, R, β]` and its wire size are a real spend's, and its walk is laid with full-size
/// values (B7, u8: a zero walk's size told an observer). The dummy depends on nothing of the payment but its key word, so a wallet
/// proves it AHEAD, beside its note's own wrapper.
#[must_use]
pub fn prove_dummy_spend(entries: &[Entry], carrier: &[u8], nf: Lanes, beta: Fa4, blind: Lanes, r_root: Lanes) -> Option<Vec<u8>> {
    let k: Lanes = core::array::from_fn(|i| Fa4::from_u64(usdm_decider::whir_rec_block::dummy_leaf()[i]));
    let held = Tail::held(r_root);
    let tail = Tail { made: true, spent: Some((nf, k, beta)), ..held };
    let (raw, shape) = prove_spend_vals_at(entries, 0, carrier, blind, &tail, true, WRAP_PARAMS)?;
    spend_to_wire(&raw, shape)
}

fn prove_spend_vals_at(
    entries: &[Entry],
    j: usize,
    carrier: &[u8],
    blind: Lanes,
    tail: &Tail,
    dummy: bool,
    params: usdm_decider::committed_air::CarrierParams,
) -> Option<(Vec<u8>, Shape)> {
    let c: UProof = postcard::from_bytes(carrier).ok()?;
    if c.nfs_d != lanes_u32(&nfs_digest(entries)) || (!tail.made && !c.f_end.get(j).copied().unwrap_or(false)) {
        return None;
    }
    let fam = family(c.shape).ok()?;
    let v = WrapVals { entries, j, carrier: &c, blind, tail, dummy };
    let (b, claim) = wrap_u_builder(Some(&fam), c.shape, fam.nvars, fam.pub_len, Some(&v)).ok()?;
    if b.mismatch.is_some() {
        return None;
    }
    if crate::tree_ssa::sim_double_armed() {
        // ⭐ WRAP-DOUBLE (lane speed5-tests, 2026-12-09): the simulator's double of a spend wrapper. The builder above ran every native
        // check of the spend (a mismatch refused); the marker stands in for the WHIR proof over exactly the statement the builder lays
        // (`io ‖ family digests ‖ claim digest`), and [`verify_spend_raw_at`] accepts it only for the statement IT computes. MEASURED
        // why: the shipped wallet's send waited 51,503 ms for this prove in the forged-proof netsim quick proof (`[send-wait]`). Held
        // to the real prover by `tests::wrap_double_states_the_real_wrappers_statement_and_the_door_holds_it_to_it`.
        let svals: Vec<Fa4> = b.statement.iter().map(|a| b.val(*a)).collect();
        return Some((postcard::to_allocvec(&USpend { proof: wrap_mark(&svals), shape: c.shape, claim }).ok()?, c.shape));
    }
    let (rows, prog) = lay_wrap(&b).ok()?;
    let mut cols = crate::ssa::execute(&b, &rows, &prog).ok()?;
    blind_padding(&mut cols, rows.len(), prog.nvars)?;
    let proof = crate::ssa_door::prove_at(&prog, cols, params)?;
    Some((postcard::to_allocvec(&USpend { proof, shape: c.shape, claim }).ok()?, c.shape))
}

/// The wrapper double's marker: a keyed hash of the wrapper's statement values. It PROVES NOTHING; it is read only where the
/// simulator's double is armed ([`crate::tree_ssa::sim_double_armed`], always `false` outside a `sim-double` test build).
fn wrap_mark(svals: &[Fa4]) -> Vec<u8> {
    let mut h = blake3::Hasher::new_derive_key("MUSD sim-only wrap double: a spend wrapper (proves nothing)");
    h.update(&(svals.len() as u64).to_le_bytes());
    for v in svals {
        h.update(&v.as_canonical_u32().to_le_bytes());
    }
    let mut out = b"SIMDBL-WRAP".to_vec(); // never `MUSD…`: a chain object's magic (usdm-decider whir_rec_block BATCH_MARK_TAG)
    out.extend_from_slice(h.finalize().as_bytes());
    out
}

/// The tag every carrier double's marker opens with: [`emit_family_child`] reads a child that carries it as a double.
const CARRIER_MARK_TAG: &[u8] = b"SIMDBL-CARRIER"; // never `MUSD…`: a chain object's magic

/// ⭐ CARRIER-DOUBLE (lane speed5-tests, 2026-12-09) — the simulator's double of one family node (leaf, merge, reshape, relabel): a keyed
/// hash of the node's statement values `io ‖ D0 ‖ D1 ‖ D2 ‖ claim digest`. It PROVES NOTHING; it is made only where the simulator's
/// double is armed ([`crate::tree_ssa::sim_double_armed`], always `false` outside a `sim-double` test build). Where it stands: the
/// builder still runs every native check of the node (a mismatch refuses), the parent reads a marked child only for the statement the
/// parent computes for it, and [`verify`] accepts it only for the statement the door computes. MEASURED why (ui-live-coin-swaps quick
/// proof on 8a7807fb2): after the swap was sent, 261 of 261 samples of the simulator's step thread sat in `CanonCarrier::absorb_span
/// → prove_epochs → prove_node → ssa_door::prove_at`, so simulated time crawled (~255 s of chain in 145 s of wall). Held to the real
/// prover by `tests::carrier_double_states_the_real_leafs_statement_and_every_door_holds_it_to_it`.
fn carrier_mark(svals: &[Fa4]) -> Vec<u8> {
    let mut h = blake3::Hasher::new_derive_key("MUSD sim-only carrier double: a family node (proves nothing)");
    h.update(&(svals.len() as u64).to_le_bytes());
    for v in svals {
        h.update(&v.as_canonical_u32().to_le_bytes());
    }
    let mut out = CARRIER_MARK_TAG.to_vec();
    out.extend_from_slice(h.finalize().as_bytes());
    out
}

/// ⭐ THE SPEND DOOR (B4: no nullifier in the statement): the note behind `leaf_commit` was made in a record of this chain and its epoch tag
/// (tag lanes `nf`) is a tag of no record from its making to `c_end`. One claim, the statement with the real digests, the
/// wrapper's SSA proof. ⛔ A-F114: `shape` is the one shape the door admits, checked before any family is built (see
/// [`verify`]).
///
/// ⛔ A-F265 SPEND-VERIFY-MEMO (lane eco, 2026-12-07): a wrapper that verified once in this process is not verified again. MEASURED
/// why: every own send verified its two wrappers off the runtime lock (`SendGather::verdict`) and then again under it
/// (`admit_tx_shared` → `member_carrier_verdict`), and the fold and the gossip pre-verifier each verify the same wrapper once more.
/// The memo is [`crate::pass_memo::PassMemo`] (Bitcoin Core's script cache): only a PASS is remembered, under a blake3 key over every
/// value this check reads ([`spend_pass_key`]: the bytes, the shape, the leaf commitment, the end, the window root, the bucket word
/// and the thread's simulator switch), so a lying prover's wrapper, or a true wrapper offered for another statement, names a key no
/// pass wrote and is verified in full. The wire-size check runs first, so a hostile input is never hashed past the admitted size.
#[must_use]
pub fn verify_spend(bytes: &[u8], shape: Shape, leaf_commit: &Lanes, c_end: &Lanes, r_root: &Lanes, beta: Fa4) -> bool {
    if bytes.len() != spend_wire_bytes(shape) {
        return false; // B7: exactly the admitted shape's one wire size
    }
    SPEND_PASSES.pass_or(spend_pass_key(bytes, shape, leaf_commit, c_end, r_root, beta), || {
        let Some(s) = decode_spend(bytes) else { return false }; // B7: exactly the wire size, zero padding, one encoding
        verify_spend_raw_at(&s, shape, leaf_commit, c_end, r_root, beta, WRAP_PARAMS)
    })
}

/// The spend wrappers that verified in this process (A-F265): at most 4,096 keys of 32 B (128 KiB), emptied when full.
static SPEND_PASSES: crate::pass_memo::PassMemo = crate::pass_memo::PassMemo::new(4096);

/// Spend wrappers this process verified in full (A-F265's meter): the memo's misses, never a decision.
#[must_use]
pub fn spend_verify_runs() -> u64 {
    SPEND_PASSES.runs()
}

/// The memo key of one [`verify_spend`] check: blake3 under its own domain over EVERY value the check reads. The lanes are fixed
/// length ([`Lanes`]) and the bytes are length-prefixed, so two different inputs never hash one byte string. `WRAP_PARAMS` is a
/// constant of this build, named by the domain's version.
fn spend_pass_key(bytes: &[u8], shape: Shape, leaf_commit: &Lanes, c_end: &Lanes, r_root: &Lanes, beta: Fa4) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD usdm-agg spend pass v1: a spend wrapper that verified in this process");
    h.update(&[u8::from(crate::tree_ssa::sim_double_armed())]);
    for s in [shape.0, shape.1, shape.2, shape.3] {
        h.update(&(s as u64).to_le_bytes());
    }
    for lanes in [leaf_commit, c_end, r_root] {
        for x in lanes {
            h.update(&x.as_canonical_u32().to_le_bytes());
        }
    }
    h.update(&beta.as_canonical_u32().to_le_bytes());
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// [`verify_spend`]'s check of a decoded wrapper under `params` (the sweep checks each rate's proof under its own).
#[must_use]
pub fn verify_spend_raw_at(
    s: &USpend,
    shape: Shape,
    leaf_commit: &Lanes,
    c_end: &Lanes,
    r_root: &Lanes,
    beta: Fa4,
    params: usdm_decider::committed_air::CarrierParams,
) -> bool {
    if s.shape != shape {
        return false; // a shape this door does not admit: no family is built for it
    }
    let Ok(fam) = family(s.shape) else { return false };
    if !claim_shaped(&fam, &s.claim) {
        return false;
    }
    let io = spend_io_b4(leaf_commit, c_end, r_root, beta);
    let svals: Vec<Fa4> = io.iter().copied().chain(fam.digest_words()).chain(s.claim.digest()).collect();
    if crate::tree_ssa::sim_double_armed() && s.proof == wrap_mark(&svals) {
        // WRAP-DOUBLE: the marker of exactly this statement (another statement, or a flipped byte, is no marker and meets the verifier)
        return fam.wrap.statement.len() == STMT_LANES;
    }
    claim_holds(&fam, &s.claim)
        && fam.wrap.statement.len() == STMT_LANES
        && crate::ssa_door::verify_at(&s.proof, &crate::tree_ssa::stated_view(&fam.wrap, &svals), params)
}

// ───────────── ⭐⭐ A-F120 K1 — THE KEEPER'S ENROLMENT PROOF (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md "K1") ─────────────
// WHY: a keeper's book is a constant ([`crate::absence_u`]'s caller `keeper.rs`: 256 notes), so an enrolment must cost a REAL NOTE, or
// fake enrolments fill it. The term that paid for a slot (`keeper.rs` TERM_DEFAULT) LAPSED, and a note whose term ran out was dropped:
// money that expires (pillar 5). This proof replaces the term: a slot is held for as long as its note is unspent, and it costs one
// real note.
// WHAT IT PROVES, the note's leaf and the carrier's start never published: (1) the owner's opening — `spk = P(ask, nk)`, `o = P(spk,
// seed)`, `cm = P(value, P(tag, o))` (`whir_rec_block::asset_note_cm`) — is the carrier entry's LEAF; (2) the entry's NULLIFIER is
// `P(nk, cm)` (`whir_rec_block::note_nullifier`), so ONE note names ONE nullifier: a different `nk` changes `spk`, and `spk` is fixed
// by the leaf (a second preimage); (3) the family carrier (verified in circuit) holds the entry uncreated at its start (⛔ A-F119: a
// start bit is the carrier's ASSUMPTION) and made at its end, so a record of this chain made it and its tags are absent to `c_end`.
// The statement is `sponge(nf ‖ c_end ‖ β)`: what `keeper::enrol` already received in the clear, nothing more.
// ⛔ REFUTED FIRST (2026-12-02, 20:0x): the design posted at 19:5x — the wallet's carrier relabelled DOWN to `(nf, keeper_leaf())` —
// proves a real LEAF, never a real NULLIFIER: an absence entry's nullifier and leaf are independent lanes (`epoch_chain.rs:857`, the
// SC6c pin proves `(lanes(77), lanes(78))` made), so one real note would vouch for any number of made-up nullifiers. (2) closes it.
// §9.6: (1) none (no chain door; nothing it admits enters a block); (2) this proof, by the keeper's `verify_enrol`; (3) no value moves;
// (4) the keeper's book is keyed by the nullifier: a note enrols once a keeper; (5) one wrapper-sized verify an enrolment (the work
// stamp before it bounds that); (6) parity with the spend wrapper: the same family child, the same blinding, the same wire size; (7) a
// constant per enrolment, more keepers for more notes; (8) (a) a proof every keeper checks; a lying prover's program is not this one.
// PRIVACY: laid and blinded as the wrapper ([`lay_wrap`], [`blind_padding`]), with the wrapper's stated residual (NOT CONFIRMED: that
// blinded rows make the GKR bus's layer claims simulatable). It reveals the nullifier and the bucket word to the keeper (R3, as before).
// cons: five production compressions (≈ 300 multiply-adds) beside one family child; one wrapper-sized proof per note enrolment
// (NOT MEASURED: its prove time; the wrapper's is 15.6 s at this rate, `v8w_the_wrapper_is_measured_at_each_rate`).

/// What only a note's owner holds, as lanes: spend authority `ask`, nullifier key `nk`, the note's `seed`, and the note's value and
/// asset tag lanes (`poseidon2_compress::lanes_of` of `whir_rec_block::note_value_lanes(amount)` and of the tag's three words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrolOwner {
    pub ask: Lanes,
    pub nk: Lanes,
    pub seed: Lanes,
    pub value: Lanes,
    pub tag: Lanes,
}

impl EnrolOwner {
    /// The owner of a note of `amount` atomic units of asset `tag` (`[0, 0, 0]` is USDm), from its `NoteOwner` digests: the ONE
    /// conversion the wallet and the pins use, so the lanes the circuit opens are the commitment's own (`whir_rec_block::asset_note_cm`).
    #[must_use]
    pub fn from_note(ask: &usdm_decider::poseidon2_compress::Digest, nk: &usdm_decider::poseidon2_compress::Digest, seed: &usdm_decider::poseidon2_compress::Digest, amount: u64, tag: [u64; 3]) -> Self {
        use usdm_decider::poseidon2_compress::lanes_of;
        Self {
            ask: digest_lanes(ask),
            nk: digest_lanes(nk),
            seed: digest_lanes(seed),
            value: digest_lanes(&lanes_of(&usdm_decider::whir_rec_block::note_value_lanes(amount))),
            tag: digest_lanes(&lanes_of(&tag)),
        }
    }
}

/// A LYING PROVER's omission, laid only by a test's own call of [`prove_enrol_vals`]; [`prove_enrol`] and every door lay `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EnrolLie {
    #[default]
    None,
    /// the nullifier row: any nullifier beside a real leaf
    SkipNf,
    /// the start-bit row: a carrier that assumed its note made
    SkipStart,
}

/// ⭐⭐ A-F120 K1d — what only a DeFi CLAIM's (or an Earn position's) owner holds, as lanes: its amount's opening lanes
/// (`br15_audit::amount_lanes`), its blind, its limit commitment's opening lanes (`br15_audit::limit_lanes_x`), its leaf's price tick
/// (`br15_audit::claim_tick`), and which of the three nullifier domains its entry is spent under (0 a claim, 1 a claim's coin leg, 2 a
/// position: `CLAIM_NF_DOMAIN`, `CLAIM_NF_DOMAIN_COIN`, `POSITION_NF_DOMAIN`). The leaf is `P(P(P(P(amount, 0), blind), P(P(limit, 0),
/// blind)), tick)` (`claim_leaf_x`) and the nullifier `P(blind, domain)`: the leaf fixes the blind (a second preimage), so one claim
/// leaf names at most three nullifiers, a constant — never a stream of made-up ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimOwner {
    pub amount: Lanes,
    pub blind: Lanes,
    pub limit: Lanes,
    pub tick: Lanes,
    pub domain: u8,
}

impl ClaimOwner {
    /// The owner of a claim or position of `amount` under `blind`, its limit `(bucket code, entry, now)`, its leaf's `tick`, and its
    /// nullifier `domain` (0, 1 or 2): the ONE conversion the wallet and the pins use.
    #[must_use]
    pub fn from_claim(amount: u64, blind: &usdm_decider::poseidon2_compress::Digest, code: u64, entry: u64, now: u64, tick: &usdm_decider::poseidon2_compress::Digest, domain: u8) -> Self {
        use usdm_decider::br15_audit::{amount_lanes, limit_lanes_x};
        Self { amount: digest_lanes(&amount_lanes(amount)), blind: digest_lanes(blind), limit: digest_lanes(&limit_lanes_x(code, entry, now)), tick: digest_lanes(tick), domain }
    }
}

/// The three nullifier domains a claim or position entry is spent under, in [`ClaimOwner::domain`]'s order.
fn claim_domains() -> [usdm_decider::poseidon2_compress::Digest; 3] {
    use usdm_decider::br15_audit::{CLAIM_NF_DOMAIN, CLAIM_NF_DOMAIN_COIN, POSITION_NF_DOMAIN};
    [CLAIM_NF_DOMAIN, CLAIM_NF_DOMAIN_COIN, POSITION_NF_DOMAIN]
}

/// Which opening an enrolment proves: a note's (K1) or a DeFi claim's (K1d). Each is its own laid program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenKind {
    Note,
    Claim,
}

#[derive(Clone, Copy)]
enum Owner<'a> {
    Note(&'a EnrolOwner),
    Claim(&'a ClaimOwner),
}

struct EnrolVals<'a> {
    entries: &'a [Entry],
    carrier: &'a UProof,
    owner: Owner<'a>,
    lie: EnrolLie,
}

/// The enrolment's statement digest: `sponge(nf ‖ c_end ‖ β)`.
#[must_use]
pub fn enrol_io(nf: &Lanes, c_end: &Lanes, beta: Fa4) -> Lanes {
    let words: Vec<Fa4> = nf.iter().chain(c_end).copied().chain(core::iter::once(beta)).collect();
    sponge_words(&words)
}

/// The enrolment's builder: one family child (the owner's one-entry carrier), the owner's opening welded to the entry's leaf and its
/// nullifier, the entry made inside the carrier, one claim.
fn enrol_u_builder(fam: Option<&Family>, shape: Shape, nvars: usize, pub_len: usize, kind: OpenKind, vals: Option<&EnrolVals<'_>>) -> Result<(Builder, UClaim), String> {
    if shape.0 != 1 {
        return Err("an enrolment proves a one-entry carrier".into());
    }
    if let Some(v) = vals {
        if v.entries.len() != 1 || v.carrier.nfs_d != lanes_u32(&nfs_digest(v.entries)) || v.carrier.f_start.len() != 1 || v.carrier.f_end.len() != 1 {
            return Err("the enrolment's list is not its carrier's".into());
        }
        if !matches!((kind, v.owner), (OpenKind::Note, Owner::Note(_)) | (OpenKind::Claim, Owner::Claim(_))) {
            return Err("the enrolment's owner is not its program's kind".into());
        }
    }
    let lie = vals.map_or(EnrolLie::None, |v| v.lie);
    let mut b = Builder::new();
    let with = vals.is_some();
    let zero = [Fa4::ZERO; RATE];
    let sh = load_shared(&mut b, fam, with);
    let ea = b.load(&vals.map_or(vec![Fa4::ZERO; crate::absence_ssa::ENTRY_W], |v| crate::absence_ssa::entry_words(&v.entries[0]).collect()));
    let list_d = sponge_addrs(&mut b, &ea);
    let cs = vals.map_or(Some(zero), |v| lanes_of_u32(&v.carrier.c_start)).ok_or("non-canonical")?;
    let ce = vals.map_or(Some(zero), |v| lanes_of_u32(&v.carrier.c_end)).ok_or("non-canonical")?;
    let csa = b.load(&cs);
    let cea = b.load(&ce);
    let fsa = b.load(&[bit(vals.is_some_and(|v| v.carrier.f_start[0]))]);
    let fea = b.load(&[bit(vals.is_some_and(|v| v.carrier.f_end[0]))]);
    // (3) made INSIDE the carrier: uncreated at its start (⛔ A-F119), made at its end
    if lie != EnrolLie::SkipStart {
        b.assert_eq(base(fsa[0]), Ext::ZERO);
    }
    let unset = b.sub(Ext::ONE, base(fea[0]));
    b.assert_eq(unset, Ext::ZERO);
    // (1) the owner's opening is the entry's leaf; (2) its nullifier is the entry's
    let e8 = |a: &[Addr]| -> [Ext; 8] { core::array::from_fn(|i| base(a[i])) };
    let pc = crate::prod_perm_ssa::production_compress;
    let (cm, nf) = match kind {
        OpenKind::Note => {
            let own = |f: fn(&EnrolOwner) -> Lanes| vals.and_then(|v| if let Owner::Note(o) = v.owner { Some(f(o)) } else { None }).unwrap_or(zero);
            let aska = b.load(&own(|o| o.ask));
            let nka = b.load(&own(|o| o.nk));
            let seeda = b.load(&own(|o| o.seed));
            let vala = b.load(&own(|o| o.value));
            let taga = b.load(&own(|o| o.tag));
            let spk = pc(&mut b, e8(&aska), e8(&nka));
            let o = pc(&mut b, spk, e8(&seeda));
            let inner = pc(&mut b, e8(&taga), o);
            let cm = pc(&mut b, e8(&vala), inner);
            let nf = pc(&mut b, e8(&nka), cm);
            (cm, nf)
        }
        // ⭐⭐ A-F120 K1d — a claim's leaf `P(P(P(P(amount, 0), blind), P(P(limit, 0), blind)), tick)`, its nullifier `P(blind, D)`
        // with D one of the three domains, chosen by two hidden booleans (never both): the keeper does not learn which kind it holds
        OpenKind::Claim => {
            let own = |f: fn(&ClaimOwner) -> Lanes| vals.and_then(|v| if let Owner::Claim(o) = v.owner { Some(f(o)) } else { None }).unwrap_or(zero);
            let dom = vals.and_then(|v| if let Owner::Claim(o) = v.owner { Some(o.domain) } else { None }).unwrap_or(0);
            let ama = b.load(&own(|o| o.amount));
            let bla = b.load(&own(|o| o.blind));
            let lia = b.load(&own(|o| o.limit));
            let tia = b.load(&own(|o| o.tick));
            let z8 = [Ext::ZERO; 8];
            let a1 = pc(&mut b, e8(&ama), z8);
            let oc = pc(&mut b, a1, e8(&bla));
            let l1 = pc(&mut b, e8(&lia), z8);
            let lc = pc(&mut b, l1, e8(&bla));
            let order = pc(&mut b, oc, lc);
            let cm = pc(&mut b, order, e8(&tia));
            let s1 = b.load_ext(Ea4::from(bit(dom == 1)));
            let s2 = b.load_ext(Ea4::from(bit(dom == 2)));
            for s in [s1, s2] {
                let ns = b.sub(Ext::ZERO, s);
                b.assert_mul_add_zero(s, s, ns);
            }
            b.assert_mul_add_zero(s1, s2, Ext::ZERO);
            let ds = claim_domains();
            let dsel: [Ext; 8] = core::array::from_fn(|l| {
                let c0 = b.konst_ext(Ea4::from(Fa4::from_u64(ds[0][l])));
                let c1 = b.konst_ext(Ea4::from(Fa4::from_u64(ds[1][l])));
                let c2 = b.konst_ext(Ea4::from(Fa4::from_u64(ds[2][l])));
                let d1 = b.sub(c1, c0);
                let d2 = b.sub(c2, c0);
                let t = b.mul_add(s1, d1, c0);
                b.mul_add(s2, d2, t)
            });
            let nf = pc(&mut b, e8(&bla), dsel);
            (cm, nf)
        }
    };
    for l in 0..RATE {
        b.assert_eq(cm[l], base(ea[RATE + l]));
        if lie != EnrolLie::SkipNf {
            b.assert_eq(nf[l], base(ea[l]));
        }
    }
    let mut claims = Vec::new();
    let io_c = abs_io_addrs(&mut b, &list_d, &csa, &cea, &fsa, &fea);
    emit_family_child(&mut b, fam, nvars, pub_len, &sh, io_c, vals.map(|v| v.carrier), &mut claims)?;
    // public: the nullifier, the carrier's end, the bucket word — never the leaf, the start or the owner
    let sw: Vec<Addr> = ea[..RATE].iter().chain(cea.iter()).chain(core::iter::once(&ea[2 * RATE])).copied().collect();
    let io_own = sponge_addrs(&mut b, &sw);
    let c = finish(&mut b, fam, nvars, with, &sh, &io_own, &claims)?;
    Ok((b, c))
}

/// The enrolment's statement-only program at a family's shape, laid once and held by the family (blinded as the wrapper:
/// [`lay_wrap`]). Bounded: one a family, and a door names its one shape before any family is built ([`verify_enrol`]).
fn enrol_program(fam: &Family, kind: OpenKind) -> Option<std::sync::Arc<Program>> {
    let slot = match kind {
        OpenKind::Note => &fam.enrol,
        OpenKind::Claim => &fam.enrol_claim,
    };
    slot.get_or_init(|| {
        let (eb, _) = enrol_u_builder(None, fam.shape, fam.nvars, fam.pub_len, kind, None).ok()?;
        Some(std::sync::Arc::new(lay_family_cache(&eb, FamilyLayout::Blinded).ok()?))
    })
    .clone()
}

fn prove_enrol_vals(v: &EnrolVals<'_>) -> Option<Vec<u8>> {
    let fam = family(v.carrier.shape).ok()?;
    let kind = match v.owner {
        Owner::Note(_) => OpenKind::Note,
        Owner::Claim(_) => OpenKind::Claim,
    };
    let (b, claim) = enrol_u_builder(Some(&fam), v.carrier.shape, fam.nvars, fam.pub_len, kind, Some(v)).ok()?;
    if b.mismatch.is_some() {
        return None;
    }
    if crate::tree_ssa::sim_double_armed() {
        // WRAP-DOUBLE for an enrolment: the marker of exactly the statement the builder laid; `verify_enrol_kind` holds it to its own
        let svals: Vec<Fa4> = b.statement.iter().map(|a| b.val(*a)).collect();
        return spend_to_wire(&postcard::to_allocvec(&USpend { proof: wrap_mark(&svals), shape: v.carrier.shape, claim }).ok()?, v.carrier.shape);
    }
    let (rows, prog) = lay_wrap(&b).ok()?;
    let mut cols = crate::ssa::execute(&b, &rows, &prog).ok()?;
    blind_padding(&mut cols, rows.len(), prog.nvars)?;
    let proof = crate::ssa_door::prove_at(&prog, cols, WRAP_PARAMS)?;
    spend_to_wire(&postcard::to_allocvec(&USpend { proof, shape: v.carrier.shape, claim }).ok()?, v.carrier.shape)
}

/// ⭐⭐ A-F120 K1 — the OWNER proves its one-entry `carrier`'s note real, owned and unspent to the carrier's end, for a keeper. `None`
/// when the note was not made inside the carrier or `owner` does not open the entry. The wire form is a spend wrapper's size.
#[must_use]
pub fn prove_enrol(entries: &[Entry], carrier: &[u8], owner: &EnrolOwner) -> Option<Vec<u8>> {
    let c: UProof = postcard::from_bytes(carrier).ok()?;
    prove_enrol_vals(&EnrolVals { entries, carrier: &c, owner: Owner::Note(owner), lie: EnrolLie::None })
}

/// ⭐⭐ A-F120 K1d — the OWNER of a DeFi claim (or an Earn position) proves its one-entry `carrier`'s entry a real claim leaf it opens,
/// made and unspent to the carrier's end, for a keeper. `None` when it does not open or was not made inside the carrier.
#[must_use]
pub fn prove_enrol_claim(entries: &[Entry], carrier: &[u8], owner: &ClaimOwner) -> Option<Vec<u8>> {
    let c: UProof = postcard::from_bytes(carrier).ok()?;
    prove_enrol_vals(&EnrolVals { entries, carrier: &c, owner: Owner::Claim(owner), lie: EnrolLie::None })
}

/// ⭐⭐ A-F120 K1 — THE KEEPER'S DOOR: `bytes` proves a note of this chain, made and unspent to `c_end`, whose nullifier is `nf` and
/// bucket word `beta`, by its owner. ⛔ A-F114: `shape` is the one shape the door admits, checked before any family is built.
#[must_use]
pub fn verify_enrol(bytes: &[u8], shape: Shape, nf: &Lanes, c_end: &Lanes, beta: Fa4) -> bool {
    verify_enrol_kind(bytes, shape, nf, c_end, beta, OpenKind::Note)
}

/// ⭐⭐ A-F120 K1d — THE KEEPER'S DOOR for a DeFi claim's or position's enrolment ([`prove_enrol_claim`]); the same statement.
#[must_use]
pub fn verify_enrol_claim(bytes: &[u8], shape: Shape, nf: &Lanes, c_end: &Lanes, beta: Fa4) -> bool {
    verify_enrol_kind(bytes, shape, nf, c_end, beta, OpenKind::Claim)
}

fn verify_enrol_kind(bytes: &[u8], shape: Shape, nf: &Lanes, c_end: &Lanes, beta: Fa4, kind: OpenKind) -> bool {
    if bytes.len() != spend_wire_bytes(shape) {
        return false;
    }
    let Some(s) = decode_spend(bytes) else { return false };
    if s.shape != shape {
        return false;
    }
    let Ok(fam) = family(s.shape) else { return false };
    let Some(prog) = enrol_program(&fam, kind) else { return false };
    if !claim_shaped(&fam, &s.claim) {
        return false;
    }
    let io = enrol_io(nf, c_end, beta);
    let svals: Vec<Fa4> = io.iter().copied().chain(fam.digest_words()).chain(s.claim.digest()).collect();
    if crate::tree_ssa::sim_double_armed() && s.proof == wrap_mark(&svals) {
        return prog.statement.len() == STMT_LANES; // WRAP-DOUBLE: the marker of exactly this statement
    }
    claim_holds(&fam, &s.claim)
        && prog.statement.len() == STMT_LANES
        && crate::ssa_door::verify_at(&s.proof, &crate::tree_ssa::stated_view(&prog, &svals), WRAP_PARAMS)
}

/// The chain value one whole aligned span steps to (its record steps, then its span step): `span_chain::step_span`.
#[must_use]
pub fn step_epoch(c: &Lanes, recs: &[SpanRecord]) -> Option<Lanes> {
    crate::span_chain::step_epoch(c, recs)
}

/// The lanes of an extension value.
#[must_use]
pub fn ext_lanes(e: Ea4) -> [Fa4; 4] {
    let s: &[Fa4] = BasedVectorSpace::<Fa4>::as_basis_coefficients_slice(&e);
    [s[0], s[1], s[2], s[3]]
}

/// An EMPTY slot of a fixed-length list: a domain image never a record's output (its leaf is a sponge of a domain word, a
/// real leaf is a note commitment's), so it is never created and never checked. One per slot index, so a list's empty
/// slots are distinct entries.
#[must_use]
pub fn empty_entry(slot: u64) -> Entry {
    let w = |x: u32| Fa4::from_u32(x);
    let nf = sponge_words(&[w(0x454D_5054), w(0x594E_4631), w((slot & 0x7FFF_FFFF) as u32), w(((slot >> 31) & 0x7FFF_FFFF) as u32)]);
    let leaf = sponge_words(&[w(0x454D_5054), w(0x594C_4631), w((slot & 0x7FFF_FFFF) as u32), w(((slot >> 31) & 0x7FFF_FFFF) as u32)]);
    (nf, leaf, Fa4::ZERO)
}

/// The list digest.
#[must_use]
pub fn list_digest(entries: &[Entry]) -> Lanes {
    nfs_digest(entries)
}

// TWO-PARTY-REVIEWED: a pure function of the records and the list; the cross-party claim is the node door's (audit 2c).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_layout_matches_real_prefix_witness() {
        use p3_multilinear_util::poly::Poly;
        use p3_sumcheck::layout::{Layout, PrefixProver, Table};
        use usdm_decider::committed_air::{door_whir_config, CarrierParams, COMMITTED_FOLDING};
        let params = CarrierParams::LIVE;
        let n = FIX_EPOCH_LEAF.0;
        let width = crate::ssa::NCOMMIT;
        for (rows, columns, fold) in [(8, 3, 4), (8, 4, 4), (8, 5, 4), (4, 128, 5), (n, width, 4)] {
            let params = CarrierParams { first_fold: fold, ..params };
            let shape = (rows, columns);
            let start = std::time::Instant::now();
            let actual = door_whir_config(shape, params).expect("supported shape").0;
            let elapsed = start.elapsed();
            let table = Table::new((0..columns).map(|_| Poly::<Fa4>::new(vec![Fa4::ZERO; 1 << rows])).collect());
            let witness = PrefixProver::<Fa4, Ea4>::new_witness(vec![table], params.first_fold);
            assert_eq!(actual, witness.num_variables());
            eprintln!("public shape {rows} x {columns}, stacked {actual}, config {elapsed:?}");
        }
        for shape in [(n, 0), (COMMITTED_FOLDING - 1, 1), (27, 1), (33, 1)] {
            assert!(door_whir_config(shape, params).is_none());
        }
    }

    #[cfg(feature = "sim-double")]
    #[test]
    fn sim_concurrent_first_use_shares_family_and_only_the_public_fold() {
        use std::sync::{Arc, Barrier};
        use crate::fold_claims::FIXED_WALKS;
        let start = Barrier::new(2);
        // Force a cold start even if a sibling test already computed both public programs.
        let slots = FamilySlots::default();
        let family_pair = std::thread::scope(|s| {
            let build = || {
                start.wait();
                family_in(EPOCH_LEAF_SHAPE, &slots).expect("epoch layout")
            };
            let other = s.spawn(build);
            [build(), other.join().expect("layout worker")]
        });
        let fam = &family_pair[0];
        assert!(fam.comb().spill.is_none());
        let run = |word| {
            crate::tree_ssa::arm_sim_double(true);
            FIXED_WALKS.with(|n| n.set(0));
            let mut b = Builder::new();
            let sh = load_shared(&mut b, Some(fam), true);
            let io = b.load(&[Fa4::from_u64(word); RATE]);
            let point = fam.leaf_claim.y.iter().map(|x| b.load_ext(e4(x))).collect();
            let vals = fam.leaf_claim.v.iter().map(|x| b.load_ext(e4(x))).collect();
            let c = Claim { point, cols: Cols::All, vals };
            start.wait();
            let out = finish(&mut b, Some(fam), fam.nvars, true, &sh, &io, &[c]).expect("fold");
            crate::tree_ssa::arm_sim_double(false);
            assert_eq!(b.mismatch, None);
            (out, b.public, FIXED_WALKS.with(|n| n.get()))
        };
        let (left, right) = std::thread::scope(|s| {
            let other = s.spawn(|| run(12));
            (run(11), other.join().expect("fold worker"))
        });
        let same = Arc::ptr_eq(fam, &family_pair[1]);
        eprintln!("same family {same}, fixed table walks [{}, {}]", left.2, right.2);
        assert_eq!(left.0, right.0);
        assert_ne!(left.1, right.1, "distinct IO must stay distinct");
        assert!(same, "two concurrent loads built separate layouts");
        assert!(matches!((left.2, right.2), (0, 2) | (2, 0)), "exactly one fold must read both tables");
        assert!(family_in((1, 99, 1, 1), &slots).is_err(), "an unsupported shape must never use this layout");
    }

    // Same epoch leaf and spend entry points as canon_cover_leg. Each slot supplies its
    // own entry and opening. Only the public fixed-table claim should be shared.
    #[cfg(feature = "sim-double")]
    #[test]
    fn sim_leaf_fold_serves_distinct_epoch_wrappers_without_sharing_a_statement() {
        use crate::fold_claims::FIXED_WALKS;
        use crate::span_chain::{window_root, EPOCH_FIXED_RECORDS};
        crate::tree_ssa::arm_sim_double(true);
        let records: Vec<_> = (0..EPOCH_FIXED_RECORDS).map(|i| vec![lanes(1000 + i as u64)]).collect();
        let epochs = [crate::epoch_chain::EpochRec {
            epoch: 0, tags: vec![lanes(3000)], records, c_pre: lanes(4000), w: None, light: None,
            shards: Vec::new(), tags_shard: 0, records_shard: 0, more: Vec::new(), view: None,
        }];
        let start = lanes(41);
        let end = step_g(&start, &epochs).expect("closed epoch");
        let root = window_root(&[]).expect("empty open window");
        let fam = family(EPOCH_LEAF_SHAPE).expect("epoch family");
        let mut previous = None;
        let mut walks = Vec::new();
        for i in 0..16 {
            let entry = (lanes(5000 + i), epochs[0].records[i as usize][0], Fa4::ZERO);
            let blind = lanes(6000 + i);
            let lc = crate::absence_ssa::leaf_commit(&entry.1, &entry.0, &blind);
            let leaf = prove_epochs(&[entry], start, &[false], &epochs).expect("epoch leaf");
            FIXED_WALKS.with(|n| n.set(0));
            let wire = prove_spend(&[entry], 0, &leaf, blind, &Tail::held(root)).expect("spend wrapper");
            walks.push(FIXED_WALKS.with(|n| n.get()));
            assert!(verify_spend(&wire, EPOCH_LEAF_SHAPE, &lc, &end, &root, entry.2));
            if let Some(old) = previous {
                assert!(!verify_spend(&wire, EPOCH_LEAF_SHAPE, &old, &end, &root, entry.2));
            } else {
                assert!(claim_holds(&fam, &decode_spend(&wire).expect("wire").claim));
            }
            previous = Some(lc);
        }
        crate::tree_ssa::arm_sim_double(false);
        eprintln!("epoch wrapper fixed-table walks by slot: {walks:?}");
        assert!(walks[1..].iter().all(|&count| count == 0));
    }

    #[cfg(feature = "sim-double")]
    #[test]
    fn sim_leaf_fold_replays_only_the_public_leaf_and_checks_every_statement() {
        use crate::fold_claims::FIXED_WALKS;
        let fam = family(SPAN_FORM_SHAPE).expect("span program");
        assert!(fam.comb().spill.is_none(), "this pin measures a memory-resident table");
        let run = |armed: bool, io_word: u64, change_column: bool| {
            crate::tree_ssa::arm_sim_double(armed);
            FIXED_WALKS.with(|n| n.set(0));
            let mut b = Builder::new();
            let sh = load_shared(&mut b, Some(&fam), true);
            let io = b.load(&[Fa4::from_u64(io_word); RATE]);
            let point = fam.leaf_claim.y.iter().map(|x| b.load_ext(e4(x))).collect();
            let mut v: Vec<_> = fam.leaf_claim.v.iter().map(e4).collect();
            if change_column {
                v[0] += Ea4::ONE;
            }
            let vals = v.into_iter().map(|x| b.load_ext(x)).collect();
            let c = Claim { point, cols: Cols::All, vals };
            let out = finish(&mut b, Some(&fam), fam.nvars, true, &sh, &io, &[c]).expect("fold");
            crate::tree_ssa::arm_sim_double(false);
            (b, out, FIXED_WALKS.with(|n| n.get()))
        };
        let (reference, claim, full) = run(false, 7, false);
        assert_eq!(full, 2);
        assert!(reference.mismatch.is_none());
        for _ in 0..2 {
            let (same, folded, _) = run(true, 7, false);
            assert_eq!(same.mismatch, None);
            assert_eq!(folded, claim);
            assert_eq!(same.vals, reference.vals);
            assert_eq!(same.public, reference.public);
            assert_eq!(same.ops.len(), reference.ops.len());
        }
        let (changed, _, walked) = run(true, 7, true);
        assert_eq!(walked, full);
        assert!(changed.mismatch.is_some(), "false column must fail the fold");
        let (other, folded, repeated) = run(true, 9, false);
        assert_eq!(other.mismatch, None);
        assert_eq!(folded, claim);
        assert_ne!(other.public, reference.public, "each statement binds its own IO");
        assert_eq!(run(false, 7, false).2, full, "unarmed folds always read the rows");
        assert_eq!(repeated, 0, "identical public leaf still walks the fixed rows");
    }
    use crate::span_chain::{EPOCH_FIXED_RECORDS, REC_LEAVES};

    /// The production record: a full cover of tags and of leaves.
    const TAGS_PER_RECORD: usize = 256;

    #[test]
    fn cold_family_matches_every_dense_column_without_allocating_the_provers_tables() {
        use crate::ssa::{DENSE_WORDS, FULL_EVALS};
        let mut work = Vec::new();
        for (shape, n, p) in FAMILY_FIXPOINTS {
            DENSE_WORDS.with(|v| v.set(0));
            FULL_EVALS.with(|v| v.set(0));
            let fam = family_in(shape, &FamilySlots::default()).expect("fresh family");
            let words = DENSE_WORDS.with(|v| v.get());
            let evals = FULL_EVALS.with(|v| v.get());
            eprintln!("cold {shape:?} dense words {words}, full evaluations {evals}");
            let spills = fam.progs.iter().filter(|pr| pr.table.spill.is_some()).count();
            work.push((words, evals, spills));
            let compare = |cached: &Program, dense: Program| {
                assert!(cached.dense.is_none() && dense.dense.is_some());
                assert_eq!((cached.nvars, cached.quarter, cached.rows), (dense.nvars, dense.quarter, dense.rows));
                assert_eq!(cached.statement, dense.statement);
                assert_eq!(cached.public, dense.public);
                assert_eq!(cached.fixed(), dense.fixed());
                let first: Vec<_> = dense.fixed().iter().map(|c| Ea4::from(c[0])).collect();
                assert_eq!(cached.fixed_at(&vec![Ea4::ZERO; cached.nvars]), first);
            };
            let bs = builders(shape, n, p).expect("all family programs");
            assert_eq!(fam.progs.len(), bs.len());
            let short = FamilyLayout::Uniform { nvars: n, pub_len: 0 };
            assert!(lay_family_cache(&bs[0], short).is_err());
            assert!(lay_uniform(&bs[0], n, 0).is_err());
            assert!(lay_family_cache(&Builder::values_only(), FamilyLayout::Blinded).is_err());
            for (b, cached) in bs.iter().zip(&fam.progs) {
                compare(cached, lay_uniform(b, n, p).expect("prover layout").1);
            }
            let (wb, _) = wrap_u_builder(None, shape, n, p, None).expect("wrapper builder");
            compare(&fam.wrap, lay_wrap(&wb).expect("prover wrapper").1);
            let mut wrong = fam.leaf_claim.clone();
            wrong.v[0][0] ^= 1;
            assert!(claim_holds(&fam, &fam.leaf_claim));
            assert!(!claim_holds(&fam, &wrong));
        }
        assert!(work.iter().all(|&(words, evals, spills)| (cfg!(debug_assertions) || words == 0) && evals == spills),
                "cold cache built disposable tables or evaluated every row at the origin: {work:?}");
    }

    /// FAMILY-FIXPOINT-KNOWN: every recorded `(nvars, pub_len)` is the one the search reaches, and the family laid at it is the
    /// search's byte for byte (digests, leaf claim, wrapper statement). CALIBRATION: a pair one variable short does not lay at
    /// exactly its `nvars`, so the fast path's own check refuses it and the search is taken.
    #[test]
    fn family_fixpoints_are_the_searchs() {
        let searched: Vec<(usize, usize)> = FAMILY_FIXPOINTS.iter().map(|f| family_fixpoint(f.0).expect("the search reaches a fixpoint")).collect();
        for (f, s) in FAMILY_FIXPOINTS.iter().zip(&searched) {
            eprintln!("[family-fixpoint] {:?}: recorded ({}, {}), searched {s:?}", f.0, f.1, f.2);
        }
        for ((shape, n, p), searched) in FAMILY_FIXPOINTS.into_iter().zip(searched) {
            assert_eq!((n, p), searched, "⛔ the recorded fixpoint of {shape:?} is not the search's: record {searched:?}");
            let fast = family(shape).expect("the family builds");
            let bs = builders(shape, n, p).expect("builders");
            let progs: Vec<Program> = bs.iter().map(|bl| lay_uniform(bl, n, p).map(|x| x.1.without_dense())).collect::<Result<_, _>>().expect("lays");
            let slow = family_at(shape, n, p, progs).expect("the searched family");
            assert_eq!(fast.digests, slow.digests, "⛔ the fast family's digests differ");
            assert_eq!(fast.leaf_claim.lanes(), slow.leaf_claim.lanes(), "⛔ the fast family's leaf claim differs");
            assert_eq!(fast.wrap.statement.len(), slow.wrap.statement.len());
            let short: Vec<usize> = bs.iter().filter_map(|bl| lay_uniform(bl, n - 1, p).ok()).map(|x| x.1.nvars).collect();
            assert!(short.len() < bs.len() || short.iter().any(|v| *v != n - 1), "CALIBRATION: one variable short must not hold");
        }
    }

    fn lanes(seed: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u32(((seed.wrapping_mul(0x9E37_79B9).wrapping_add(i as u64 * 7919 + 1)) % 2_130_706_433) as u32))
    }

    /// Span `s` of the chain at the production shape: 16 records of 256 tags and 256 leaves, seeded apart.
    fn spn(s: u64) -> Vec<SpanRecord> {
        (0..EPOCH_FIXED_RECORDS as u64)
            .map(|j| {
                let i = s * EPOCH_FIXED_RECORDS as u64 + j;
                SpanRecord {
                    index: i,
                    tags: (0..TAGS_PER_RECORD as u64).map(|t| lanes(i * 1_000_000 + t + 1)).collect(),
                    leaves: (0..REC_LEAVES as u64).map(|t| lanes(i * 1_000_000 + 500_000 + t)).collect(),
                }
            })
            .collect()
    }

    /// A held note's nullifier or leaf: seeds far past every tag and leaf [`spn`] lays (`i · 10⁶ + t`, i < 100), so a test
    /// list's nullifier is never one of the span's own tags. (MEASURED 2026-11-22: `lanes(7)` IS span 0's tag `t = 6`, and
    /// the leaf rightly refused it.)
    fn held(s: u64) -> Lanes {
        lanes(7_000_000_000 + s)
    }

    fn shape(k: usize) -> Shape {
        (k, 0, crate::span_chain::LEAF_DEPTH, EPOCH_FIXED_RECORDS)
    }

    /// ⭐ U0 — THE WRAPPER'S ROW BUDGET (lay only, seconds): the admitted family's blinded wrapper lays at most 2^14 rows, so it
    /// proves at 2^16. MEASURED why (u7, 2026-11-22): B1b's tail first laid 16,385 rows, one over, and the wrapper was laid at
    /// 2^17 and proved in 46 s against 14 s. Any constraint added to the wrapper meets this pin first.
    #[test]
    fn u0_the_admitted_wrapper_fits_its_row_budget() {
        let fam = family(SPAN_FORM_SHAPE).expect("the admitted family builds");
        eprintln!("[u0] wrapper: {} laid rows, 2^{}", fam.wrap.rows, fam.wrap.nvars);
        let (wb, _) = wrap_u_builder(Some(&fam), fam.shape, fam.nvars, fam.pub_len, None).expect("the statement-only wrapper builds");
        let count = |f: &dyn Fn(&crate::ssa::Op) -> bool| wb.ops.iter().filter(|o| f(o)).count();
        let (perms, comps, alus) = (count(&|o| matches!(o, crate::ssa::Op::Perm { .. })), count(&|o| matches!(o, crate::ssa::Op::Comp { .. })), count(&|o| matches!(o, crate::ssa::Op::Alu(_))));
        let (bits, halves) = (count(&|o| matches!(o, crate::ssa::Op::Bits { .. })), count(&|o| matches!(o, crate::ssa::Op::Halve { .. })));
        eprintln!(
            "[u0] ops {}: {perms} permutations, {comps} Merkle levels, {halves} halvings, {bits} bit rows, {alus} multiply-adds ({} rows at {} a row)",
            wb.ops.len(),
            alus.div_ceil(crate::ssa::NUNIT),
            crate::ssa::NUNIT
        );
        assert!(fam.wrap.rows <= 1 << 14, "⛔ the wrapper lays {} rows, over the 2^14 that keeps it at 2^16", fam.wrap.rows);
    }

    /// ⭐ U7 — THE PRICE OF ONE SPEND AT THE ADMITTED SHAPE (`canon_chain::SPEND_SHAPE`, B1's span form): one note made in
    /// the first record of a production span, its span leaf, and its wrapper, each timed. The door accepts it at its shape
    /// and refuses it at any other; the same spend proven twice is blinded apart.
    #[test]
    fn b4b_r_a_keepers_proof_relabels_only_its_own_entry() {
        // ⭐ B4b TAMPER: a keeper follows `(nf, keeper_leaf(), Fa4::ZERO)`; the wallet relabels it to `(nf, leaf, Fa4::ZERO)` with its bit set. A
        // relabel that changes the nullifier, or restates an entry that is not a keeper's (a wallet's own created note), is
        // refused by the RESHAPE program itself (the native pre-check bypassed).
        let rs = spn(0);
        let (nf, leaf) = (lanes(5_551), rs[0].leaves[3]);
        let keeper = vec![(nf, keeper_leaf(), Fa4::ZERO)];
        let c0 = lanes(1);
        let kp = prove_span(&keeper, c0, &[false], &rs).expect("a keeper's epoch proves");
        let r = prove_relabel(&kp, &keeper, &[(nf, leaf, Fa4::ZERO)], &[true], &[true]).expect("the wallet relabels its keeper's proof");
        let u: UProof = postcard::from_bytes(&r).unwrap();
        assert_eq!((u.f_start.clone(), u.f_end.clone()), (vec![true], vec![true]), "CALIBRATION: the relabel states its bit at both ends");
        let c: UProof = postcard::from_bytes(&kp).unwrap();
        let fam = family(c.shape).unwrap();
        let lay = |old: &[Entry], new: &[Entry], child: &UProof| {
            let v = ReshapeVals { child, old, new, replaced: &[false], relabel: &[true], bits: &[true] };
            reshape_u_builder(Some(&fam), child.shape, fam.nvars, fam.pub_len, Some(&v)).map(|(b, _)| b.mismatch.is_some()).unwrap_or(true)
        };
        assert!(lay(&keeper, &[(lanes(9), leaf, Fa4::ZERO)], &c), "⛔ LIE PASSED: a relabel changed the nullifier");
        let own = vec![(nf, leaf, Fa4::ZERO)];
        let wc = prove_span(&own, c0, &[false], &rs).expect("the wallet's own epoch proves");
        let w: UProof = postcard::from_bytes(&wc).unwrap();
        assert!(lay(&own, &[(nf, lanes(7), Fa4::ZERO)], &w), "⛔ LIE PASSED: a created note's entry was relabelled to another leaf");
    }

    #[test]
    fn a_f119_a_lying_prover_without_the_start_row_is_refused_at_the_door() {
        // ⛔ A-F119 LYING PROVER: the assumed-creation leaf of a made-up note, wrapped by a prover that drops the start-bit row.
        // The proof it makes is of ANOTHER program than the family's wrapper, so the door (`verify_spend`, which lays the
        // statement-only wrapper itself) refuses it: a false statement does not pass a check (AI RESISTANT (a)).
        let rs = spn(0);
        let fake = vec![(lanes(4_242_431), lanes(4_242_432), Fa4::ZERO)];
        let c0 = lanes(1);
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let assumed = prove_span(&fake, c0, &[true], &rs).expect("the assumed leaf proves");
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let blind = lanes(61);
        LIE_SKIP_START.with(|l| l.set(true));
        let lie = prove_spend(&fake, 0, &assumed, blind, &Tail::held(r));
        LIE_SKIP_START.with(|l| l.set(false));
        let lc = crate::absence_ssa::leaf_commit(&fake[0].1, &fake[0].0, &blind);
        let w = lie.expect("CALIBRATION: the lying prover makes its proof (of its own, row-short program)");
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "⛔ LIE PASSED: a lying prover's wrapper for a note no record made was admitted (A-F119)");
    }

    #[test]
    fn a_f119_a_carrier_that_assumed_its_note_made_does_not_spend() {
        // ⛔ A-F119 TAMPER: a made-up note `(nf, leaf, Fa4::ZERO)` no record holds, a REAL epoch from a real start, the leaf stating
        // F_start = 1 (an assumption nothing discharges): the leaf proves (its statement is true as an implication), its end
        // bit is set, and the wrapper must refuse to spend it — the carrier never saw the record that made the note.
        let rs = spn(0);
        let fake = vec![(lanes(4_242_421), lanes(4_242_422), Fa4::ZERO)];
        let c0 = lanes(1);
        let assumed = prove_span(&fake, c0, &[true], &rs).expect("a leaf from an assumed start states that implication");
        let u: UProof = postcard::from_bytes(&assumed).expect("decodes");
        assert_eq!(u.f_end, vec![true], "CALIBRATION: the assumption carries to the end bit");
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        assert!(prove_spend(&fake, 0, &assumed, lanes(61), &Tail::held(r)).is_none(), "⛔ LIE PASSED: a note no record made spent (A-F119)");
        // the honest carrier of a real note (made in the epoch, started uncreated) still spends
        let real = vec![(lanes(9_999_991), rs[0].leaves[3], Fa4::ZERO)];
        let leaf = prove_span(&real, c0, &[false], &rs).expect("the span proves");
        assert!(prove_spend(&real, 0, &leaf, lanes(61), &Tail::held(r)).is_some(), "CALIBRATION: an honest carrier spends");
    }

    /// ⛔ A-F265 SPEND-VERIFY-MEMO: a wrapper that verified is remembered under a key over every input the door reads; the same
    /// bytes offered for another statement, and a flipped byte, are verified in full, refused, and never remembered. Every read here
    /// is race-free beside other tests (a key is this wrapper's own; the meter only rises).
    #[test]
    fn af265_a_verified_spend_is_remembered_and_a_lie_never_is() {
        let rs = spn(0);
        let e = vec![(lanes(9_999_991), rs[0].leaves[3], Fa4::ZERO)];
        let c0 = lanes(1);
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let leaf = prove_span(&e, c0, &[false], &rs).expect("the span proves");
        let blind = lanes(62);
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let w = prove_spend(&e, 0, &leaf, blind, &Tail::held(r)).expect("the note spends");
        let lc = crate::absence_ssa::leaf_commit(&e[0].1, &e[0].0, &blind);
        let key = spend_pass_key(&w, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO);
        assert!(!SPEND_PASSES.remembers(&key), "a fresh wrapper is not remembered before its verify");
        let before = spend_verify_runs();
        assert!(verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "the door accepts the spend");
        assert!(spend_verify_runs() > before, "the first verify ran in full");
        assert!(
            SPEND_PASSES.remembers(&key),
            "⛔ A-F265: a wrapper that verified was not remembered, so every later door verifies it in full again"
        );
        assert!(verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "the door accepts it again");
        for (what, lc2, c2, r2, b2) in [
            ("another window root", lc, c, lanes(77), Fa4::ZERO),
            ("the epoch's start as its end", lc, c0, r, Fa4::ZERO),
            ("another leaf commitment", lanes(34), c, r, Fa4::ZERO),
            ("another bucket word", lc, c, r, Fa4::ONE),
        ] {
            let k2 = spend_pass_key(&w, SPAN_FORM_SHAPE, &lc2, &c2, &r2, b2);
            let runs = spend_verify_runs();
            assert!(
                !verify_spend(&w, SPAN_FORM_SHAPE, &lc2, &c2, &r2, b2),
                "⛔⛔ LYING PROVER THROUGH THE MEMO: a remembered wrapper was admitted for {what}"
            );
            assert!(spend_verify_runs() > runs, "⛔ {what}: refused without a full verify");
            assert!(!SPEND_PASSES.remembers(&k2), "⛔ {what}: a refusal was remembered");
        }
        let mut bad = w.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        assert!(!verify_spend(&bad, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "⛔ TAMPER: a flipped byte of a remembered wrapper was admitted");
        assert!(!SPEND_PASSES.remembers(&spend_pass_key(&bad, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO)), "⛔ a tampered wrapper was remembered");
    }

    /// WRAP-DOUBLE's contract: the double states exactly the real wrapper's statement. A real wrapper and the double of one spend
    /// carry the same claim, and the door accepts the double for that statement only, only where the double is armed; a flipped
    /// marker byte, another root, end, leaf commitment or bucket word is refused, and on an unarmed thread the marker meets the
    /// real verifier and is refused (the arm fails closed).
    #[cfg(feature = "sim-double")]
    #[test]
    fn wrap_double_states_the_real_wrappers_statement_and_the_door_holds_it_to_it() {
        let rs = spn(0);
        let e = vec![(lanes(9_999_993), rs[0].leaves[3], Fa4::ZERO)];
        let c0 = lanes(1);
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let leaf = prove_span(&e, c0, &[false], &rs).expect("the span proves");
        let blind = lanes(63);
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let lc = crate::absence_ssa::leaf_commit(&e[0].1, &e[0].0, &blind);
        crate::tree_ssa::arm_sim_double(false);
        let real = prove_spend(&e, 0, &leaf, blind, &Tail::held(r)).expect("the real wrapper proves");
        assert!(verify_spend(&real, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "CALIBRATION: the real wrapper verifies");
        crate::tree_ssa::arm_sim_double(true);
        let dbl = prove_spend(&e, 0, &leaf, blind, &Tail::held(r)).expect("the double proves");
        let (ur, ud) = (decode_spend(&real).expect("real decodes"), decode_spend(&dbl).expect("double decodes"));
        assert_eq!(ud.claim.lanes(), ur.claim.lanes(), "⛔ the double's claim is not the real wrapper's");
        assert_eq!(ud.shape, ur.shape, "⛔ the double's shape is not the real wrapper's");
        assert_eq!(dbl.len(), real.len(), "⛔ the double's wire size is not the real wrapper's");
        assert!(verify_spend(&dbl, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "⛔ the armed door refuses the double of a true statement");
        for (what, lc2, c2, r2, b2) in [
            ("another window root", lc, c, lanes(77), Fa4::ZERO),
            ("the epoch's start as its end", lc, c0, r, Fa4::ZERO),
            ("another leaf commitment", lanes(34), c, r, Fa4::ZERO),
            ("another bucket word", lc, c, r, Fa4::ONE),
        ] {
            assert!(!verify_spend(&dbl, SPAN_FORM_SHAPE, &lc2, &c2, &r2, b2), "⛔ LYING PROVER: the double was admitted for {what}");
        }
        let mut bad = dbl.clone();
        bad[4 + 3] ^= 1;
        assert!(!verify_spend(&bad, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "⛔ TAMPER: a flipped byte of the double was admitted");
        let wrong = prove_spend(&e, 0, &leaf, lanes(64), &Tail::held(r)).expect("another blind's double");
        assert!(!verify_spend(&wrong, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "⛔ another blind's double was admitted for this lc");
        crate::tree_ssa::arm_sim_double(false);
        assert!(!verify_spend(&dbl, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "⛔ an unarmed door admitted the double: the arm does not fail closed");
    }

    /// CARRIER-DOUBLE's contract: armed, a leaf's double states exactly the real leaf's statement and claim; the carrier door, a merge
    /// and a spend wrapper read it only for that statement; a tampered or misplaced marker is refused at each; unarmed, no door reads it.
    #[test]
    fn carrier_double_states_the_real_leafs_statement_and_every_door_holds_it_to_it() {
        let (s0, s1) = (spn(0), spn(1));
        let e = vec![(lanes(9_999_995), s0[0].leaves[3], Fa4::ZERO)];
        let c0 = lanes(1);
        let c1 = step_epoch(&c0, &s0).expect("span 0 steps");
        let c2 = step_epoch(&c1, &s1).expect("span 1 steps");
        let nd = nfs_digest(&e);
        crate::tree_ssa::arm_sim_double(false);
        let real = prove_span(&e, c0, &[false], &s0).expect("the real leaf proves");
        crate::tree_ssa::arm_sim_double(true);
        let dbl = prove_span(&e, c0, &[false], &s0).expect("the double leaf");
        let (ur, ud): (UProof, UProof) = (postcard::from_bytes(&real).expect("real"), postcard::from_bytes(&dbl).expect("double"));
        assert!(ud.proof.starts_with(CARRIER_MARK_TAG), "⛔ the armed leaf was proven for real: the double is not in force");
        assert_eq!((ud.kind, ud.shape, ud.nfs_d, ud.c_start, ud.c_end), (ur.kind, ur.shape, ur.nfs_d, ur.c_start, ur.c_end), "⛔ the double's statement is not the real leaf's");
        assert_eq!((&ud.f_start, &ud.f_end, ud.claim.lanes()), (&ur.f_start, &ur.f_end, ur.claim.lanes()), "⛔ the double's bits or claim are not the real leaf's");
        let fe = ud.f_end.clone();
        assert!(verify(&real, ud.shape, &nd, &c0, &[false], &c1, &fe), "CALIBRATION: the armed door still admits the real leaf");
        assert!(verify(&dbl, ud.shape, &nd, &c0, &[false], &c1, &fe), "⛔ the armed door refuses the double of a true statement");
        assert!(!verify(&dbl, ud.shape, &nd, &c0, &[false], &c2, &fe), "⛔ LYING PROVER: the double was admitted for another end");
        assert!(!verify(&dbl, ud.shape, &lanes(5), &c0, &[false], &c1, &fe), "⛔ LYING PROVER: the double was admitted for another list");
        let mut bad = ud.clone();
        bad.proof[CARRIER_MARK_TAG.len()] ^= 1;
        let bad = postcard::to_allocvec(&bad).expect("encodes");
        assert!(!verify(&bad, ud.shape, &nd, &c0, &[false], &c1, &fe), "⛔ TAMPER: a flipped byte of the double was admitted");
        // CLAIM-AFTER-MARK: the claim is read after the marker, and the marker binds the claim's digest — another claim under the
        // same marker, or on the real proof, is refused (red with the claim left out of the marked statement)
        for proof in [&ud, &ur] {
            let mut lie = proof.clone();
            lie.claim.v[0][0] = (lie.claim.v[0][0] + 1) % 2_130_706_433;
            let lie = postcard::to_allocvec(&lie).expect("encodes");
            assert!(!verify(&lie, ud.shape, &nd, &c0, &[false], &c1, &fe), "⛔ LYING PROVER: a proof was admitted with another claim");
        }
        // a merge reads its marked children for exactly the statements it computes for them
        let d1 = prove_span(&e, c1, &fe, &s1).expect("the double of span 1");
        let m = prove_merge(&dbl, &d1).expect("two doubles merge");
        let um: UProof = postcard::from_bytes(&m).expect("merge");
        assert!(um.proof.starts_with(CARRIER_MARK_TAG) && um.kind == MERGE, "⛔ the armed merge was proven for real");
        assert!(verify(&m, um.shape, &nd, &c0, &[false], &c2, &um.f_end), "⛔ the armed door refuses the merge of two doubles");
        assert!(prove_merge(&bad, &d1).is_none(), "⛔ TAMPER: a merge took a child whose marker is of no statement");
        let mut lie = ud.clone();
        lie.c_end = lanes_u32(&lanes(99));
        let lie = postcard::to_allocvec(&lie).expect("encodes");
        assert!(prove_merge(&lie, &d1).is_none(), "⛔ LYING PROVER: a merge took a marked child restated at another end");
        // a spend wrapper reads its marked carrier as a merge does, and its own double is held to its own statement
        let blind = lanes(63);
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let lc = crate::absence_ssa::leaf_commit(&e[0].1, &e[0].0, &blind);
        let sp = prove_spend(&e, 0, &dbl, blind, &Tail::held(r)).expect("a spend over the double carrier");
        assert!(verify_spend(&sp, SPAN_FORM_SHAPE, &lc, &c1, &r, Fa4::ZERO), "⛔ the armed spend door refuses a spend over a double carrier");
        assert!(prove_spend(&e, 0, &bad, blind, &Tail::held(r)).is_none(), "⛔ TAMPER: a spend took a carrier whose marker is of no statement");
        crate::tree_ssa::arm_sim_double(false);
        assert!(!verify(&dbl, ud.shape, &nd, &c0, &[false], &c1, &fe), "⛔ an unarmed door admitted the double: the arm does not fail closed");
        assert!(!verify(&m, um.shape, &nd, &c0, &[false], &c2, &um.f_end), "⛔ an unarmed door admitted a merged double");
    }

    #[test]
    fn u7_time_a_span_leaf_and_its_spend_at_the_admitted_shape() {
        let rs = spn(0);
        let e = vec![(lanes(9_999_991), rs[0].leaves[3], Fa4::ZERO)];
        let c0 = lanes(1);
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let t0 = std::time::Instant::now();
        let fam = family(SPAN_FORM_SHAPE).expect("the family builds at the admitted shape");
        eprintln!("[u7] family at {SPAN_FORM_SHAPE:?}: 2^{} rows, wrapper 2^{} ({} laid rows), built in {:?}", fam.nvars, fam.wrap.nvars, fam.wrap.rows, t0.elapsed());
        let t1 = std::time::Instant::now();
        let leaf = prove_span(&e, c0, &[false], &rs).expect("the span proves");
        let d1 = t1.elapsed();
        let blind = lanes(61);
        let t2 = std::time::Instant::now();
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let w = prove_spend(&e, 0, &leaf, blind, &Tail::held(r)).expect("the note spends");
        let d2 = t2.elapsed();
        let lc = crate::absence_ssa::leaf_commit(&e[0].1, &e[0].0, &blind); // ⭐ B4: the binder is the entry's nullifier
        let t3 = std::time::Instant::now();
        assert!(verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "the door accepts the spend at its shape");
        let d3 = t3.elapsed();
        assert!(!verify_spend(&w, (1, 8, 8, 16), &lc, &c, &r, Fa4::ZERO), "the chunked shape is refused");
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &lanes(77), Fa4::ZERO), "LYING PROVER: another window root");
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c0, &r, Fa4::ZERO), "LYING PROVER: the epoch's start as its end");
        let w2 = prove_spend(&e, 0, &leaf, blind, &Tail::held(r)).expect("the note spends again");
        assert_ne!(w, w2, "⛔ two wrappers of one spend are identical: the padding half is not random");
        assert!(verify_spend(&w2, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "the door accepts the second blinded wrapper");
        eprintln!("[u7] span leaf {d1:?} ({} B), wrapper {d2:?} ({} B), verify {d3:?}", leaf.len(), w.len());
    }

    /// The peak physical footprint of this process in MB, as the OS keeps it (macOS `footprint`'s `phys_footprint_peak`:
    /// dirty pages, compressed and swapped ones included, GPU buffers on unified memory included; Linux `VmHWM`).
    fn af232_own_peak_mb() -> Option<u64> {
        if cfg!(target_os = "macos") {
            let out = std::process::Command::new("footprint").arg("-p").arg(std::process::id().to_string()).output().ok()?;
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.lines().find_map(|l| {
                let mut it = l.trim().strip_prefix("phys_footprint_peak:")?.split_whitespace();
                let n: f64 = it.next()?.parse().ok()?;
                match it.next()? {
                    "KB" => Some((n / 1024.0) as u64),
                    "MB" => Some(n as u64),
                    "GB" => Some((n * 1024.0) as u64),
                    _ => None,
                }
            })
        } else {
            let s = std::fs::read_to_string("/proc/self/status").ok()?;
            let kb: u64 = s.lines().find_map(|l| l.strip_prefix("VmHWM:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
            Some(kb / 1024)
        }
    }

    /// ⭐ A-F232 (lane eco, 2026-12-06, docs/WALLET-WRAPPER-MEM-DEEP-AUDIT-20261206.md) — ONE WRAPPER PROVE AT THE ADMITTED
    /// SHAPE HOLDS AT MOST [`super::WRAPPER_PROVE_PEAK_MB`]: the family, one span leaf and one spend's wrapper (what a wallet's
    /// background preparer runs once per note per epoch) in a CHILD PROCESS of its own, so the OS's own peak footprint is this
    /// prove's and nothing else's (another test running beside it in this binary cannot move it). The bound is the fixed
    /// design's working set, computed before it was measured (the constant's doc). RED BEFORE: the same prove peaked at
    /// 3.9 GB with the GPU DFT path on (u7, 15:4x, MSL probe) and 2,915 MB with it off (15:5x, `MONEROUSD_GPU=0`): four
    /// 256 MB cosets in flight at once, each with up to four more copies in the GPU path.
    /// ⛔ JUDGES THE PRODUCTION PROVE ONLY: a build with debug assertions runs the three constraint censuses inside EVERY prove
    /// (`air_zerocheck` `strict = cfg!(debug_assertions)`), which a shipped wallet never runs, so its peak is the prove's plus
    /// the censuses' (MEASURED 2026-12-06 16:1x, debug, after the fix: 3,050 MB). Run it in the pin profile
    /// (`cargo test --profile pin -p usdm-agg --lib -- absence_u::tests::af232_`); in a debug build it is ignored, never passed.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "measures the production prove: run under --profile pin (debug builds census every prove)")]
    fn af232_one_wrapper_prove_holds_its_stated_peak() {
        const CHILD: &str = "USDM_AF232_CHILD";
        const NAME: &str = "absence_u::tests::af232_one_wrapper_prove_holds_its_stated_peak";
        if std::env::var_os(CHILD).is_some() {
            let rs = spn(0);
            let e = vec![(lanes(9_999_991), rs[0].leaves[3], Fa4::ZERO)];
            let c0 = lanes(1);
            let t0 = std::time::Instant::now();
            let leaf = prove_span(&e, c0, &[false], &rs).expect("the span proves");
            let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
            let t1 = std::time::Instant::now();
            let w = prove_spend(&e, 0, &leaf, lanes(61), &Tail::held(r)).expect("the note spends");
            let d1 = t1.elapsed();
            let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
            let lc = crate::absence_ssa::leaf_commit(&e[0].1, &e[0].0, &lanes(61));
            assert!(verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "the door accepts the measured wrapper");
            let peak = af232_own_peak_mb().expect("the OS reports this process's peak footprint");
            println!("[af232-child] peak {peak} MB; leaf + family {:?}, wrapper {d1:?} ({} B)", t1 - t0, w.len());
            return;
        }
        let exe = std::env::current_exe().expect("this test binary");
        let out = std::process::Command::new(exe)
            .args([NAME, "--exact", "--nocapture", "--test-threads=1", "--include-ignored"])
            .env(CHILD, "1")
            .output()
            .expect("the child process runs");
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "the child's prove failed:\n{text}");
        // the child's line can share a line with the harness's `test … ...` prefix (`--nocapture` prints both on one line)
        let line = text.lines().find_map(|l| l.find("[af232-child]").map(|i| &l[i..])).unwrap_or_else(|| panic!("the child printed no peak:\n{text}"));
        let peak: u64 = line.split_whitespace().nth(2).and_then(|n| n.parse().ok()).expect("a peak in MB");
        eprintln!("{line} — bound {} MB", super::WRAPPER_PROVE_PEAK_MB);
        assert!(peak <= super::WRAPPER_PROVE_PEAK_MB, "⛔ A-F232: one wrapper prove peaked at {peak} MB, past its bound of {} MB", super::WRAPPER_PROVE_PEAK_MB);
    }

    /// ⭐⭐ SAT-PRIV step 3 — THE DUMMY WRAPPER (docs/SAT-PRIV-ONE-PAYMENT-SHAPE-DEEP-AUDIT-20261202.md "(iii) REFINED"):
    /// CALIBRATION — a dummy leg B (leaf `K`, nullifier `P(seed, K)`, in NO record) proves a wrapper over the payer's own carrier, the
    /// door accepts it under its cross-bind and the real `(c_end, R, β)`, at the one wire size a real spend has; the real note's
    /// wrapper beside it still verifies (the exemption touches nothing else);
    /// LYING PROVER — (1) a REAL note's leaf (funded, in the record) laid with the dummy bit set lays no wrapper (the `z·(la − K)`
    /// law: no exemption for a leaf that is not K), (2) a leaf one lane off K laid as a dummy likewise, (3) the dummy's wrapper is
    /// refused under another lc, another window root and another bucket word.
    #[test]
    fn satpriv_a_dummy_leg_proves_its_wrapper_and_no_funded_leaf_claims_the_exemption() {
        let rs = spn(0);
        let e = vec![(lanes(9_999_991), rs[0].leaves[3], Fa4::ZERO)];
        let c0 = lanes(1);
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let leaf = prove_span(&e, c0, &[false], &rs).expect("the span proves");
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let blind = lanes(61);
        // the dummy: leaf K, nullifier P(seed, K)
        let k: Lanes = core::array::from_fn(|i| Fa4::from_u64(usdm_decider::whir_rec_block::dummy_leaf()[i]));
        let seed = usdm_decider::poseidon2_compress::lanes_of(&[0xD0_0001, 2, 3, 4]);
        let nf_d: Lanes = core::array::from_fn(|i| Fa4::from_u64(usdm_decider::whir_rec_block::note_nullifier(&seed, &usdm_decider::whir_rec_block::dummy_leaf())[i]));
        let dblind = lanes(62);
        let w = prove_dummy_spend(&e, &leaf, nf_d, Fa4::ZERO, dblind, r).expect("CALIBRATION: the dummy's wrapper proves");
        let lc_d = crate::absence_ssa::leaf_commit(&k, &nf_d, &dblind);
        assert!(verify_spend(&w, SPAN_FORM_SHAPE, &lc_d, &c, &r, Fa4::ZERO), "CALIBRATION: the door accepts the dummy's wrapper");
        let wr = prove_spend(&e, 0, &leaf, blind, &Tail::held(r)).expect("the real note spends");
        assert_eq!(w.len(), wr.len(), "a dummy's wrapper is a real spend's wire size");
        assert!(verify_spend(&wr, SPAN_FORM_SHAPE, &crate::absence_ssa::leaf_commit(&e[0].1, &e[0].0, &blind), &c, &r, Fa4::ZERO), "CALIBRATION: the real wrapper beside it verifies");
        // (1) a real leaf laid with the dummy bit: the builder's own constraint refuses it (no wrapper is laid)
        let fam = family(SPAN_FORM_SHAPE).expect("the family builds");
        let up: UProof = postcard::from_bytes(&leaf).expect("the carrier decodes");
        let lie = |spent: Entry| {
            let held = Tail::held(r);
            let tail = Tail { made: true, spent: Some(spent), ..held };
            let v = WrapVals { entries: &e, j: 0, carrier: &up, blind, tail: &tail, dummy: true };
            wrap_u_builder(Some(&fam), up.shape, fam.nvars, fam.pub_len, Some(&v)).map(|(b, _)| b.mismatch.is_none()).unwrap_or(false)
        };
        assert!(!lie(e[0]), "⛔ (1) a funded note's leaf took the dummy exemption");
        let mut near = k;
        near[0] += Fa4::ONE;
        assert!(!lie((nf_d, near, Fa4::ZERO)), "⛔ (2) a leaf one lane off K took the dummy exemption");
        assert!(lie((nf_d, k, Fa4::ZERO)), "CALIBRATION: the dummy's own leaf lays (the refusals above are the K law's)");
        // (3) the dummy's wrapper under another statement
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &crate::absence_ssa::leaf_commit(&k, &nf_d, &lanes(63)), &c, &r, Fa4::ZERO), "⛔ (3) another lc");
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &lc_d, &c, &lanes(77), Fa4::ZERO), "⛔ (3) another window root");
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &lc_d, &c, &r, Fa4::ONE), "⛔ (3) another bucket word");
        eprintln!("[satpriv-dummy] dummy wrapper {} B verifies beside the real one; a funded leaf and a near-K leaf take no exemption", w.len());
    }

    /// ⭐ SOLSTICE V8-W — THE WRAPPER AT EACH RATE, MEASURED (the reach model's design input `wrap_bytes_r<k>` / `wrap_prove_ms_r<k>`):
    /// one honest spend of the admitted shape proven at start rates 2 … 5 (1/4 … 1/32), each verified under its own parameters and
    /// REFUSED under the next rate's, its postcard bytes and prove time printed. A rate whose table does not fit the field's
    /// two-adicity prints `none` (the door refuses to build it).
    #[test]
    fn v8w_the_wrapper_is_measured_at_each_rate() {
        let rs = spn(0);
        let e = vec![(lanes(9_999_991), rs[0].leaves[3], Fa4::ZERO)];
        let c0 = lanes(1);
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let leaf = prove_span(&e, c0, &[false], &rs).expect("the span proves");
        let blind = lanes(61);
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let lc = crate::absence_ssa::leaf_commit(&e[0].1, &e[0].0, &blind);
        let mut measured = 0;
        for rate in 2..=5usize {
            let params = usdm_decider::committed_air::CarrierParams { start_rate: rate, ..crate::ssa_door::PARAMS };
            let next = usdm_decider::committed_air::CarrierParams { start_rate: rate + 1, ..crate::ssa_door::PARAMS };
            let t = std::time::Instant::now();
            let Some((raw, shape)) = prove_spend_raw_at(&e, 0, &leaf, blind, &Tail::held(r), params) else {
                eprintln!("[v8w] rate 1/{} none", 1usize << rate);
                continue;
            };
            let ms = t.elapsed().as_millis();
            let s: USpend = postcard::from_bytes(&raw).expect("the wrapper decodes");
            let tv = std::time::Instant::now();
            assert!(verify_spend_raw_at(&s, shape, &lc, &c, &r, Fa4::ZERO, params), "⛔ the wrapper is refused under its own rate");
            let vms = tv.elapsed().as_millis();
            assert!(!verify_spend_raw_at(&s, shape, &lc, &c, &r, Fa4::ZERO, next), "⛔⛔⛔ a wrapper verified under another rate");
            assert!(!verify_spend_raw_at(&s, shape, &lc, &c0, &r, Fa4::ZERO, params), "LYING PROVER: the epoch's start as its end");
            eprintln!("[v8w] rate 1/{} wrap_bytes_r{rate} {} wrap_prove_ms_r{rate} {ms} verify_ms {vms}", 1usize << rate, raw.len());
            measured += 1;
        }
        assert!(measured >= 1, "⛔ no rate proved the wrapper");
    }

    /// ⭐ U6 — SPANS MERGE, AND A NOTE MADE AND SPENT INSIDE ONE SPAN HAS NO LEAF: a leaf ends at the chain value the span
    /// steps to; two spans merge into ONE family proof; a list holding a note whose nullifier its own span carries does
    /// not prove (the carrier drops such a note before the span, `CanonCarrier::absorb_span`).
    #[test]
    fn u6_a_span_leaf_follows_its_span_and_merges() {
        let (s0, s1) = (spn(0), spn(1));
        let e = vec![(held(7), held(70), Fa4::ZERO)];
        let c0 = lanes(1);
        let c1 = step_epoch(&c0, &s0).unwrap();
        let l0 = prove_span(&e, c0, &[false], &s0).expect("span 0 proves");
        let p0: UProof = postcard::from_bytes(&l0).unwrap();
        assert_eq!(p0.c_end, lanes_u32(&c1), "⛔ a span leaf ended at another chain value than the span's step");
        let l1 = prove_span(&e, c1, &p0.f_end, &s1).expect("span 1 proves");
        assert!(!prove_merge(&l0, &l1).expect("two spans merge").is_empty());
        // a leaf over span 1 from another start is a true statement about THAT start; what refuses is joining it to a carrier
        // whose end it does not meet
        let off = prove_span(&e, c0, &[false], &s1).expect("a leaf from any start states that start");
        assert!(prove_merge(&l0, &off).is_none(), "⛔ two spans whose ends do not meet merged");
        let mut spent = s0.clone();
        let made = (held(90), spent[1].leaves[2], Fa4::ZERO);
        spent[4].tags[9] = crate::absence_ssa::tag_lanes_b0(&made.0, spent[0].index / EPOCH_FIXED_RECORDS as u64); // ⭐ B4: its epoch tag
        assert!(prove_span(&[made], c0, &[false], &spent).is_none(), "⛔ a span leaf held a note made and spent inside it");
    }

    /// ⭐ U1 — ONE PROGRAM, ONE CLAIM, A CONSTANT PROOF: eight spans merged to depth 3; one nvars at every depth and bytes
    /// within 1 KB; each root refused one span short, with another list, and with its kind changed.
    #[test]
    fn u1_one_merge_program_holds_one_claim_at_every_depth() {
        let e = vec![(held(7), held(70), Fa4::ZERO)];
        let nd = list_digest(&e);
        let sh = shape(1);
        let fam = family(sh).expect("the family reaches its fixpoint");
        eprintln!("[u1] family: nvars {}, public length {}, wrapper nvars {}", fam.nvars, fam.pub_len, fam.wrap.nvars);
        let mut c = lanes(1);
        let mut ends = vec![c];
        let mut level: Vec<Vec<u8>> = Vec::new();
        for s in 0..8u64 {
            let rs = spn(s);
            level.push(prove_span(&e, c, &[true], &rs).expect("a leaf"));
            c = step_epoch(&c, &rs).unwrap();
            ends.push(c);
        }
        let mut span = 1usize;
        let mut sizes = Vec::new();
        while level.len() > 1 {
            level = level.chunks(2).map(|p| prove_merge(&p[0], &p[1]).expect("meeting spans merge")).collect();
            span *= 2;
            let u: UProof = postcard::from_bytes(&level[0]).unwrap();
            assert_eq!(postcard::from_bytes::<crate::ssa_door::SsaBundle>(&u.proof).unwrap().nvars, fam.nvars, "one nvars at every depth");
            sizes.push(level[0].len());
            eprintln!("[u1] depth {}: {span} spans, {} bytes", sizes.len(), level[0].len());
            assert!(verify(&level[0], sh, &nd, &ends[0], &[true], &ends[span], &[true]), "the root of {span} spans verifies");
            assert!(!verify(&level[0], sh, &nd, &ends[0], &[true], &ends[span - 1], &[true]), "LYING PROVER: one span short");
            assert!(!verify(&level[0], sh, &list_digest(&[(held(8), held(70), Fa4::ZERO)]), &ends[0], &[true], &ends[span], &[true]), "LYING PROVER: another list");
            for k in [LEAF, RESHAPE] {
                let mut flipped = u.clone();
                flipped.kind = k;
                assert!(!verify(&postcard::to_allocvec(&flipped).unwrap(), sh, &nd, &ends[0], &[true], &ends[span], &[true]), "TAMPER: kind {k}");
            }
        }
        assert_eq!(sizes.len(), 3);
        assert!(sizes.windows(2).all(|w| w[0].abs_diff(w[1]) < 1024), "the proof is ONE size at every depth: {sizes:?}");
    }

    /// ⭐ U2 — ONE FIXED-LENGTH LIST THAT CHANGES, AND ITS SPENDS: two slots; A (made in span 0) in slot 0, slot 1 empty; B
    /// (made in span 2) is reshaped into slot 1 before span 2; the carrier merges across the reshape; both notes spend by
    /// wrappers the door accepts, and the door refuses another end, binder, leaf commitment, the list's other nullifier and
    /// a flipped byte; a reshape stating the new entry created, and one changing a kept slot, refuse. A's nullifier carried
    /// by span 3 leaves A unprovable there until its slot is cleared.
    #[test]
    fn u2_a_reshaped_list_spends_both_notes() {
        let rs: Vec<Vec<SpanRecord>> = (0..4).map(spn).collect();
        let a = (held(71), rs[0][2].leaves[9], Fa4::ZERO);
        let bn = (held(72), rs[2][11].leaves[200], Fa4::ZERO);
        let l0 = vec![a, empty_entry(1)];
        let l1 = vec![a, bn];
        let sh = shape(2);
        let c0 = lanes(1);
        let mut c = c0;
        let p1 = prove_span(&l0, c, &[false, false], &rs[0]).expect("span 0 makes A");
        c = step_epoch(&c, &rs[0]).unwrap();
        let p2 = prove_span(&l0, c, &[true, false], &rs[1]).expect("span 1");
        c = step_epoch(&c, &rs[1]).unwrap();
        let m12 = prove_merge(&p1, &p2).expect("0-1");
        let rsh = prove_reshape(&m12, &l0, &l1, &[false, true]).expect("B takes the empty slot before span 2");
        assert!(verify(&rsh, sh, &list_digest(&l1), &c0, &[false, false], &c, &[true, false]), "the reshaped statement");
        assert!(!verify(&rsh, sh, &list_digest(&l1), &c0, &[false, false], &c, &[true, true]), "LYING PROVER: the new slot created");
        assert!(prove_reshape(&m12, &l0, &[(held(9), a.1, Fa4::ZERO), bn], &[false, true]).is_none(), "a kept slot cannot change");
        let p3 = prove_span(&l1, c, &[true, false], &rs[2]).expect("span 2 makes B");
        c = step_epoch(&c, &rs[2]).unwrap();
        let p4 = prove_span(&l1, c, &[true, true], &rs[3]).expect("span 3");
        c = step_epoch(&c, &rs[3]).unwrap();
        let m34 = prove_merge(&p3, &p4).expect("2-3");
        let all = prove_merge(&rsh, &m34).expect("across the reshape");
        assert!(verify(&all, sh, &list_digest(&l1), &c0, &[false, false], &c, &[true, true]), "both made in the run");
        for (j, (nf, leaf, _)) in l1.iter().enumerate() {
            let blind = lanes(50 + j as u64);
            let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
            let w = prove_spend(&l1, j, &all, blind, &Tail::held(r)).expect("the note spends");
            let lc = crate::absence_ssa::leaf_commit(leaf, nf, &blind);
            eprintln!("[u2] spend {j}: {} bytes", w.len());
            assert!(verify_spend(&w, sh, &lc, &c, &r, Fa4::ZERO), "the door accepts note {j}'s spend");
            assert!(!verify_spend(&w, sh, &lc, &lanes(5), &r, Fa4::ZERO), "LYING PROVER: another end");
            assert!(!verify_spend(&w, sh, &lanes(34), &c, &r, Fa4::ZERO), "LYING PROVER: another leaf commitment");
            let mut bad = w.clone();
            let n = bad.len();
            bad[n / 3] ^= 1;
            assert!(!verify_spend(&bad, sh, &lc, &c, &r, Fa4::ZERO), "TAMPER: a flipped byte");
        }
        // A spent in span 4: the list cannot prove that span until A's slot leaves (⭐ B4: its record carries A's tag for that
        // epoch)
        let mut s4 = spn(4);
        s4[6].tags[100] = crate::absence_ssa::tag_lanes_b0(&a.0, s4[0].index / EPOCH_FIXED_RECORDS as u64);
        assert!(prove_span(&l1, c, &[true, true], &s4).is_none(), "⛔ a spent note's list proved the span that spends it");
    }
    /// ⭐ U8 — B1b, THE TAIL (plan §20): a note made in the OPEN epoch (after the carrier's end) spends at once, by its leaf's
    /// walk to the node's window root `R`, from a carrier whose list does not hold it (an empty list, still proven). The door
    /// accepts it at the carrier's end and `R`; it refuses another `R`, a walk to a leaf the window never made, the note's
    /// spend under another nullifier, and a flipped byte. Its wrapper has the shape of a carrier-made spend's.
    #[test]
    fn u8_a_note_made_in_the_open_epoch_spends_at_once_by_its_window_walk() {
        // ⭐ B4b: at the ADMITTED shape (the epoch chain's leaf), the one every spend on the wire has
        const SPAN_FORM_SHAPE: Shape = ADMITTED_SPEND_SHAPE;
        let rs = spn(0);
        let c0 = lanes(1);
        let ep = crate::epoch_chain::epoch_rec(&c0, &rs).expect("the epoch reads");
        let c = step_g(&c0, std::slice::from_ref(&ep)).expect("the epoch closes");
        let empty = vec![empty_entry(0)];
        let carrier = prove_epochs(&empty, c0, &[false], std::slice::from_ref(&ep)).expect("an empty list's epoch still proves");
        // the open epoch so far: three records after the carrier's end; the note is leaf 77 of the second
        let open: Vec<SpanRecord> = spn(1).into_iter().take(3).collect();
        let leaves: Vec<Vec<Lanes>> = open.iter().map(|r| r.leaves.clone()).collect();
        let ls: Vec<Lanes> = leaves.iter().map(|l| crate::span_chain::leaves_root(l).unwrap()).collect();
        let r = crate::span_chain::window_root(&ls).expect("the window's root");
        let note = (held(81), open[1].leaves[77], Fa4::ZERO);
        let (index, path) = crate::span_chain::tail_path(&leaves, 1, 77).expect("the note's walk");
        assert_eq!(crate::span_chain::walk_root(&note.1, index, &path), r, "CALIBRATION: the native walk reaches R");
        let blind = held(91);
        let t = Tail::made(r, note, index, path.clone());
        let w = prove_spend(&empty, 0, &carrier, blind, &t).expect("the open epoch's note spends");
        let lc = crate::absence_ssa::leaf_commit(&note.1, &note.0, &blind);
        assert!(verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "⛔ the door refused a note made in the open epoch");
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &lc, &c, &lanes(78), Fa4::ZERO), "LYING PROVER: another window root");
        // ⭐ B4: another note's nullifier is another leaf commitment
        assert!(!verify_spend(&w, SPAN_FORM_SHAPE, &crate::absence_ssa::leaf_commit(&note.1, &held(82), &blind), &c, &r, Fa4::ZERO), "LYING PROVER: another nullifier");
        let mut bad = w.clone();
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert!(!verify_spend(&bad, SPAN_FORM_SHAPE, &lc, &c, &r, Fa4::ZERO), "TAMPER: a flipped byte");
        // a leaf the window never made has no walk to R: the honest builder cannot prove it
        let ghost = (held(83), held(84), Fa4::ZERO);
        assert!(prove_spend(&empty, 0, &carrier, blind, &Tail::made(r, ghost, index, path)).is_none(), "⛔ a leaf the window never made spent");
        // ONE SHAPE, MEASURED AS A DISTRIBUTION: a blinded wrapper's bytes vary from proof to proof (fresh randomness, varint
        // field encodings), so one pair says nothing; three of each kind are proven and the tail's sizes must lie inside
        // the carrier spends' own spread widened by that spread (a size that tells the two apart would sit outside it)
        let made = vec![(held(85), rs[0].leaves[5], Fa4::ZERO)];
        let cm = prove_epochs(&made, c0, &[false], std::slice::from_ref(&ep)).expect("a carrier-made note's epoch");
        let held_sizes: Vec<usize> = (0..3).map(|_| prove_spend(&made, 0, &cm, blind, &Tail::held(r)).expect("a carrier-made spend").len()).collect();
        let tail_sizes: Vec<usize> = (0..3).map(|_| prove_spend(&empty, 0, &carrier, blind, &t).expect("a tail spend").len()).collect();
        eprintln!("[u8] wrapper bytes — carrier-made {held_sizes:?}, tail-made {tail_sizes:?}");
        // B7: ONE wire size for every spend, whatever its kind or its carrier (MEASURED before the fixed wire form: 356,755
        // against 356,802, fixed per kind)
        assert!(
            held_sizes.iter().chain(&tail_sizes).all(|&s| s == SPEND_WIRE_BYTES),
            "⛔ a wrapper is not the one wire size {SPEND_WIRE_BYTES}: carrier-made {held_sizes:?}, tail-made {tail_sizes:?}"
        );
    }

    /// ⭐⭐ A-F120 K1 — a test owner `s` and its note of `amount` USDm by the production rules (`whir_rec_block`): `(owner, nf, cm)`.
    fn enrol_owner(s: u64, amount: u64) -> (EnrolOwner, Lanes, Lanes) {
        use usdm_decider::poseidon2_compress::{lanes_of, Digest};
        use usdm_decider::whir_rec_block::{asset_note_cm, note_nullifier, owner_opening, owner_spk, USDM_ASSET_TAG};
        let d = |x: u64| -> Digest { lanes_of(&[0x0E_0001, s, x, 9]) };
        let (ask, nk, seed) = (d(1), d(2), d(3));
        let cm = asset_note_cm(amount, USDM_ASSET_TAG, owner_opening(&owner_spk(&ask, &nk), &seed));
        let nf = note_nullifier(&nk, &cm);
        (EnrolOwner::from_note(&ask, &nk, &seed, amount, USDM_ASSET_TAG), digest_lanes(&nf), digest_lanes(&cm))
    }

    /// ⭐⭐ A-F120 K1 TAMPER (builder only, seconds) — ONE REAL NOTE NAMES ONE NULLIFIER, AND A MADE-UP NOTE ENROLS NOTHING:
    /// CALIBRATION the owner's honest enrolment lays; (a) the SAME real leaf beside a made-up nullifier — a carrier proves it (the hole
    /// the relabel-down design left: an absence entry does not bind the two) — lays no enrolment; (b) a made-up `nk'` with its own
    /// `P(nk', cm)` lays none (its `spk` is not the note's, so its opening is not the leaf); (c) a note no record made, its carrier
    /// started on the assumption, lays none (A-F119). NEGATIVE CONTROLS, red by construction: (a) lays without the nullifier row and
    /// (c) lays without the start row — so each refusal above is that row's, and a builder that lost it fails this pin.
    #[test]
    fn k1_one_real_note_names_one_nullifier_and_a_made_up_note_enrols_nothing() {
        let (owner, nf, cm) = enrol_owner(2, 7);
        let mut rs = spn(0);
        rs[0].leaves[3] = cm;
        let c0 = lanes(1);
        let fam = family(SPAN_FORM_SHAPE).expect("the family builds");
        let lays = |e: &[Entry], carrier: &[u8], ow: &EnrolOwner, lie: EnrolLie| -> bool {
            let c: UProof = postcard::from_bytes(carrier).expect("decodes");
            let v = EnrolVals { entries: e, carrier: &c, owner: Owner::Note(ow), lie };
            enrol_u_builder(Some(&fam), c.shape, fam.nvars, fam.pub_len, OpenKind::Note, Some(&v)).map(|(b, _)| b.mismatch.is_none()).unwrap_or(false)
        };
        let real = vec![(nf, cm, Fa4::ZERO)];
        let rc = prove_span(&real, c0, &[false], &rs).expect("the real carrier proves");
        assert!(lays(&real, &rc, &owner, EnrolLie::None), "CALIBRATION: the owner's honest enrolment lays");
        // (a)
        let fake = vec![(lanes(4_242_441), cm, Fa4::ZERO)];
        let fc = prove_span(&fake, c0, &[false], &rs).expect("CALIBRATION: a made-up nullifier beside a real leaf has a carrier (the hole)");
        assert!(!lays(&fake, &fc, &owner, EnrolLie::None), "⛔ LIE PASSED: one real note enrolled a made-up nullifier");
        assert!(lays(&fake, &fc, &owner, EnrolLie::SkipNf), "NEGATIVE CONTROL: without the nullifier row the made-up nullifier lays");
        // (b)
        let mut other = owner;
        other.nk = lanes(31);
        let nf_b = digest_lanes(&usdm_decider::whir_rec_block::note_nullifier(&lanes_digest(&other.nk), &lanes_digest(&cm)));
        let fake_b = vec![(nf_b, cm, Fa4::ZERO)];
        let fbc = prove_span(&fake_b, c0, &[false], &rs).expect("a carrier of P(nk', cm) beside the real leaf proves");
        assert!(!lays(&fake_b, &fbc, &other, EnrolLie::None), "⛔ LIE PASSED: a made-up nk enrolled its own nullifier of a real note");
        // (c)
        let (o3, nf3, cm3) = enrol_owner(3, 7);
        let made_up = vec![(nf3, cm3, Fa4::ZERO)];
        let ac = prove_span(&made_up, c0, &[true], &rs).expect("a carrier from an assumed start states its implication");
        let u: UProof = postcard::from_bytes(&ac).expect("decodes");
        assert_eq!(u.f_end, vec![true], "CALIBRATION: the assumption carries to the end bit");
        assert!(!lays(&made_up, &ac, &o3, EnrolLie::None), "⛔ LIE PASSED: a note no record made enrolled (A-F119)");
        assert!(lays(&made_up, &ac, &o3, EnrolLie::SkipStart), "NEGATIVE CONTROL: without the start row the assumed note lays");
        assert!(prove_enrol(&made_up, &ac, &o3).is_none(), "⛔ the host enrolled a carrier that started on its assumption");
    }

    /// ⭐⭐ A-F120 K1 — THE KEEPER'S DOOR: the owner's enrolment of a real note proves at a wrapper's wire size and is admitted under its
    /// own `(nf, c_end, β)` only — refused under another nullifier, another end, another bucket word, another shape, and with a flipped
    /// byte; a LYING PROVER that drops the nullifier row proves a made-up nullifier beside the real leaf, and the door (which lays its
    /// own program) refuses it. The enrolment's laid rows and its prove time are printed (cons: NOT MEASURED before this pin).
    #[test]
    fn k1_the_keepers_door_admits_a_real_owned_note_and_refuses_a_lying_prover() {
        let (owner, nf, cm) = enrol_owner(1, 25_000);
        let mut rs = spn(0);
        rs[0].leaves[3] = cm;
        let c0 = lanes(1);
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let e = vec![(nf, cm, Fa4::ZERO)];
        let carrier = prove_span(&e, c0, &[false], &rs).expect("the owner's carrier proves");
        let fam = family(SPAN_FORM_SHAPE).expect("the family builds");
        let prog = enrol_program(&fam, OpenKind::Note).expect("the enrolment's program lays");
        eprintln!("[k1] enrolment program: {} laid rows, 2^{} (the wrapper: {} rows, 2^{})", prog.rows, prog.nvars, fam.wrap.rows, fam.wrap.nvars);
        let t = std::time::Instant::now();
        let p = prove_enrol(&e, &carrier, &owner).expect("CALIBRATION: the owner's enrolment proves");
        eprintln!("[k1] enrolment proved in {} ms, {} B on the wire", t.elapsed().as_millis(), p.len());
        assert_eq!(p.len(), spend_wire_bytes(SPAN_FORM_SHAPE), "an enrolment is a wrapper's wire size");
        let t = std::time::Instant::now();
        assert!(verify_enrol(&p, SPAN_FORM_SHAPE, &nf, &c, Fa4::ZERO), "CALIBRATION: the keeper's door admits the owner's enrolment");
        eprintln!("[k1] the door verified in {} ms", t.elapsed().as_millis());
        assert!(!verify_enrol(&p, SPAN_FORM_SHAPE, &lanes(9), &c, Fa4::ZERO), "⛔ admitted under another nullifier");
        assert!(!verify_enrol(&p, SPAN_FORM_SHAPE, &nf, &c0, Fa4::ZERO), "⛔ admitted under another end");
        assert!(!verify_enrol(&p, SPAN_FORM_SHAPE, &nf, &c, Fa4::ONE), "⛔ admitted under another bucket word");
        assert!(!verify_enrol(&p, ADMITTED_SPEND_SHAPE, &nf, &c, Fa4::ZERO), "⛔ admitted at a shape the door does not name");
        let mut bad = p.clone();
        let n = bad.len();
        bad[n / 3] ^= 1;
        assert!(!verify_enrol(&bad, SPAN_FORM_SHAPE, &nf, &c, Fa4::ZERO), "⛔ TAMPER: a flipped byte admitted");
        // the LYING PROVER: a made-up nullifier beside the real leaf, the nullifier row dropped from its own program
        let fake_nf = lanes(4_242_451);
        let fake = vec![(fake_nf, cm, Fa4::ZERO)];
        let fc = prove_span(&fake, c0, &[false], &rs).expect("a made-up nullifier beside a real leaf has a carrier");
        let fcu: UProof = postcard::from_bytes(&fc).expect("decodes");
        let lie = prove_enrol_vals(&EnrolVals { entries: &fake, carrier: &fcu, owner: Owner::Note(&owner), lie: EnrolLie::SkipNf }).expect("CALIBRATION: the lying prover makes its proof (of its own, row-short program)");
        assert!(!verify_enrol(&lie, SPAN_FORM_SHAPE, &fake_nf, &c, Fa4::ZERO), "⛔ LIE PASSED: a lying prover enrolled a made-up nullifier of a real note");
        assert!(prove_enrol(&fake, &fc, &owner).is_none(), "⛔ the honest prover enrolled a made-up nullifier");
    }

    /// ⭐⭐ A-F120 K1d — a test DeFi claim: `(owner, nf, leaf)` by the production rules (`br15_audit::claim_leaf_x`, `P(blind, domain)`).
    fn claim_owner(s: u64, domain: u8) -> (ClaimOwner, Lanes, Lanes) {
        use usdm_decider::br15_audit::{amount_commit, claim_leaf_x, claim_tick, limit_commit_x, LeafExtra};
        use usdm_decider::poseidon2_compress::{lanes_of, Digest};
        let blind: Digest = lanes_of(&[0x0C_1A11, s, 1, 2]);
        let (amount, code, entry, now) = (4_200 + s, 3u64, 17u64, 1_000u64);
        let x = LeafExtra { earn: false, dep: false };
        let tick = claim_tick(5, 7, 2, 0, 1, x);
        let leaf = claim_leaf_x(&amount_commit(amount, &blind), &limit_commit_x(code, &blind, entry, now), 5, 7, 2, 0, 1, x);
        let nf = usdm_decider::whir_rec_block::poseidon_pair(blind, claim_domains()[usize::from(domain)]);
        (ClaimOwner::from_claim(amount, &blind, code, entry, now, &tick, domain), digest_lanes(&nf), digest_lanes(&leaf))
    }

    /// ⭐⭐ A-F120 K1d TAMPER + DOOR — A DEFI CLAIM ENROLS BY ITS OWN OPENING, ONE CLAIM LEAF NAMES AT MOST ITS THREE NULLIFIERS: an
    /// honest claim lays under each of its three domains; a made-up nullifier beside the real claim leaf lays nothing (NEGATIVE
    /// CONTROL: it lays without the nullifier row), and a wrong blind lays nothing (its leaf is another); the claim enrolment proves
    /// and the keeper's CLAIM door admits it under its own statement, while the NOTE door refuses it (one program a kind).
    #[test]
    fn k1d_a_claim_enrols_by_its_own_opening_and_names_at_most_three_nullifiers() {
        let fam = family(SPAN_FORM_SHAPE).expect("the family builds");
        let c0 = lanes(1);
        let lays = |e: &[Entry], carrier: &[u8], ow: &ClaimOwner, lie: EnrolLie| -> bool {
            let c: UProof = postcard::from_bytes(carrier).expect("decodes");
            let v = EnrolVals { entries: e, carrier: &c, owner: Owner::Claim(ow), lie };
            enrol_u_builder(Some(&fam), c.shape, fam.nvars, fam.pub_len, OpenKind::Claim, Some(&v)).map(|(b, _)| b.mismatch.is_none()).unwrap_or(false)
        };
        for domain in 0..3u8 {
            let (owner, nf, leaf) = claim_owner(1, domain);
            let mut rs = spn(0);
            rs[0].leaves[3] = leaf;
            let e = vec![(nf, leaf, Fa4::ZERO)];
            let carrier = prove_span(&e, c0, &[false], &rs).expect("the claim's carrier proves");
            assert!(lays(&e, &carrier, &owner, EnrolLie::None), "CALIBRATION: an honest claim enrolment lays under domain {domain}");
        }
        let (owner, _nf, leaf) = claim_owner(1, 0);
        let mut rs = spn(0);
        rs[0].leaves[3] = leaf;
        let fake = vec![(lanes(4_242_461), leaf, Fa4::ZERO)];
        let fc = prove_span(&fake, c0, &[false], &rs).expect("a made-up nullifier beside a real claim leaf has a carrier");
        assert!(!lays(&fake, &fc, &owner, EnrolLie::None), "⛔ LIE PASSED: one real claim enrolled a made-up nullifier");
        assert!(lays(&fake, &fc, &owner, EnrolLie::SkipNf), "NEGATIVE CONTROL: without the nullifier row the made-up nullifier lays");
        let (wrong, nf_w, _) = claim_owner(2, 0);
        let fw = vec![(nf_w, leaf, Fa4::ZERO)];
        let fwc = prove_span(&fw, c0, &[false], &rs).expect("a carrier of another blind's nullifier beside the leaf");
        assert!(!lays(&fw, &fwc, &wrong, EnrolLie::None), "⛔ LIE PASSED: another blind opened this claim leaf");
        // the door, at its own kind
        let (owner, nf, leaf) = claim_owner(3, 1);
        let mut rs = spn(0);
        rs[0].leaves[3] = leaf;
        let c = step_epoch(&c0, &rs).expect("a whole epoch steps");
        let e = vec![(nf, leaf, Fa4::ZERO)];
        let carrier = prove_span(&e, c0, &[false], &rs).expect("the claim's carrier proves");
        let p = prove_enrol_claim(&e, &carrier, &owner).expect("CALIBRATION: the claim enrolment proves");
        assert!(verify_enrol_claim(&p, SPAN_FORM_SHAPE, &nf, &c, Fa4::ZERO), "CALIBRATION: the keeper's claim door admits it");
        assert!(!verify_enrol_claim(&p, SPAN_FORM_SHAPE, &lanes(9), &c, Fa4::ZERO), "⛔ admitted under another nullifier");
        assert!(!verify_enrol(&p, SPAN_FORM_SHAPE, &nf, &c, Fa4::ZERO), "⛔ the NOTE door admitted a claim's proof");
    }

    /// ⭐⭐ A-F120 K1 HIDES — WHAT A KEEPER HOLDS OF AN ENROLMENT NAMES NO LEAF AND LINKS NOTHING: the door takes no leaf and no carrier
    /// start (its statement is `(nf, c_end, β)`); two enrolments of the SAME note (to two keepers, or again after a restart) are
    /// fresh blindings, so their bytes differ past the length prefix; and no lane of the note's leaf appears in either proof's bytes
    /// as a 4-byte little-endian word. RESIDUAL, stated (the wrapper's, NOT CONFIRMED): that blinded rows make every opened layer
    /// claim simulatable; this pin is the observable part.
    /// cons: none on any cardinal — a test only; two enrolment proves (≈ 2 × the wrapper's 15.6 s at its rate), no state, byte or
    /// observable added to the chain or a node.
    #[test]
    fn k1_two_enrolments_of_one_note_differ_and_carry_no_leaf_lane() {
        let (owner, nf, cm) = enrol_owner(4, 123_456);
        let mut rs = spn(0);
        rs[0].leaves[3] = cm;
        let c0 = lanes(1);
        let e = vec![(nf, cm, Fa4::ZERO)];
        let carrier = prove_span(&e, c0, &[false], &rs).expect("the owner's carrier proves");
        let a = prove_enrol(&e, &carrier, &owner).expect("CALIBRATION: the first enrolment proves");
        let b = prove_enrol(&e, &carrier, &owner).expect("CALIBRATION: the second enrolment proves");
        let (ua, ub) = (spend_from_wire(&a).expect("a decodes"), spend_from_wire(&b).expect("b decodes"));
        let equal = ua.iter().zip(ub).filter(|(x, y)| x == y).count();
        eprintln!("[k1-hides] two enrolments of one note: {} and {} B, {equal} of the shorter's bytes equal at their offset", ua.len(), ub.len());
        assert_ne!(ua, ub, "⛔ two enrolments of one note are the same bytes (no fresh blinding)");
        for (which, p) in [("first", ua), ("second", ub)] {
            for l in &cm {
                let w = l.as_canonical_u32().to_le_bytes();
                assert!(!p.windows(4).any(|x| x == w), "⛔ a lane of the note's leaf appears in the {which} enrolment's bytes");
            }
        }
    }

}


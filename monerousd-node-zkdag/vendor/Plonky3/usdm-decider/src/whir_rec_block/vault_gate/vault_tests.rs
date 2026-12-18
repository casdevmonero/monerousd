// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! The vault's pins (docs/GOODS-AND-SERVICES-LAYER-SPEC-20261109.md §9.1, §12 step 1).
//!
//! TWO-PARTY-REVIEWED: these are the CARRIER's own accept and refuse verdicts — the one prover a wallet calls and the
//! one verifier a node door calls, exercised on hostile rows built against the production verifier. The two-party
//! check (a buyer's wallet and a seller's wallet on two real nodes: the vault opened through one node is spent through
//! the other, and a second spend by the other party is refused by the set) is the vault's real-node check, spec §12
//! step 1, and is not claimed here.

use super::*;
use crate::poseidon2_compress::lanes_of;

const FEE: u64 = PROTOCOL_FEE_ATOMIC;
const W: u64 = 12_720_000_000; // the vault holds $127.20
const T: u64 = 500_000; // a chain hour in 2027
const NO_SECRET: VaultSecret = [0; LOCK_LANES];

struct Parties {
    /// The buyer.
    a: NoteOwner,
    /// The seller.
    b: NoteOwner,
    /// The buyer's handover code: lock 1's secret, the seller takes with it.
    k: VaultSecret,
    /// The seller's refund code: lock 2's secret, the buyer takes with it.
    r: VaultSecret,
    seed: Digest,
}

fn parties() -> Parties {
    Parties {
        a: NoteOwner::from_test_key(lanes_of(&[0xA11CE, 1, 2, 3])),
        b: NoteOwner::from_test_key(lanes_of(&[0xB0B, 4, 5, 6])),
        k: [0x4B, 7, 7, 7],
        r: [0x52, 8, 8, 8],
        seed: lanes_of(&[0x5EED, 3, 1, 4, 1, 5, 9, 2]),
    }
}

/// A purchase vault owned by `owner` (the default party) from hour `T`: the seller takes with `k`, the buyer with `r`.
fn vault(p: &Parties, owner: &NoteOwner) -> VaultNote {
    let o = owner_opening(&owner.spk(), &p.seed);
    VaultNote {
        owner_spk: owner.spk(),
        seed: p.seed,
        t_h: T,
        lock1: vault_lock(&p.b.spk(), &p.k, &o),
        lock2: vault_lock(&p.a.spk(), &p.r, &o),
    }
}

/// A spend of `value_in` held by `owner`: everything but the fee to output 0.
fn witness(owner: NoteOwner, value_in: u64, out0_opening: Digest) -> SpendValidityWitness {
    SpendValidityWitness {
        value_in,
        owner,
        value_out: value_in - FEE,
        fee: FEE,
        lc_blind: lanes_of(&[0xB11D, 6, 6, 6]),
        out0_value: value_in - FEE,
        out0_opening,
        out1_value: 0,
        out1_opening: lanes_of(&[0xC4A, 2, 2, 2]),
    }
}

/// The spend of a vault holding `W` by `party`: the SPENDER's own keys, the vault's seed.
fn vault_spend(p: &Parties, party: &NoteOwner) -> SpendValidityWitness {
    witness(NoteOwner { ask: party.ask, nk: party.nk, seed: p.seed }, W, lanes_of(&[0x0A7, 1, 1, 1]))
}

fn spending(v: VaultNote, branch: VaultBranch, secret: VaultSecret, clock_h: u64) -> NoteSpendExtras {
    NoteSpendExtras::spending_vault(v, branch, secret, clock_h)
}

/// The honest path: the production prover, then the production verifier at `verify_clock`.
fn honest(w: &SpendValidityWitness, x: &NoteSpendExtras, verify_clock: u64) -> Option<(bool, [Digest; 2], Digest, Digest)> {
    let d = test_clue_digest(1);
    let (carrier, cms, nf, lc, tag1) = prove_note_spend_bytes(w, x, d, w.lc_blind, 0)?;
    let ok = verify_note_spend_bytes(&carrier, cms[0], cms[1], nf, lc, d, tag1, FEE, crate::whir_rec_block::fee_commitment(FEE, &w.lc_blind), verify_clock, 0);
    Option::from((ok, cms, nf, tag1))
}

/// The production gate over a laid row's own publics.
fn gate_of(row: &[Fa4], cms: &[DigestF; 2], nf: &DigestF, lc: &DigestF, clock_h: u64, gamma: Ea4) -> SpendValidityGate {
    gate_tagged(row, cms, nf, lc, clock_h, gamma, &row_claim_tag(row))
}

/// The claim tag a row publishes: the prover's own reading (`published_claim_tag`); a row with no vault region (the
/// spend before the vault existed) publishes its claim block's output.
fn row_claim_tag(row: &[Fa4]) -> DigestF {
    if row.len() > spend_validity_row_width() {
        // ⭐⭐ SAT-PRIV: an ordinary payment's t1 is its leg B's tag, a claim's or a vault spend's its claim tag
        crate::whir_rec_block::published_t1(row)
    } else {
        core::array::from_fn(|c| row[SV_CLAIM_BLK + crate::pow_pq_air::PERM_OUT + c])
    }
}

/// The production gate over a laid row's publics, with the claim tag the caller SAYS the spend publishes.
fn gate_tagged(row: &[Fa4], cms: &[DigestF; 2], nf: &DigestF, lc: &DigestF, clock_h: u64, gamma: Ea4, tag1_f: &DigestF) -> SpendValidityGate {
    let ea = |v: &DigestF| -> [Ea4; DIGEST_LANES] { core::array::from_fn(|i| v[i].into()) };
    // ⭐⭐ SC9-FEE-COMMIT: the production note gate welds the row's own fee commitment against the flat fee (gate J)
    let fee_cm = crate::whir_rec_block::row_fee_commitment(row).unwrap_or([Fa4::ZERO; DIGEST_LANES]);
    let mut g = SpendValidityGate {
        leaf_commit: ea(lc),
        gamma,
        out0_cm: ea(&cms[0]),
        out1_cm: ea(&cms[1]),
        nullifier: ea(nf),
        epoch: [Ea4::ZERO; 8], // ⭐ B4: epoch 0's words (the zero digest)
        bond_amount: None,
        fee_amount: None,
        payment: None,
        tag1: None,
        vault: None,
    };
    g.payment = Option::from(crate::whir_rec_block::PaymentClass::new(ea(&fee_cm), FEE));
    g.tag1 = Option::from(ea(tag1_f));
    g.vault = Option::from(clock_const(clock_h));
    g
}

fn carrier_cols(row: &[Fa4]) -> Vec<Vec<Fa4>> {
    (0..row.len()).map(|c| vec![row[c]; LIGHT_CARRIER_ROWS]).collect()
}

/// A HOSTILE row, proven against the production gate and judged by the production verifier. Its publics (the two
/// outputs, the spent tag, the cross-bind, the claim tag) are read from the row, so a refusal is the gate's.
fn forged_verifies(row: Vec<Fa4>, clock_h: u64) -> bool {
    // ⭐⭐ SAT-PRIV: the row's OWN t1 is read by the carrier builder AFTER it lays leg B's tag blocks (an ordinary payment's t1 is
    // `τ_B`, which needs the stated epoch); read here, before them, it was the zero blocks' output — MEASURED (dtest33, 07:28): the
    // honest calibrations of `sc9_…` and `an_ordinary_note_…` were refused for publishing it
    forged_verifies_as(row, clock_h, None)
}

/// [`forged_verifies`] with the claim tag the hostile prover CHOOSES to publish.
fn forged_verifies_publishing(row: Vec<Fa4>, clock_h: u64, tag1_f: DigestF) -> bool {
    forged_verifies_as(row, clock_h, Some(tag1_f))
}

/// The forge path: the row's own t1 (`None`) or the one the hostile prover chooses.
fn forged_verifies_as(row: Vec<Fa4>, clock_h: u64, tag1_f: Option<DigestF>) -> bool {
    // ⛔ FIXTURE-DEFECT (lane o1, 2026-12-02): this path proved the row as laid, with the B4 epoch-tag blocks EMPTY and the private
    // nullifier as the public one, so it verified NO row — not even an honest one: `sc9_the_fee_is_hidden…`'s own calibration
    // "the forge path verifies an honest row" was RED on 4140f84dd (before SAT-PRIV) as after it, and every lie judged here was
    // refused vacuously (a check that cannot pass proves nothing). It now goes through the PRODUCTION carrier builder
    // (`note_spend_carrier_of_row`: lays the B4 tag over the row's private nullifier, publishes the hostile prover's chosen claim
    // tag) at the flat fee F, and the production verifier, so a lie is refused by the gate alone.
    let cell = |at: usize| -> DigestF { core::array::from_fn(|c| row[at + c]) };
    let out_cm = |j: usize| cell(SV_OB + j * SV_OUT_SLOT + 1 + DIGEST_LANES + crate::pow_pq_air::P2_COLS);
    let (cms, nf) = ([out_cm(0), out_cm(1)], cell(SV_NF));
    // ⭐⭐ SAT-PRIV: the published leaf commitment folds both legs (`LC = P(lc_a, lc_b')`, gate J)
    let lc = cell(crate::whir_rec_block::SV_LC_BLK + crate::pow_pq_air::PERM_OUT);
    let d = test_clue_digest(1);
    let Some(fc) = crate::whir_rec_block::row_fee_commitment(&row) else {
        return false;
    };
    let Some((bytes, ocms, tag, lcd, t1)) = crate::whir_rec_block::note_spend_carrier_of_row(row, cms, nf, lc, FEE, 0, clock_h, d, tag1_f.map(|t| to_u64(&t))) else {
        return false;
    };
    verify_note_spend_bytes(&bytes, ocms[0], ocms[1], tag, lcd, d, t1, FEE, to_u64(&fc), clock_h, 0)
}

/// A row laid exactly as `x` says, with NO honest-prover check: what a lying prover lays.
fn lying_row(w: &SpendValidityWitness, x: &NoteSpendExtras) -> Vec<Fa4> {
    note_spend_row_as_said(w, x, w.lc_blind, 0).expect("a row is laid").0
}

fn leaf_of(row: &[Fa4]) -> Digest {
    use p3_field::PrimeField64;
    core::array::from_fn(|c| row[SV_LEAF + c].as_canonical_u64())
}

/// Re-lay the claim block over `(left, key)`, as a prover choosing its own claim would.
fn relay_claim(row: &mut [Fa4], left: &Digest, key: &Digest) {
    row[SV_CLAIM_KEY..SV_CLAIM_KEY + DIGEST_LANES].copy_from_slice(&to_f(key));
    crate::pow_pq_air::lay_perm_row_flat(row, SV_CLAIM_BLK, pose_state(&to_f(left), &to_f(key)));
}

/// Swap another party's keys into the owner block (its `spk` compression re-laid), leaving every other cell.
fn swap_spender(row: &mut [Fa4], party: &NoteOwner) {
    let (ask, nk) = (to_f(&party.ask), to_f(&party.nk));
    row[SV_OWNER + OWN_ASK..SV_OWNER + OWN_ASK + DIGEST_LANES].copy_from_slice(&ask);
    row[SV_OWNER + OWN_NK..SV_OWNER + OWN_NK + DIGEST_LANES].copy_from_slice(&nk);
    crate::pow_pq_air::lay_perm_row_flat(row, SV_OWNER + OWN_SPK_BLK, pose_state(&ask, &nk));
}

#[test]
fn a_payment_verifies_only_under_the_clock_it_was_proven_against() {
    let p = parties();
    let w = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    assert!(honest(&w, &NoteSpendExtras::plain(T), T).expect("proves").0, "an ordinary payment proves and verifies");
    assert!(!honest(&w, &NoteSpendExtras::plain(T), T + 1).expect("proves").0, "⛔ a carrier verified under another clock");
    assert!(!honest(&w, &NoteSpendExtras::plain(T), 0).expect("proves").0, "⛔ a carrier verified under clock 0");
    // the old entry points are this same carrier at clock 0
    let d = test_clue_digest(1);
    let (carrier, cms, nf, lc, tag1) = prove_spend_validity_carrier_claiming_bytes(&w, d, w.lc_blind, 0).expect("proves");
    assert!(verify_spend_validity_carrier_bytes(&carrier, cms[0], cms[1], nf, lc, d, tag1, FEE, crate::whir_rec_block::fee_commitment(FEE, &w.lc_blind), 0));
    assert!(!verify_note_spend_bytes(&carrier, cms[0], cms[1], nf, lc, d, tag1, FEE, crate::whir_rec_block::fee_commitment(FEE, &w.lc_blind), T, 0));
    // a clock past the range an hour count holds has no carrier
    assert!(prove_note_spend_bytes(&w, &NoteSpendExtras::plain(1 << HOUR_BITS), d, w.lc_blind, 0).is_none());
    // a payment's publics are what they were before the vault existed: same commitments, same spent tag, same claim
    let (_, plain_cms, plain_nf, _) = spend_validity_row(&w).expect("the plain row lays");
    // ⭐ B4: the published spent tag is the note's epoch tag under its seed's key word (the row's nf is the private seed of it)
    let published_nf = crate::whir_rec_block::epoch_tag_keyed(&to_u64(&plain_nf), 0, &w.owner.seed);
    assert_eq!((to_u64(&plain_cms[0]), to_u64(&plain_cms[1]), published_nf), (cms[0], cms[1], nf));
    assert_eq!(cms[0], asset_note_cm(w.out0_value, USDM_ASSET_TAG, w.out0_opening));
    // ⭐⭐ SAT-PRIV: an ordinary payment's t1 is its leg B's tag
    assert_eq!(tag1, crate::whir_rec_block::payment_t1(&w, None, 0));
}

/// ⭐ B4 — the tag a spend of vault `v` holding `amount` PUBLISHES at epoch 0: the vault's one nullifier's epoch tag under its seed's
/// key word (what the spend carrier states; [`VaultNote::spent_tag`] is that nullifier, the private seed of the tag).
fn published_vault_tag(v: &VaultNote, amount: u64) -> Digest {
    crate::whir_rec_block::epoch_tag_keyed(&v.spent_tag(amount), 0, &v.seed)
}

#[test]
fn a_vault_is_made_by_one_spend_and_taken_by_either_lock_or_the_clock_under_one_spent_tag() {
    let p = parties();
    let v = vault(&p, &p.a); // the buyer is the default party: an undelivered purchase comes back at T
    // the buyer's ordinary note pays W into the vault: output 0 carries the vault's lanes and opening
    let make = witness(p.a, W + FEE, v.opening());
    let (ok, cms, ..) = honest(&make, &NoteSpendExtras::opening_vault(&v, T - 5), T - 5).expect("proves");
    assert!(ok, "the spend that creates a vault verifies");
    let vault_cm = v.note_cm(W);
    assert_eq!(cms[0], vault_cm, "the published output IS the vault note");
    assert_ne!(cms[0], asset_note_cm(W, USDM_ASSET_TAG, v.opening()), "and is not an ordinary note of its owner");

    // lock 1: the seller, with the buyer's code, before T
    let rel = spending(v, VaultBranch::Lock1, p.k, T - 1);
    assert_eq!(note_spend_input_leaf(&vault_spend(&p, &p.b), &rel), Option::from(vault_cm), "the spend opens exactly the note that was made");
    let (ok, _, nf_release, tag_release) = honest(&vault_spend(&p, &p.b), &rel, T - 1).expect("proves");
    assert!(ok, "the seller's release verifies");
    assert_eq!(nf_release, published_vault_tag(&v, W), "the spent tag is the one both parties compute beforehand");
    // ⭐ V3 piece 1b / U1g': lane 0 of EVERY claim is the spent note's key word (the vault seed's), so the lock is lanes 1.. of it
    assert_eq!(tag_release[1..LOCK_LANES], v.lock1[1..], "the claim tag the release publishes IS lock 1");
    assert_eq!(tag_release[0], crate::whir_rec_block::seed_key_word(&v.seed), "and its lane 0 is the vault's key word");
    // lock 2: the buyer, with the seller's code
    let (ok, _, nf_refund, tag_refund) = honest(&vault_spend(&p, &p.a), &spending(v, VaultBranch::Lock2, p.r, T - 1), T - 1).expect("proves");
    assert!(ok, "the buyer's refund verifies");
    assert_eq!(tag_refund[1..LOCK_LANES], v.lock2[1..]);
    // clock: the owner (the buyer here), at T
    let (ok, _, nf_clock, _) = honest(&vault_spend(&p, &p.a), &spending(v, VaultBranch::Clock, NO_SECRET, T), T).expect("proves");
    assert!(ok, "the owner takes the vault at T");
    assert_eq!(nf_release, nf_refund, "⛔ the two locks must lay ONE spent tag, or both spends would land");
    assert_eq!(nf_release, nf_clock, "⛔ the clock branch must lay the same spent tag");
    // the same purchase with the SELLER as default party: a return window that ran out, a subscription period begun
    let vb = vault(&p, &p.b);
    let (ok, ..) = honest(&vault_spend(&p, &p.b), &spending(vb, VaultBranch::Clock, NO_SECRET, T + 9), T + 9).expect("proves");
    assert!(ok, "the seller takes a vault it owns, after T");
    assert_ne!(vb.note_cm(W), vault_cm, "the default party is part of what the vault commits to");
    assert_ne!(VaultNote { t_h: T + 1, ..v }.note_cm(W), vault_cm, "and so is its time");
    assert_ne!(VaultNote { lock1: NO_LOCK, ..v }.note_cm(W), vault_cm, "and each lock");
    assert_ne!(VaultNote { lock2: NO_LOCK, ..v }.note_cm(W), vault_cm);
    assert_ne!(v.note_cm(W + 1), vault_cm, "and its amount");
}

#[test]
fn the_honest_prover_refuses_what_the_gate_refuses() {
    let p = parties();
    let v = vault(&p, &p.a);
    let d = test_clue_digest(1);
    let no = |w: SpendValidityWitness, x: NoteSpendExtras| prove_note_spend_bytes(&w, &x, d, w.lc_blind, 0).is_none();
    assert!(no(vault_spend(&p, &p.a), spending(v, VaultBranch::Clock, NO_SECRET, T - 1)), "the clock branch before T");
    assert!(no(vault_spend(&p, &p.b), spending(v, VaultBranch::Clock, NO_SECRET, T)), "the clock branch by the party that is not the owner");
    assert!(no(vault_spend(&p, &p.a), spending(v, VaultBranch::Lock1, p.k, T)), "lock 1 by the buyer, who knows its secret");
    assert!(no(vault_spend(&p, &p.b), spending(v, VaultBranch::Lock2, p.r, T)), "lock 2 by the seller, who knows its secret");
    assert!(no(vault_spend(&p, &p.b), spending(v, VaultBranch::Lock1, p.r, T)), "lock 1 with the wrong secret");
    assert!(no(vault_spend(&p, &p.b), spending(VaultNote { lock1: NO_LOCK, ..v }, VaultBranch::Lock1, p.k, T)), "a lock that is not set");
    // an output named a vault must carry that vault's opening
    let make = witness(p.a, W + FEE, lanes_of(&[3, 3, 3, 3]));
    assert!(no(make, NoteSpendExtras::opening_vault(&v, T)));
}

/// Every lie is laid as a row — the honest row of the vault itself with one thing false — and proven against the
/// production gate; the production verifier must refuse it.
#[test]
fn every_lie_about_a_vault_is_refused_by_the_gate() {
    let p = parties();
    let v = vault(&p, &p.a);
    let vault_cm = v.note_cm(W);
    let at = T + 1;
    let base = spend_validity_row_width();
    let in_inner = SV_TAIL + SV_TAIL_IN_BLK;
    let release = spending(v, VaultBranch::Lock1, p.k, at);
    // the calibration: the same machinery accepts the truth, so a refusal below is the gate's
    let row = lying_row(&vault_spend(&p, &p.b), &release);
    assert_eq!(leaf_of(&row), vault_cm, "the release row lays the vault note itself");
    assert!(forged_verifies(row, at), "the honest release row verifies through the hostile-row path");

    let tampered = |name: &str, party: &NoteOwner, x: &NoteSpendExtras, clock_h: u64, edit: &dyn Fn(&mut Vec<Fa4>)| {
        let mut row = lying_row(&vault_spend(&p, party), x);
        assert_eq!(leaf_of(&row), vault_cm, "{name}: the lie is told about the vault itself");
        edit(&mut row);
        assert!(!forged_verifies(row, clock_h), "⛔ {name}: verified");
    };
    let o = v.opening();
    // THE BUYER KNOWS THE HANDOVER CODE. It swaps its own keys into the seller's release row …
    tampered("lock 1 taken by the buyer, the claim still naming the seller", &p.b, &release, at, &|row| swap_spender(row, &p.a));
    // … or lays the claim under its own key, which is then not the lock
    tampered("lock 1 taken by the buyer under its own claim", &p.b, &release, at, &|row| {
        swap_spender(row, &p.a);
        relay_claim(row, &lock_claim_left(&p.a.spk(), false), &lock_claim_key(&p.k, &o));
    });
    tampered("lock 1 with a secret that is not its own", &p.b, &release, at, &|row| {
        relay_claim(row, &lock_claim_left(&p.b.spk(), false), &lock_claim_key(&p.r, &o));
    });
    tampered("lock 1 under an ordinary claim", &p.b, &release, at, &|row| {
        relay_claim(row, &lanes_of(&[crate::slot_ledger::SLOT_CLAIM_DOMAIN]), &lock_claim_key(&p.k, &o));
    });
    tampered("lock 1's claim read as lock 2", &p.b, &release, at, &|row| {
        row[base + VB_SEL] = Fa4::ZERO;
        row[base + VB_SEL + 1] = Fa4::ONE;
    });
    tampered("two branches at once", &p.b, &release, at, &|row| row[base + VB_SEL + 2] = Fa4::ONE);
    tampered("a branch bit that is not a bit", &p.b, &release, at, &|row| row[base + VB_SEL] = Fa4::TWO);
    tampered("no branch over a vault note", &p.b, &release, at, &|row| row[base + VB_SEL] = Fa4::ZERO);
    // THE SELLER TAKES THE BUYER'S CLOCK BRANCH: the owner's clock row with the seller's keys swapped in
    let clock = spending(v, VaultBranch::Clock, NO_SECRET, at);
    tampered("the clock branch by the party that is not the owner", &p.a, &clock, at, &|row| swap_spender(row, &p.b));
    // … or lays the clock bit over its own lock row (whose opening is not its own)
    tampered("the clock bit over a lock row", &p.b, &release, at, &|row| {
        row[base + VB_SEL] = Fa4::ZERO;
        row[base + VB_SEL + 2] = Fa4::ONE;
        for k in 0..HOUR_BITS {
            row[base + VB_CLOCK + LE_A_BITS + k] = Fa4::from_u64((T >> k) & 1);
            row[base + VB_CLOCK + LE_SLACK_BITS + k] = Fa4::from_u64(((at - T) >> k) & 1);
        }
    });
    // THE OWNER TAKES ITS VAULT BEFORE ITS TIME: the clock row laid at T, judged an hour early …
    let at_t = spending(v, VaultBranch::Clock, NO_SECRET, T);
    assert!(forged_verifies(lying_row(&vault_spend(&p, &p.a), &at_t), T), "CALIBRATION: the clock row verifies at T");
    assert!(!forged_verifies(lying_row(&vault_spend(&p, &p.a), &at_t), T - 1), "⛔ the clock branch verified before the vault's time");
    // … with the compare re-laid for the earlier clock (T − 1 − T has no 22-bit slack; every slack bit set is as near as cells come) …
    tampered("a wrapped compare", &p.a, &at_t, T - 1, &|row| {
        for k in 0..HOUR_BITS {
            row[base + VB_CLOCK + LE_SLACK_BITS + k] = Fa4::ONE;
        }
    });
    // … with an earlier time laid in the compare than the note holds …
    tampered("an earlier time than the vault's", &p.a, &at_t, T - 1, &|row| {
        for k in 0..HOUR_BITS {
            row[base + VB_CLOCK + LE_A_BITS + k] = Fa4::from_u64(((T - 1) >> k) & 1);
            row[base + VB_CLOCK + LE_SLACK_BITS + k] = Fa4::ZERO;
        }
    });
    // … or through the PLAIN branch, as the ordinary note of its owner it otherwise is
    tampered("the owner on the plain branch", &p.a, &at_t, T, &|row| row[base + VB_SEL + 2] = Fa4::ZERO);
    tampered("the owner on the plain branch with the kind lane cleared", &p.a, &at_t, T, &|row| {
        row[base + VB_SEL + 2] = Fa4::ZERO;
        row[in_inner + NOTE_KIND_LANE] = Fa4::ZERO;
    });

    // ONE SECRET, TWO VAULTS: a second vault carries the FIRST vault's lock 1. The seller's claim for it is the first
    // vault's (its key holds the first vault's opening lanes), so it is not this vault's key.
    let p2 = Parties { seed: lanes_of(&[0x5EED, 9, 9, 9]), ..parties() };
    let v2 = VaultNote { lock1: v.lock1, ..vault(&p2, &p2.a) };
    let mut row = lying_row(&vault_spend(&p2, &p2.b), &spending(v2, VaultBranch::Lock1, p.k, at));
    assert_eq!(leaf_of(&row), v2.note_cm(W));
    relay_claim(&mut row, &lock_claim_left(&p.b.spk(), false), &lock_claim_key(&p.k, &o));
    assert!(!forged_verifies(row, at), "⛔ a lock opened by the claim of another vault");
}

#[test]
fn an_ordinary_note_has_no_lock_and_no_clock_branch_and_its_spent_tag_is_its_owners() {
    let p = parties();
    let base = spend_validity_row_width();
    let pay = witness(p.a, W, lanes_of(&[2, 2, 2, 2]));
    let plain = lying_row(&pay, &NoteSpendExtras::plain(T));
    assert!(forged_verifies(plain.clone(), T), "CALIBRATION: the plain row verifies through the hostile-row path");
    // a vault branch laid over an ordinary note: its kind and lock lanes are zero, so no branch fits it
    for bit in 0..VaultBranch::ALL.len() {
        let mut row = plain.clone();
        row[base + VB_SEL + bit] = Fa4::ONE;
        assert!(!forged_verifies(row, T), "⛔ vault branch {bit} opened an ordinary note");
    }
    // a payment's spent tag is keyed by its owner's `nk`; a vault's by its opening. Keying a payment by its opening —
    // what its SENDER, who knows the opening, could compute — is refused.
    let o: DigestF = core::array::from_fn(|c| plain[SV_SK + c]);
    let leaf: DigestF = core::array::from_fn(|c| plain[SV_LEAF + c]);
    let mut forged = plain.clone();
    let sender_nf = fill_pose_round(&mut forged, &o, &leaf, SV_NFH_BLK, SV_NF);
    // the cross-bind re-laid over the forged tag, so the ONLY false cell set is the tag's key
    let inner = fill_pose_round(&mut forged, &leaf, &sender_nf, SV_CB, SV_CB2);
    let blind: DigestF = core::array::from_fn(|c| forged[SV_BLIND + c]);
    crate::pow_pq_air::lay_perm_row_flat(&mut forged, SV_CB2, pose_state(&inner, &blind));
    assert!(!forged_verifies(forged, T), "⛔ a payment's spent tag was keyed by its opening");
    // an input with a lock lane set but no branch: not an ordinary note, and the plain branch refuses it
    for at in [SV_TAIL + SV_TAIL_IN_BLK + SC_LIMBS, SV_NOH_BLK + SC_LIMBS] {
        let mut row = plain.clone();
        row[at] = Fa4::ONE;
        assert!(!forged_verifies(row, T), "⛔ the plain branch opened a note with a lock lane set");
    }
}

/// ⭐⭐ NW1-KIND (docs/NATIVE-ASSETS-CEX-OBSOLETE-DEEP-AUDIT-20261128.md, last section) — A BRIDGE COIN'S ORDER LEAF IS NO PAYMENT.
/// The leaf is its owner's note with the kind lane [`ORDER_KIND`] and no lock: exactly a "vault" whose hour is the first count past
/// the clock's range. The honest prover lays no branch of it at any clock the chain can hold, and every row a lying prover lays over
/// it (the clock branch, either lock branch, the plain branch, the plain branch with the kind lane cleared) is refused by the
/// production gate and verifier. CALIBRATION: the same machinery verifies a well-formed vault's clock row and the leaf owner's
/// ordinary note. RED when [`ORDER_KIND`] is moved into the clock's range (`VAULT_KIND_BASE + 5`): the honest prover then opens it
/// by the clock at hour 5 and the first assertion fails.
#[test]
fn nw1_kind_an_order_leaf_is_opened_by_no_branch_of_the_payment_row() {
    let p = parties();
    let base = spend_validity_row_width();
    let in_inner = SV_TAIL + SV_TAIL_IN_BLK;
    let leaf = VaultNote { lock1: NO_LOCK, lock2: NO_LOCK, t_h: ORDER_KIND - VAULT_KIND_BASE, ..vault(&p, &p.a) };
    assert_eq!(leaf.ext().kind, ORDER_KIND, "the leaf's kind lane is ORDER_KIND");
    // CALIBRATION: the hostile-row path verifies a true clock row and a true payment of the same owner
    let v = vault(&p, &p.a);
    assert!(forged_verifies(lying_row(&vault_spend(&p, &p.a), &spending(v, VaultBranch::Clock, NO_SECRET, T)), T), "CALIBRATION: a vault's clock row verifies at T");
    assert!(forged_verifies(lying_row(&witness(p.a, W, lanes_of(&[2, 2, 2, 2])), &NoteSpendExtras::plain(T)), T), "CALIBRATION: a payment verifies");
    // (1) THE HONEST PROVER lays no branch of the leaf, at the first hour and at the last hour a clock holds
    let d = test_clue_digest(1);
    for at in [5, VAULT_KIND_BASE - 1] {
        for (branch, party, secret) in [(VaultBranch::Clock, &p.a, NO_SECRET), (VaultBranch::Lock1, &p.b, p.k), (VaultBranch::Lock2, &p.a, p.r)] {
            let w = vault_spend(&p, party);
            assert!(prove_note_spend_bytes(&w, &spending(leaf, branch, secret, at), d, w.lc_blind, 0).is_none(), "⛔ NW1-KIND: the honest prover opened an order leaf by {branch:?} at hour {at}");
        }
    }
    // (2) A LYING PROVER: the lock-1 row laid over the leaf (its claim tag is not the leaf's zero lock) …
    let at = T;
    let lock_row = lying_row(&vault_spend(&p, &p.b), &spending(leaf, VaultBranch::Lock1, p.k, at));
    assert_eq!(leaf_of(&lock_row), leaf.note_cm(W), "the lie is told about the order leaf itself");
    assert!(!forged_verifies(lock_row.clone(), at), "⛔ NW1-KIND: lock 1 opened an order leaf whose lock is zero");
    let lock2_row = lying_row(&vault_spend(&p, &p.a), &spending(leaf, VaultBranch::Lock2, p.r, at));
    assert!(!forged_verifies(lock2_row, at), "⛔ NW1-KIND: lock 2 opened an order leaf whose lock is zero");
    // … re-read as the clock branch, its compare as near as 22 bits come to the leaf's count (2^22: every bit set is 2^22 − 1) …
    let mut clock_row = lock_row.clone();
    clock_row[base + VB_SEL] = Fa4::ZERO;
    clock_row[base + VB_SEL + 2] = Fa4::ONE;
    for k in 0..HOUR_BITS {
        clock_row[base + VB_CLOCK + LE_A_BITS + k] = Fa4::ONE;
        clock_row[base + VB_CLOCK + LE_SLACK_BITS + k] = Fa4::ZERO;
    }
    assert!(!forged_verifies(clock_row, at), "⛔ NW1-KIND: the clock branch opened an order leaf");
    // … re-read as the PLAIN branch (no branch bit), with the kind lane as the note holds it and cleared
    let mut plain_row = lock_row.clone();
    plain_row[base + VB_SEL] = Fa4::ZERO;
    assert!(!forged_verifies(plain_row.clone(), at), "⛔ NW1-KIND: the plain branch opened an order leaf");
    plain_row[in_inner + NOTE_KIND_LANE] = Fa4::ZERO;
    assert!(!forged_verifies(plain_row, at), "⛔ NW1-KIND: the plain branch opened an order leaf with its kind lane cleared");
}

/// A seller's content key: four lanes, one of them the field's largest, so the lane sum wraps.
const CONTENT_KEY: VaultSecret = [0x00C0_FFEE, 0x7F00_0000, 3, 0x1234_5678];
/// The listing's salt.
const SALT: ListingSalt = [0x5A17, 11, 12, 13];

/// A DOWNLOAD's vault: the buyer's from `T` (an undelivered download comes back by the clock), both lock slots the
/// SELLER'S eight-lane delivery lock over its own content key. The lock is the listing's: the same for every buyer.
fn download_vault(p: &Parties, key: &VaultSecret) -> VaultNote {
    let [lock1, lock2] = delivery_locks(&p.b.spk(), key, &SALT);
    VaultNote { lock1, lock2, ..vault(p, &p.a) }
}

fn d_of() -> Digest {
    test_clue_digest(1)
}

#[test]
fn a_delivery_claim_pays_the_seller_and_hands_the_buyer_the_key_in_the_same_spend() {
    let p = parties();
    let v = download_vault(&p, &CONTENT_KEY);
    let at = T - 1;
    let w = vault_spend(&p, &p.b);
    let (ok, _, nf, tag) = honest(&w, &NoteSpendExtras::delivering(v, CONTENT_KEY, SALT, at), at).expect("proves");
    assert!(ok, "the seller's delivery claim verifies");
    assert_eq!(nf, published_vault_tag(&v, W), "under the vault's one spent tag: the buyer finds this spend by it");
    assert_eq!(tag, delivery_claim_tag(&v, &CONTENT_KEY), "the published tag is the one the seller's wallet states beforehand");
    // THE BUYER, holding the vault, reads the key out of the published tag and checks it against the lock it funded
    let got = delivered_secret(&tag, &v).expect("the tag is this vault's claim");
    assert_eq!(got, CONTENT_KEY, "the buyer has the key the moment the seller is paid");
    assert_eq!(delivery_locks(&p.b.spk(), &got, &SALT), [v.lock1, v.lock2], "and it IS the key of the lock the buyer funded");
    // the lock is the listing's whole claim hash, the same for every buyer; the published tag carries none of it
    let hash = delivery_claim_hash(&p.b.spk(), &CONTENT_KEY, &SALT);
    assert_eq!((&hash[..LOCK_LANES], &hash[LOCK_LANES..]), (&v.lock1[..], &v.lock2[..]));
    assert!((0..DIGEST_LANES).all(|c| tag[c] != hash[c]), "nothing on the chain names the listing");
    // ANOTHER BUYER of the same listing: another vault, the same lock, the same key, another tag
    let p2 = Parties { seed: lanes_of(&[0x5EED, 9, 9, 9]), a: NoteOwner::from_test_key(lanes_of(&[0xCA401, 7, 7, 7])), ..parties() };
    let v2 = download_vault(&p2, &CONTENT_KEY);
    assert_eq!([v2.lock1, v2.lock2], [v.lock1, v.lock2], "one listing, one lock");
    let (ok, _, nf2, tag2) = honest(&vault_spend(&p2, &p2.b), &NoteSpendExtras::delivering(v2, CONTENT_KEY, SALT, at), at).expect("proves");
    assert!(ok && nf2 != nf);
    // ⭐ V3 piece 1b / U1g': lane 0 is each vault seed's key word (the shard), not the listing's: the claim lanes share nothing
    assert!((1..DIGEST_LANES).all(|c| tag2[c] != tag[c]), "two sales of one listing share no claim lane of their tags");
    assert_eq!((tag[0], tag2[0]), (crate::whir_rec_block::seed_key_word(&v.seed), crate::whir_rec_block::seed_key_word(&v2.seed)), "lane 0 is each vault's own key word");
    assert_eq!(delivered_secret(&tag2, &v2), Some(CONTENT_KEY));
    // the first buyer, who knows the key and the lock, does not recognise the second sale's tag as a claim of its own
    // vault, and reading it as one gives no key
    assert!(delivered_secret(&tag2, &v).is_none());
    assert!(delivered_secret(&tag, &v2).is_none());
    // the honest prover lays neither wrong reading: a delivery lock is not opened by an ordinary claim, an ordinary
    // lock is not opened by a delivery claim, and a delivery claim names its listing's own salt
    let d = d_of();
    assert!(prove_note_spend_bytes(&w, &spending(v, VaultBranch::Lock1, CONTENT_KEY, at), d, w.lc_blind, 0).is_none(), "⛔ a delivery lock was opened without publishing its key");
    let plain_lock = vault(&p, &p.a);
    assert!(prove_note_spend_bytes(&w, &NoteSpendExtras::delivering(plain_lock, p.k, SALT, at), d, w.lc_blind, 0).is_none(), "⛔ an ordinary lock was opened as a delivery");
    assert!(prove_note_spend_bytes(&w, &NoteSpendExtras::delivering(v, CONTENT_KEY, [1, 2, 3, 4], at), d, w.lc_blind, 0).is_none(), "⛔ a delivery claim under another listing's salt");
    // the buyer's way back is the clock, under the same spent tag (so one of the two lands); no code opens lock 2
    let (ok, _, nf_clock, _) = honest(&vault_spend(&p, &p.a), &spending(v, VaultBranch::Clock, NO_SECRET, T), T).expect("proves");
    assert!(ok && nf_clock == nf, "an undelivered download comes back at T under the vault's one spent tag");
    assert!(prove_note_spend_bytes(&vault_spend(&p, &p.a), &spending(v, VaultBranch::Lock2, p.r, at), d, w.lc_blind, 0).is_none(), "a delivery vault has no refund-code branch");
}

/// THE SELLER MUST NOT BE PAID WITHOUT HANDING OVER THE KEY. Each lie is the honest delivery row with one thing
/// false, proven against the production gate and judged by the production verifier.
#[test]
fn a_seller_cannot_take_a_delivery_vault_without_publishing_its_key() {
    let p = parties();
    let v = download_vault(&p, &CONTENT_KEY);
    let (o, at) = (v.opening(), T - 1);
    let in_inner = SV_TAIL + SV_TAIL_IN_BLK;
    let w = vault_spend(&p, &p.b);
    let x = NoteSpendExtras::delivering(v, CONTENT_KEY, SALT, at);
    let honest_row = lying_row(&w, &x);
    assert_eq!(leaf_of(&honest_row), v.note_cm(W), "the row lays the download's vault");
    let honest_tag = row_claim_tag(&honest_row);
    assert_eq!(to_u64(&honest_tag), delivery_claim_tag(&v, &CONTENT_KEY));
    assert!(forged_verifies(honest_row.clone(), at), "CALIBRATION: the honest delivery row verifies through the hostile-row path");
    let (left, key) = delivery_claim_inputs(&p.b.spk(), &CONTENT_KEY, &SALT);

    // 1. the seller publishes the claim's HASH (what an ordinary lock publishes) and keeps the key
    let hash: DigestF = core::array::from_fn(|c| honest_row[SV_CLAIM_BLK + crate::pow_pq_air::PERM_OUT + c]);
    assert!(!forged_verifies_publishing(honest_row.clone(), at, hash), "⛔ a delivery vault was taken with the key withheld");
    // 2. … or a tag differing in any one lane (a wrong key, or upper lanes that are not the vault's inner hash)
    for lane in 0..DIGEST_LANES {
        let mut t = honest_tag;
        t[lane] += Fa4::ONE;
        assert!(!forged_verifies_publishing(honest_row.clone(), at, t), "⛔ lane {lane} of the published tag is not welded");
    }
    // 3. the slot cell cleared (the tag then reads as the hash) with the claim block left as laid
    let mut row = honest_row.clone();
    row[SV_CLAIM_D] = Fa4::ZERO;
    assert!(!forged_verifies(row.clone(), at), "⛔ the slot cell is not welded to the claim's input");
    assert!(!forged_verifies_publishing(row, at, hash), "⛔ the slot cell is not welded to the claim's input");
    // 4. the claim re-laid as an ORDINARY lock claim over the same key (slot lane 0): its hash is not the delivery
    // lock, whichever upper key lanes it carries (the salt, or the vault's opening as an ordinary claim must)
    for upper in [key, lock_claim_key(&CONTENT_KEY, &o)] {
        let mut row = honest_row.clone();
        row[SV_CLAIM_D] = Fa4::ZERO;
        relay_claim(&mut row, &lock_claim_left(&p.b.spk(), false), &upper);
        assert!(!forged_verifies(row, at), "⛔ a delivery lock was opened by an ordinary claim");
    }
    // 5. the key cells changed after the block was laid (publishing a pad of the seller's choosing)
    for c in 0..DIGEST_LANES {
        let mut row = honest_row.clone();
        row[SV_CLAIM_KEY + c] += Fa4::ONE;
        assert!(!forged_verifies(row, at), "⛔ key cell {c} is not welded to the claim's input");
    }
    // 5b. the opening cells the pad reads, and the inner hash cells the upper lanes read, are the spent note's own
    for (name, cell) in [("opening", SV_SK), ("inner hash", in_inner + crate::pow_pq_air::PERM_OUT + LOCK_LANES)] {
        let mut row = honest_row.clone();
        row[cell] += Fa4::ONE;
        assert!(!forged_verifies(row, at), "⛔ the {name} cell the published tag reads is free");
    }
    // 6. a delivery claim under a key that is not the lock's, or under another salt
    let mut row = honest_row.clone();
    relay_claim(&mut row, &left, &delivery_claim_inputs(&p.b.spk(), &p.k, &SALT).1);
    assert!(!forged_verifies(row, at), "⛔ a delivery lock was opened with a key that is not its own");
    let mut row = honest_row.clone();
    relay_claim(&mut row, &left, &delivery_claim_inputs(&p.b.spk(), &CONTENT_KEY, &[1, 2, 3, 4]).1);
    assert!(!forged_verifies(row, at), "⛔ a delivery lock was opened under another salt");
    // 7. the buyer, who funded the vault, lays the seller's delivery row under its own keys
    let mut row = honest_row.clone();
    swap_spender(&mut row, &p.a);
    assert!(!forged_verifies(row, at), "⛔ a delivery lock was taken by a party it does not name");
    // 8. AN ORDINARY LOCK IS NOT A DELIVERY: the handover lock of a purchase, claimed with the slot cell set
    let plain = vault(&p, &p.a);
    let mut row = lying_row(&w, &spending(plain, VaultBranch::Lock1, p.k, at));
    assert!(forged_verifies(row.clone(), at), "CALIBRATION: the ordinary release verifies");
    row[SV_CLAIM_D] = Fa4::ONE;
    assert!(!forged_verifies(row.clone(), at), "⛔ an ordinary lock was claimed with the slot cell set");
    relay_claim(&mut row, &lock_claim_left(&p.b.spk(), true), &lock_claim_key(&p.k, &plain.opening()));
    assert!(!forged_verifies(row, at), "⛔ an ordinary lock was opened by a delivery claim");
    // 8a. AN ORDINARY CLAIM STILL NAMES ITS VAULT: its upper key lanes are the vault's opening, never free
    let mut row = lying_row(&w, &spending(plain, VaultBranch::Lock1, p.k, at));
    row[SV_CLAIM_KEY + LOCK_LANES] += Fa4::ONE;
    assert!(!forged_verifies(row, at), "⛔ an ordinary lock claim's upper key lanes are free");
    // 8b. TWO KEYS UNDER ONE LOCK (why the lock is eight lanes). A vault whose lock 1 is the delivery lock's first four
    // lanes but whose lock 2 is something else (here an ordinary refund lock) is not a delivery vault: its claim's
    // upper lanes are not its lock 2, so a seller cannot be paid through a four-lane half of the lock.
    let half = VaultNote { lock2: plain.lock2, ..v };
    let said = NoteSpendExtras::delivering(half, CONTENT_KEY, SALT, at);
    assert!(prove_note_spend_bytes(&w, &said, d_of(), w.lc_blind, 0).is_none(), "the honest prover lays no half lock");
    let row = lying_row(&w, &said);
    assert_eq!(leaf_of(&row), half.note_cm(W), "the lie is told about the half-locked vault itself");
    assert!(!forged_verifies(row, at), "⛔ a delivery claim opened a lock of four lanes");
    // 8c. the slot cell is a bit on the lock 1 branch, and 0 on the lock 2 branch
    let mut row = honest_row.clone();
    row[SV_CLAIM_D] = Fa4::TWO;
    assert!(!forged_verifies(row, at), "⛔ a slot cell that is not a bit");
    let refund = lying_row(&vault_spend(&p, &p.a), &spending(plain, VaultBranch::Lock2, p.r, at));
    assert!(forged_verifies(refund.clone(), at), "CALIBRATION: the ordinary refund verifies");
    let mut row = refund;
    row[SV_CLAIM_D] = Fa4::ONE;
    relay_claim(&mut row, &lock_claim_left(&p.a.spk(), true), &lock_claim_key(&p.r, &plain.opening()));
    assert!(!forged_verifies(row, at), "⛔ a delivery claim through lock 2");
    // 9. A PAYMENT'S CLAIM IS UNTOUCHED BY THE SLOT CELL: an ordinary spend claiming device slot 1 publishes its hash
    // (⭐ V3 piece 1b: the claim spends a note sealed in its own bucket, and publishes its hash in that bucket)
    let pay = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    let pay = SpendValidityWitness { owner: owner_with_key_word(pay.owner, device_claim_key_word(lanes_of(&[9, 9, 9, 9]), 1)), ..pay };
    let d = d_of();
    let (carrier, cms, nf, lc, tag1) = prove_note_spend_bytes(&pay, &NoteSpendExtras::plain(at), d, lanes_of(&[9, 9, 9, 9]), 1).expect("proves");
    assert!(verify_note_spend_bytes(&carrier, cms[0], cms[1], nf, lc, d, tag1, FEE, crate::whir_rec_block::fee_commitment(FEE, &w.lc_blind), at, 0));
    let mut hash = poseidon_pair(lanes_of(&[crate::slot_ledger::SLOT_CLAIM_DOMAIN, 1]), lanes_of(&[9, 9, 9, 9]));
    hash[0] = crate::whir_rec_block::key_word_of(hash[0]); // ⭐ U1: its own key word
    assert_eq!(tag1, hash, "a slot claim's tag is its hash in its own bucket, as before the delivery lock existed");
    assert_eq!(tag1, device_claim_tag(lanes_of(&[9, 9, 9, 9]), 1), "one spelling with the native");
}

/// ⭐ B4 (A-F196's unported pins): the honest row laid AS THE PROVER LAYS IT — leg A's and leg B's epoch tags for epoch 0 included
/// (`lay_note_tags`, the prover's own spelling) — with its PUBLISHED tag in the nullifier's place. A row judged without its tag
/// blocks is no row the prover makes (its tag welds refuse it), so the censuses judged rows that never exist.
fn honest_tagged_row(w: &SpendValidityWitness, x: &NoteSpendExtras) -> Option<(Vec<Fa4>, [DigestF; 2], DigestF, DigestF)> {
    let (mut row, cms, nf, lc) = note_spend_row(w, x, w.lc_blind, 0)?;
    let tag = crate::whir_rec_block::lay_note_tags(&mut row, &nf, 0);
    Some((row, cms, tag, lc))
}

fn census_cases(p: &Parties) -> Vec<(&'static str, SpendValidityWitness, NoteSpendExtras)> {
    let (v, vb) = (vault(p, &p.a), vault(p, &p.b));
    let pay = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    let mut make = witness(p.a, W + FEE, v.opening());
    make.out1_opening = vb.opening();
    let mut both = NoteSpendExtras::opening_vault(&v, T);
    both.out_vaults[1] = Option::from(vb);
    // ⭐⭐ SAT-PRIV: the payment class's other branch — a payment in another asset paying from its stamp (leg A pays nothing) — so
    // every law of the two-leg payment is judged on a row it governs (A-F200: there is no zero spend)
    let sat_pay = SpendValidityWitness { value_out: 5_000_000, fee: 0, out0_value: 5_000_000, value_in: 5_000_000, ..pay };
    let stamp = crate::whir_rec_block::FeeStamp { seed: { let mut s = lanes_of(&[0x57A, 1, 2, 3]); s[0] = sat_pay.owner.seed[0]; s }, blind: [5, 6, 7, 8, 9, 10, 11] };
    vec![
        ("payment", pay, NoteSpendExtras::plain(T)),
        ("SAT payment with its stamp", sat_pay, NoteSpendExtras::plain(T).in_asset([0x5341_5400, 7, 0]).with_stamp(stamp)),
        ("makes two vaults", make, both),
        ("lock 1", vault_spend(p, &p.b), spending(v, VaultBranch::Lock1, p.k, T)),
        ("lock 2", vault_spend(p, &p.a), spending(v, VaultBranch::Lock2, p.r, T)),
        ("clock", vault_spend(p, &p.a), spending(v, VaultBranch::Clock, NO_SECRET, T + 3)),
        ("lock 1 on the seller's own vault", vault_spend(p, &p.b), spending(vb, VaultBranch::Lock1, p.k, T)),
        ("delivery lock", vault_spend(p, &p.b), NoteSpendExtras::delivering(download_vault(p, &CONTENT_KEY), CONTENT_KEY, SALT, T)),
    ]
}

/// SOUND IS MEASURED: the three censuses (degree, free witness, decorative block) on the note-class gate over each
/// kind of row it proves — a payment, a spend that makes vaults, and a vault spent through each branch.
#[test]
fn the_note_class_gate_passes_the_three_censuses_on_every_kind_of_row() {
    let p = parties();
    for (name, w, x) in census_cases(&p) {
        let (row, cms, nf, lc) = honest_tagged_row(&w, &x).unwrap_or_else(|| panic!("{name}: the honest row lays"));
        let g = gate_of(&row, &cms, &nf, &lc, x.clock_h, Ea4::from(Fa4::from_u64(0x7A17)));
        let oob = crate::air_zerocheck::OobLatch::new();
        let vals: Vec<Ea4> = row.iter().map(|v| Ea4::from(*v)).collect();
        let rs = g.residuals(&crate::air_zerocheck::Row::new(&vals, &oob));
        let bad: Vec<usize> = rs.iter().enumerate().filter(|(_, r)| **r != Ea4::ZERO).map(|(i, _)| i).collect();
        assert!(bad.is_empty(), "{name}: residual(s) {bad:?} of {} are non-zero on the honest row", rs.len());
        eprintln!("[vault-census] {name}: {} residuals, {} columns", rs.len(), row.len());
        let cols = carrier_cols(&row);
        let nvars = cols[0].len().trailing_zeros() as usize;
        crate::air_zerocheck::debug_degree_census(&cols, &g, nvars, true, &Some(Vec::new()));
        crate::air_zerocheck::debug_free_witness_census(&cols, &g, nvars, true, &Some(Vec::new()));
        crate::air_zerocheck::debug_decorative_block_census(&cols, &g, nvars, true, &Some(Vec::new()));
    }
}

/// THE MUTATION CENSUS's question, asked here of every residual of the note-class gate: on at least one kind of
/// honest row, some single-cell nudge must move it. A residual no nudge moves on any row is one a dropped
/// constraint could hide in.
#[test]
fn no_residual_of_the_note_class_gate_is_dead_across_the_rows_it_proves() {
    let p = parties();
    let oob = crate::air_zerocheck::OobLatch::new();
    let mut alive: Vec<bool> = Vec::new();
    for (_, w, x) in census_cases(&p) {
        let (row, cms, nf, lc) = honest_tagged_row(&w, &x).expect("lays");
        let g = gate_of(&row, &cms, &nf, &lc, x.clock_h, Ea4::ONE);
        let vals: Vec<Ea4> = row.iter().map(|v| Ea4::from(*v)).collect();
        let base_rs = g.residuals(&crate::air_zerocheck::Row::new(&vals, &oob));
        alive.resize(base_rs.len(), false);
        for col in 0..vals.len() {
            for delta in [1u64, 0x9E37_79B9] {
                let mut v = vals.clone();
                v[col] += Ea4::from(Fa4::from_u64(delta));
                let rs = g.residuals(&crate::air_zerocheck::Row::new(&v, &oob));
                for (i, (a, b)) in rs.iter().zip(base_rs.iter()).enumerate() {
                    if a != b {
                        alive[i] = true;
                    }
                }
            }
        }
    }
    let dead: Vec<usize> = alive.iter().enumerate().filter(|(_, a)| !**a).map(|(i, _)| i).collect();
    assert!(dead.is_empty(), "⛔ DEAD residual(s) {dead:?} of {}: no single-cell nudge on any honest row moves them", alive.len());
}

/// The block's clock law, standalone: one row holding a row clock and the compare, the block's clock a constant.
#[derive(Clone)]
struct ClockLeGate {
    block: Ea4,
}
impl crate::air_zerocheck::AirConstraint for ClockLeGate {
    fn degree(&self, _nvars: usize) -> usize {
        2
    }
    fn eval(&self, local: &crate::air_zerocheck::Row<'_>, _at: &dyn Fn(usize, &[Ea4]) -> Ea4, _x: &[Ea4]) -> Ea4 {
        let mut rs = Vec::new();
        push_clock_le(&mut rs, local, 1, local[0], self.block);
        let mut acc = Ea4::ZERO;
        for (i, r) in rs.into_iter().enumerate() {
            acc += Ea4::from(Fa4::from_u64(i as u64 + 1)) * r;
        }
        acc
    }
    fn is_row_local(&self) -> bool {
        true
    }
}

fn clock_le_verifies(row: Vec<Fa4>, block_h: u64) -> bool {
    let cols = carrier_cols(&row);
    let gate = ClockLeGate { block: clock_const(block_h) };
    let bind = to_f(&clock_lanes(block_h)).to_vec();
    let g2 = gate.clone();
    let Some(bytes) = prove_air_direct_light_decider_selfcontained_bytes(cols, move |_g: Ea4| gate.clone(), &bind) else {
        return false;
    };
    let shape = (LIGHT_CARRIER_ROWS.trailing_zeros() as usize, 1 + CLOCK_LE_WIDTH);
    verify_air_direct_light_decider_selfcontained_bytes(&bytes, move |_g: Ea4| g2.clone(), &bind, shape)
}

fn clock_le_row(row_h: u64, block_h: u64) -> Option<Vec<Fa4>> {
    let mut row = vec![Fa4::ZERO; 1 + CLOCK_LE_WIDTH];
    row[0] = Fa4::from_u64(row_h);
    fill_clock_le(&mut row, 1, row_h, block_h)?;
    Option::from(row)
}

#[test]
fn a_ledger_row_whose_clock_is_past_the_blocks_has_no_witness() {
    let block = 500_001u64;
    assert!(clock_le_verifies(clock_le_row(block, block).expect("lays"), block), "a row at the block's clock verifies");
    assert!(clock_le_verifies(clock_le_row(0, block).expect("lays"), block), "a row at clock 0 verifies");
    assert!(clock_le_verifies(clock_le_row(block - 1, block).expect("lays"), block), "an hour behind verifies");
    // the honest filler has no row for a clock past the block's, or past an hour count's range
    assert!(clock_le_row(block + 1, block).is_none());
    assert!(clock_le_row(0, 1 << HOUR_BITS).is_none());
    // a hostile row: the honest block for (row = block), then the row's clock cell moved one hour ahead
    let mut row = clock_le_row(block, block).expect("lays");
    row[0] = Fa4::from_u64(block + 1);
    assert!(!clock_le_verifies(row, block), "⛔ a row clock past the block's verified");
    // a hostile row whose compare is laid for a LATER block clock than the verifier's
    let row = clock_le_row(block + 1, block + 1).expect("lays");
    assert!(!clock_le_verifies(row, block), "⛔ a row laid against another block clock verified");
    // wrap-around: a slack of −1 is p − 1 in the field, which no 22 boolean cells sum to; the nearest a prover can
    // lay is every slack bit set
    let mut row = clock_le_row(block, block).expect("lays");
    row[0] = Fa4::from_u64(block + 1);
    for k in 0..HOUR_BITS {
        row[1 + LE_A_BITS + k] = Fa4::from_u64(((block + 1) >> k) & 1);
        row[1 + LE_SLACK_BITS + k] = Fa4::ONE;
    }
    assert!(!clock_le_verifies(row, block), "⛔ a wrapped slack verified");
    // a row clock that is not an hour count: its cell holds p − 1 (the field's −1), so the block's clock would exceed it
    let mut row = clock_le_row(0, block).expect("lays");
    row[0] = -Fa4::ONE;
    assert!(!clock_le_verifies(row, block), "⛔ a row clock outside an hour count's range verified");
}

/// MEASURED, not declared: what the vault region costs EVERY payment, beside the same payment proven by the gate
/// without the region (same binary, same load). Printed for the spec; the bound asserted is the pillar's.
#[test]
fn the_note_class_spend_is_measured_with_the_vault_region() {
    let p = parties();
    let w = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    let d = test_clue_digest(1);
    let runs = 5;
    let median = |mut v: Vec<u128>| {
        v.sort_unstable();
        v[v.len() / 2]
    };
    let (mut prove_ms, mut verify_ms, mut bytes) = (Vec::new(), Vec::new(), 0);
    for _ in 0..runs {
        let t0 = std::time::Instant::now();
        let (carrier, cms, nf, lc, tag1) = prove_note_spend_bytes(&w, &NoteSpendExtras::plain(T), d, w.lc_blind, 0).expect("proves");
        prove_ms.push(t0.elapsed().as_millis());
        let t1 = std::time::Instant::now();
        assert!(verify_note_spend_bytes(&carrier, cms[0], cms[1], nf, lc, d, tag1, FEE, crate::whir_rec_block::fee_commitment(FEE, &w.lc_blind), T, 0));
        verify_ms.push(t1.elapsed().as_millis());
        bytes = carrier.len();
    }
    // the SAME payment through the gate with no vault region: the row and the carrier every spend had before
    // ⭐ B4 + ⭐⭐ SAT-PRIV: the region-free row is the plain spend row (no vault region, no payment class), with its epoch tag laid
    // as the prover lays it and published in the nullifier's place
    let (mut row, cms, raw_nf, lc) = spend_validity_row(&w).expect("the plain row lays");
    let nf = crate::whir_rec_block::lay_note_tags(&mut row, &raw_nf, 0);
    let tag1_f: DigestF = core::array::from_fn(|c| row[SV_CLAIM_BLK + crate::pow_pq_air::PERM_OUT + c]);
    let bind = validity_public_bind_with_commit(&cms, &nf, &lc, &to_f(&d), &tag1_f, &crate::whir_rec_block::to_f(&crate::whir_rec_block::epoch_words(0)));
    let (mut old_ms, mut old_bytes) = (Vec::new(), 0);
    for _ in 0..runs {
        let row = row.clone();
        let cols = carrier_cols(&row);
        // no claim either: gate H refuses a claim without the vault region (the note class always lays it), so the region-free
        // spend is the claim-free bond/burn shape with the public fee weld
        let make = move |g: Ea4| SpendValidityGate { vault: None, payment: None, tag1: None, fee_amount: Some(fee_limbs(FEE)), ..gate_of(&row, &cms, &nf, &lc, 0, g) };
        let t0 = std::time::Instant::now();
        let carrier = crate::committed_air::prove_air_blinded_bytes(cols, make, &bind).expect("the region-free carrier proves");
        old_ms.push(t0.elapsed().as_millis());
        old_bytes = carrier.len();
    }
    eprintln!(
        "[vault-cost] note-class spend: row {} columns = plain {} + vault region {}; carrier {bytes} B (without the region {old_bytes} B, +{} B); prove median {} ms (without the region {} ms); verify median {} ms",
        note_spend_row_width(),
        spend_validity_row_width(),
        VAULT_BLK_WIDTH,
        bytes as i64 - old_bytes as i64,
        median(prove_ms),
        median(old_ms),
        median(verify_ms)
    );
    assert!(bytes <= 1_800_000, "the constant-proof pillar");
}

/// ⭐⭐ SOLSTICE V3 piece 1b — THE CLAIM'S BUCKET LAW against a LYING PROVER (well-formed rows, false in one place), each forged
/// carrier proven through the production prover's own tail (`note_spend_carrier_of_row`) and judged by the production verifier
/// (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §9.9, "the claim's bucket rule"):
/// CALIBRATION — an honest device claim (d = 3) from a note sealed in the claim's own bucket verifies, as does the same row
/// forged through the tail (so every refusal below is the gate's, never the path's); a clock-branch vault claim from a key whose
/// bucket IS the vault's verifies too.
/// (1) the same claim from a note OUTSIDE the claim's bucket (every cell honest, the published lane 0 its note's bucket) is
/// refused — the double-claim the law exists to stop (two notes, two buckets, two tags for one slot);
/// (2) an ordinary claim published in another bucket (lane 0 moved) is refused;
/// (3) a device claim published unbucketed (its hash's own lane 0) is refused;
/// (4) a clock-branch VAULT spend laying a slot claim whose bucket is not the vault's is refused — one law on every branch, so no
/// branch lays a second form of a slot's tag.
#[test]
fn v3_a_claim_outside_its_spent_notes_bucket_verifies_under_no_door() {
    let p = parties();
    let clue = test_clue_digest(1);
    let forge = |w: &SpendValidityWitness, x: &NoteSpendExtras, key: Digest, d: u64, publish: Option<Digest>| -> bool {
        let (row, cms, nf, lc) = note_spend_row_as_said(w, x, key, d).expect("a liar lays the row");
        let Some((c, cms_u, tag, lc_u, t1)) = note_spend_carrier_of_row(row, cms, nf, lc, w.fee, x.epoch, x.clock_h, clue, publish) else {
            return false;
        };
        let _ = (cms, lc);
        verify_note_spend_bytes(&c, cms_u[0], cms_u[1], tag, lc_u, clue, t1, FEE, crate::whir_rec_block::fee_commitment(FEE, &w.lc_blind), x.clock_h, x.epoch)
    };
    let key = lanes_of(&[0x51, 0x07, 0xB0, 0x0C]);
    let d = 3;
    let at = NoteSpendExtras::plain(T);
    let pay = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    let inside = SpendValidityWitness { owner: owner_with_key_word(pay.owner, device_claim_key_word(key, d)), ..pay };
    // ⭐ U1g': outside = the claim's word with one refining bit flipped (its bucket kept): the full 24-bit match refuses it
    let outside = SpendValidityWitness { owner: owner_with_key_word(pay.owner, device_claim_key_word(key, d) ^ 1), ..pay };
    // CALIBRATION
    let (c, cms, nf, lc, t1) = prove_note_spend_bytes(&inside, &at, clue, key, d).expect("the honest claim proves");
    assert_eq!(t1, device_claim_tag(key, d), "the honest claim publishes its slot's one tag");
    assert!(verify_note_spend_bytes(&c, cms[0], cms[1], nf, lc, clue, t1, FEE, crate::whir_rec_block::fee_commitment(FEE, &inside.lc_blind), T, 0), "CALIBRATION: the honest claim verifies");
    assert!(forge(&inside, &at, key, d, None), "CALIBRATION: the honest row forged through the tail verifies");
    // (1)
    assert!(prove_note_spend_bytes(&outside, &at, clue, key, d).is_none(), "⛔ the honest prover laid a claim outside its bucket");
    assert!(!forge(&outside, &at, key, d, None), "⛔⛔ a slot claim from a note outside the claim's bucket verified: a double claim");
    // (2)
    let mut moved = spend_tag1(&inside);
    // ⭐ U1: another bucket on top, the note's own refining bits kept below
    moved[0] = (((seed_bucket(&inside.owner.seed) + 1) % (1 << BUCKET_BITS)) << BUCKET_SHIFT) | (moved[0] & ((1 << crate::whir_rec_block::KEY_REFINE_BITS) - 1));
    assert!(forge(&inside, &at, inside.lc_blind, 0, None), "CALIBRATION: the ordinary claim forged through the tail verifies");
    assert!(!forge(&inside, &at, inside.lc_blind, 0, Some(moved)), "⛔ an ordinary claim published in another bucket verified");
    // (3)
    assert!(!forge(&inside, &at, key, d, Some(crate::slot_ledger::slot_claim_native(key, d))), "⛔ a device claim published unbucketed verified");
    // (4) the clock branch: a vault spend's opening is the vault's
    // ⭐ U1g': the vault's seed carries the claim's key word directly (constant time — what a wallet does), so no key search
    let (k_in, k_out) = (lanes_of(&[0xC10C, 1]), lanes_of(&[0xC10C, 2]));
    assert_ne!(device_claim_key_word(k_in, d), device_claim_key_word(k_out, d), "CALIBRATION: two keys, two words");
    let mut pv = parties();
    pv.seed[0] = seed_lane_with_key_word(pv.seed[0], device_claim_key_word(k_in, d));
    let v = vault(&pv, &pv.a);
    let clock = spending(v, VaultBranch::Clock, NO_SECRET, T);
    let spender = vault_spend(&pv, &pv.a);
    assert!(forge(&spender, &clock, k_in, d, None), "CALIBRATION: a clock-branch claim from the vault's own key word verifies");
    assert!(!forge(&spender, &clock, k_out, d, None), "⛔ a clock-branch vault spend laid a slot claim outside its key word");
    eprintln!("[v3-claim-bucket] 3 calibrations verify; outside-bucket claim, moved ordinary bucket, unbucketed claim, clock-branch claim: 4 lies refused");
}

/// ⭐⭐ SOLSTICE U1g' PIN (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md "U1g'") — EVERY CLAIM PUBLISHES ITS NOTE'S SEED KEY WORD,
/// AND A DEVICE CLAIM'S NOTE CARRIES THE CLAIM'S WORD, LAID IN CONSTANT TIME. A wallet lays the claim's 24-bit word in the claim
/// note's seed (no stepping, at any width), so a device claim's tag is a function of (slot key, d) alone and sits in its note's
/// shard. Refused: (a) a note one refining bit off the claim's word — two shards, a double claim; (b) an ordinary claim publishing
/// another word; (c) the pre-U1 form; (d) a word keyed by the opening instead of the seed.
/// TWO-PARTY-REVIEWED: the two sides are the PROVER (a hostile row laid by `note_spend_row_as_said`, proven into carrier bytes)
/// and the VERIFIER (the node door's own `verify_note_spend_bytes` over those bytes and the public tag); the assertion is that
/// the verifier refuses what the prover laid. No network boundary is involved: the claim is a proof statement.
#[test]
fn u1_a_claims_key_word_is_the_notes_or_its_device_hashs_and_no_other() {
    let p = parties();
    let clue = test_clue_digest(1);
    let forge = |w: &SpendValidityWitness, x: &NoteSpendExtras, key: Digest, d: u64, publish: Option<Digest>| -> bool {
        let (row, cms, nf, lc) = note_spend_row_as_said(w, x, key, d).expect("a liar lays the row");
        let Some((c, cms_u, tag, lc_u, t1)) = note_spend_carrier_of_row(row, cms, nf, lc, w.fee, x.epoch, x.clock_h, clue, publish) else {
            return false;
        };
        verify_note_spend_bytes(&c, cms_u[0], cms_u[1], tag, lc_u, clue, t1, FEE, crate::whir_rec_block::fee_commitment(FEE, &w.lc_blind), x.clock_h, x.epoch)
    };
    let key = lanes_of(&[0x51, 0x07, 0xB0, 0x0C]);
    let d = 3;
    let at = NoteSpendExtras::plain(T);
    let pay = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    let w_claim = device_claim_key_word(key, d);
    // CONSTANT TIME: the claim note's seed is laid to the claim's word directly — one lane changed, nothing searched
    let inside = SpendValidityWitness { owner: owner_with_key_word(pay.owner, w_claim), ..pay };
    assert_eq!(inside.owner.seed[1..], pay.owner.seed[1..], "CALIBRATION: only the seed's lane 0 is laid");
    assert_eq!(seed_key_word(&inside.owner.seed), w_claim, "CALIBRATION: the laid seed carries the claim's word");
    // CALIBRATION: the honest device claim and the honest ordinary claim verify, both under the note's (seed's) key word
    let honest_dev = device_claim_tag(key, d);
    let (c, cms, nf, lc, t1) = prove_note_spend_bytes(&inside, &at, clue, key, d).expect("the honest device claim proves");
    assert_eq!(t1, honest_dev, "the device claim publishes its slot's one tag (its hash's key word = its note's)");
    assert!(verify_note_spend_bytes(&c, cms[0], cms[1], nf, lc, clue, t1, FEE, crate::whir_rec_block::fee_commitment(FEE, &inside.lc_blind), T, 0), "CALIBRATION: the honest device claim verifies");
    let ordinary = spend_tag1(&inside);
    assert_eq!(ordinary[0], seed_key_word(&inside.owner.seed), "the ordinary claim's lane 0 is the note's seed key word");
    assert!(forge(&inside, &at, inside.lc_blind, 0, None), "CALIBRATION: the honest ordinary claim verifies");
    // (a) a note ONE refining bit off the claim's word (same bucket): the full 24-bit match refuses it, honest prover and liar alike
    let near = SpendValidityWitness { owner: owner_with_key_word(pay.owner, w_claim ^ 1), ..pay };
    assert_eq!(seed_bucket(&near.owner.seed), seed_bucket(&inside.owner.seed), "CALIBRATION: (a) shares the claim's bucket");
    assert!(prove_note_spend_bytes(&near, &at, clue, key, d).is_none(), "⛔ (a) the honest prover laid a device claim off its word");
    assert!(!forge(&near, &at, key, d, Some(honest_dev)), "⛔ (a) a device claim from a note off the claim's word verified: two shards, a double claim");
    // (b) an ordinary claim publishing another word (one refining bit flipped)
    let mut b = ordinary;
    b[0] ^= 1;
    assert!(!forge(&inside, &at, inside.lc_blind, 0, Some(b)), "⛔ (b) an ordinary claim published another key word: its tags in two shards");
    // (c) today's form: the refining bits zeroed
    let mut old = honest_dev;
    old[0] = seed_bucket(&inside.owner.seed) << BUCKET_SHIFT;
    assert_ne!(old, honest_dev, "CALIBRATION: (c) differs");
    assert!(!forge(&inside, &at, key, d, Some(old)), "⛔ (c) a device claim published in the pre-U1 form verified");
    // (d) the word keyed by the OPENING (the pre-U1g' source), not the seed
    let mut by_opening = ordinary;
    by_opening[0] = crate::whir_rec_block::key_word_of(inside.owner.opening()[0]);
    assert_ne!(by_opening, ordinary, "CALIBRATION: (d) differs");
    assert!(!forge(&inside, &at, inside.lc_blind, 0, Some(by_opening)), "⛔ (d) a claim keyed by the opening, not the seed, verified");
    eprintln!("[u1g'-claim-key-word] 2 calibrations verify; off-word note, another word, pre-U1 form, opening-keyed word: lies refused");
}

/// ⭐⭐ SC9-FEE-COMMIT PIN (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC9 CLASS REFINED") — THE HIDDEN FEE, gate J:
/// (a) CALIBRATION: an honest paying spend verifies under its fee commitment, which is the native `fee_commitment` of its fee
///     and send blind (one spelling, read from the row), and under no other commitment;
/// (b) ⛔ A-F200 (was a CALIBRATION until 2026-12-02): a ZERO spend (nothing in, nothing out, fee 0) is refused by the honest prover
///     and, laid by a liar, by the gate — it filled a real slot of the part's tie, which pays the producer F for it, unpaid;
/// (c) LYING PROVER, well-formed and false in one place: a zero fee on a FUNDED note (value in = value out, block A holds) is
///     refused — a zero spend that moved value would mint the fee it never paid;
/// (d) LYING PROVER: a fee off {0, F} (F + 1, conservation kept) is refused.
/// Each lie is laid as the liar says (`note_spend_row_as_said`) and judged by the production gate (`forged_verifies`).
#[test]
fn sc9_the_fee_is_hidden_and_a_zero_spend_mints_nothing() {
    let p = parties();
    let clue = test_clue_digest(1);
    let at = NoteSpendExtras::plain(T);
    let pay = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    // (a)
    let (c, cms, nf, lc, t1) = prove_note_spend_bytes(&pay, &at, clue, pay.lc_blind, 0).expect("the honest spend proves");
    let fc = crate::whir_rec_block::fee_commitment(FEE, &pay.lc_blind);
    let (row, ..) = note_spend_row_as_said(&pay, &at, pay.lc_blind, 0).expect("the honest row lays");
    assert_eq!(crate::whir_rec_block::row_fee_commitment(&row).map(|r| to_u64(&r)), Some(fc), "⛔ the row's fee commitment is not the native one");
    assert!(verify_note_spend_bytes(&c, cms[0], cms[1], nf, lc, clue, t1, FEE, fc, T, 0), "CALIBRATION (a): the paying spend verifies");
    let other = crate::whir_rec_block::fee_commitment(FEE, &lanes_of(&[0xD1FF, 1, 2, 3]));
    assert!(!verify_note_spend_bytes(&c, cms[0], cms[1], nf, lc, clue, t1, FEE, other, T, 0), "⛔ a paying spend verified under another commitment");
    assert!(!verify_note_spend_bytes(&c, cms[0], cms[1], nf, lc, clue, t1, FEE + 1, fc, T, 0), "⛔ a paying spend verified under another flat fee");
    // (b)
    let zero = SpendValidityWitness { value_in: 0, value_out: 0, fee: 0, out0_value: 0, out1_value: 0, lc_blind: lanes_of(&[0x2E0, 9, 9, 9]), ..pay };
    assert!(prove_note_spend_bytes(&zero, &at, clue, zero.lc_blind, 0).is_none(), "⛔ (b) A-F200: the honest prover laid a zero spend");
    let (lie_b, ..) = note_spend_row_as_said(&zero, &at, zero.lc_blind, 0).expect("a liar lays the row");
    assert!(!forged_verifies(lie_b, T), "⛔ (b) A-F200: a zero spend (it pays nothing) verified");
    // (c) a zero fee on a funded note
    let funded_free = SpendValidityWitness { value_out: pay.value_in, fee: 0, out0_value: pay.value_in, ..pay };
    let (lie_c, ..) = note_spend_row_as_said(&funded_free, &at, funded_free.lc_blind, 0).expect("a liar lays the row");
    assert!(!forged_verifies(lie_c, T), "⛔ (c) a zero fee on a funded note verified");
    // (d) a fee off {0, F}
    let off = SpendValidityWitness { value_out: pay.value_in - FEE - 1, fee: FEE + 1, out0_value: pay.value_in - FEE - 1, ..pay };
    let (lie_d, ..) = note_spend_row_as_said(&off, &at, off.lc_blind, 0).expect("a liar lays the row");
    assert!(!forged_verifies(lie_d, T), "⛔ (d) a fee of F + 1 verified");
    let (honest_row, ..) = note_spend_row_as_said(&pay, &at, pay.lc_blind, 0).expect("the honest row lays");
    assert!(forged_verifies(honest_row, T), "CALIBRATION: the forge path verifies an honest row");
    eprintln!("[sc9-fee-commit] 2 calibrations verify; a zero spend, a zero fee on a funded note and a fee of F + 1 are refused");
}

/// ⭐⭐ SAT-PRIV STEP 1 PIN (docs/SAT-PRIV-ONE-PAYMENT-SHAPE-DEEP-AUDIT-20261202.md "THE TWO-LEG PAYMENT"; user 2026-12-02: "Our bond coin
/// and ever asset on our chain should be private") — leg A's asset is PRIVATE in the payment class, and it never pays a USDm fee:
/// (a) CALIBRATION: a USDm paying spend proves and verifies exactly as before (every new column zero);
/// (b) CALIBRATION: a ZERO spend in another asset proves and verifies under the same public gate — the verifier is never told the
///     asset — and its outputs commit to that asset (they differ from the same spend's in USDm);
/// (c) LYING PROVER: a FUNDED spend in another asset with no fee is refused (it would ride a slot the tie counts as paying F);
/// (d) LYING PROVER: a funded spend in another asset paying F out of leg A is refused (a fee in a token's units would mint USDm);
/// (e) LYING PROVER: a USDm note claiming `not_usdm = 1` is refused (it cannot dodge the USDm rules);
/// (f) LYING PROVER: a non-USDm note claiming `not_usdm = 0` (to pay "USDm" F from a token) is refused.
/// Each lie is laid as the liar says and judged by the production gate (`forged_verifies`).
#[test]
fn sat_priv_leg_a_asset_is_private_and_pays_no_usdm_fee() {
    use crate::whir_rec_block::{note_spend_carrier_of_row, SV_NOT_USDM, SV_PTAG, SV_PTAG_INV};
    let p = parties();
    let clue = test_clue_digest(1);
    let sat: [u64; 3] = [0x5341_5400, 7, 0];
    let usdm_at = NoteSpendExtras::plain(T);
    let sat_at = NoteSpendExtras::plain(T).in_asset(sat);
    let pay = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    // every row — honest or lying — goes through the PRODUCTION carrier builder (it lays the B4 tag as a real prover does) and
    // the production verifier, at the fee the witness states; a lie fails only because the gate refuses it
    let judged = |laid: (Vec<Fa4>, [DigestF; 2], DigestF, DigestF), fee: u64, lc_blind: &Digest| -> bool {
        let (row, cms, nf, lc) = laid;
        // the builder's fee argument is the FLAT fee F the gate welds against (it refuses a funded row stated at 0 up front, an
        // honest-prover check — passing F always lets the GATE judge the row's own fee column)
        let Some((c, ocms, tag, lcd, t1)) = note_spend_carrier_of_row(row, cms, nf, lc, FEE, 0, T, clue, None) else {
            return false;
        };
        verify_note_spend_bytes(&c, ocms[0], ocms[1], tag, lcd, clue, t1, FEE, crate::whir_rec_block::fee_commitment(fee, lc_blind), T, 0)
    };
    // (a)
    let laid_a = note_spend_row_as_said(&pay, &usdm_at, pay.lc_blind, 0).expect("the USDm row lays");
    assert!((0..7).all(|i| laid_a.0[SV_PTAG + i] == Fa4::ZERO), "CALIBRATION (a): a USDm row's asset columns are zero");
    assert!(judged(laid_a, pay.fee, &pay.lc_blind), "CALIBRATION (a): the USDm paying spend verifies");
    // (b) ⭐⭐ step 2: an asset leg proves only beside its fee stamp (leg B) — the honest prover lays it, the public gate verifies it
    let zero = SpendValidityWitness { value_in: 0, value_out: 0, fee: 0, out0_value: 0, out1_value: 0, lc_blind: lanes_of(&[0x5A7, 9, 9, 9]), ..pay };
    let stamp = crate::whir_rec_block::FeeStamp { seed: { let mut s = lanes_of(&[0x57A, 1, 2, 3]); s[0] = zero.owner.seed[0]; s }, blind: [5, 6, 7, 8, 9, 10, 11] };
    let (zc, zcms, znf, zlc, zt1) = prove_note_spend_bytes(&zero, &sat_at.with_stamp(stamp), clue, zero.lc_blind, 0).expect("a stamped spend in another asset proves");
    let zfc = crate::whir_rec_block::payment_fee_commitment(0, true, &zero.lc_blind);
    assert!(verify_note_spend_bytes(&zc, zcms[0], zcms[1], znf, zlc, clue, zt1, FEE, zfc, T, 0), "CALIBRATION (b): the asset's stamped spend verifies under the public gate");
    let (_, ucms, ..) = prove_note_spend_bytes(&zero, &usdm_at.with_stamp(stamp), clue, zero.lc_blind, 0).expect("the same stamped spend in USDm proves");
    assert_ne!(zcms, ucms, "CALIBRATION (b): the outputs commit to their asset");
    // (c) a funded asset spend with no fee
    let free = SpendValidityWitness { value_out: pay.value_in, fee: 0, out0_value: pay.value_in, ..pay };
    let lie_c = note_spend_row_as_said(&free, &sat_at, free.lc_blind, 0).expect("a liar lays the row");
    assert!(!judged(lie_c, free.fee, &free.lc_blind), "⛔ (c) a funded spend in another asset verified with no fee");
    // (d) a funded asset spend paying F out of leg A
    let lie_d = note_spend_row_as_said(&pay, &sat_at, pay.lc_blind, 0).expect("a liar lays the row");
    assert!(!judged(lie_d, pay.fee, &pay.lc_blind), "⛔ (d) a token leg paid the USDm fee");
    // (e) a USDm note claiming not_usdm = 1 (a zero-value leg paying from its stamp: everything else about it is honest; ⛔ A-F200:
    // no payment pays nothing, so the fee commitment states F)
    let mut lie_e = note_spend_row_as_said(&zero, &usdm_at.with_stamp(stamp), zero.lc_blind, 0).expect("a liar lays the row");
    lie_e.0[SV_NOT_USDM] = Fa4::ONE;
    assert!(!judged(lie_e, FEE, &zero.lc_blind), "⛔ (e) a USDm note claimed to be another asset");
    // (f) a token note claiming not_usdm = 0, paying F from its own value
    let mut lie_f = note_spend_row_as_said(&pay, &sat_at, pay.lc_blind, 0).expect("a liar lays the row");
    lie_f.0[SV_NOT_USDM] = Fa4::ZERO;
    for c in 0..3 {
        lie_f.0[SV_PTAG_INV + c] = Fa4::ZERO;
    }
    assert!(!judged(lie_f, pay.fee, &pay.lc_blind), "⛔ (f) a token note claimed to be USDm to pay the fee");
    // CALIBRATION of the judge itself: the SAME zero-value leg in the asset, beside its stamp, laid and judged this way, verifies
    // (so each lie above is refused by the gate, not by the judge)
    let honest_zero = note_spend_row_as_said(&zero, &sat_at.with_stamp(stamp), zero.lc_blind, 0).expect("the honest asset row lays");
    assert!(judged(honest_zero, FEE, &zero.lc_blind), "CALIBRATION: the judge verifies an honest asset row");
    eprintln!("[sat-priv-a] 2 calibrations verify (USDm unchanged, a private-asset leg beside its stamp); 4 lies refused");
}

/// ⭐⭐ SAT-PRIV step 2 — THE TWO-LEG PAYMENT (docs/SAT-PRIV-ONE-PAYMENT-SHAPE-DEEP-AUDIT-20261202.md "STEP 2 DECIDED"). Every payment
/// spends leg A (any asset, private) and leg B (a USDm fee STAMP of exactly F, or a DUMMY of 0), and publishes the same fields:
/// CALIBRATIONS — (h1) a USDm payment with a dummy B, (h2) a SAT payment with a stamp, (h3) a zero-value leg beside a stamp each verify; the
/// row's t1 is the native [`payment_t1`] and its fee commitment the native [`payment_fee_commitment`] (one spelling each); the
/// published leaf commitment is not leg A's alone; a USDm and a SAT payment publish fields no shape test tells apart.
/// LYING PROVER, each laid as the liar says and judged by the production gate and verifier: (l1) A-F197 — a USDm note of exactly
/// p atomic spent as a "zero spend" paying no fee; (l2) both legs paying (2F); (l3) a token leg paying F beside its stamp; (l4) a
/// dummy carrying F; (l5) a stamp holding nothing; (l6) a stamp of 2F; (l7) a stamp in another key word; (l8) a claim tag published
/// beside a real stamp (`ord = 0`); (l9) leg B's tag published on a vault spend (`ord = 1`, hiding a delivery's key); (l10) the
/// pre-SAT-PRIV ordinary claim tag published as t1; (l11) leg A's own leaf commitment published (leg B dropped).
#[test]
fn sat_priv_two_leg_payment_pays_f_from_one_leg_and_refuses_every_lie() {
    use crate::whir_rec_block::{
        lay_leg_b, leg_b, note_spend_carrier_of_row, payment_fee_commitment, payment_t1, published_t1, row_fee_commitment, FeeStamp,
        SV_CB2, SV_LC_BLK, SV_ORD,
    };
    let p = parties();
    let clue = test_clue_digest(2);
    let sat: [u64; 3] = [0x5341_5400, 7, 0];
    let po = crate::pow_pq_air::PERM_OUT;
    let cell = |row: &[Fa4], at: usize| -> DigestF { core::array::from_fn(|c| row[at + c]) };
    // the production carrier builder over a laid row (it lays both legs' B4 tags as a real prover does), publishing `t1` (the row's
    // own reading unless a liar chooses), judged by the production verifier at the flat fee F under the row's OWN fee commitment
    let judged_t1 = |laid: (Vec<Fa4>, [DigestF; 2], DigestF, DigestF), t1: Option<Digest>, lc: Option<DigestF>| -> bool {
        let (row, cms, nf, lc_row) = laid;
        let Some(fc) = row_fee_commitment(&row) else { return false };
        let Some((c, ocms, tag, lcd, t1p)) = note_spend_carrier_of_row(row, cms, nf, lc.unwrap_or(lc_row), FEE, 0, T, clue, t1) else {
            return false;
        };
        verify_note_spend_bytes(&c, ocms[0], ocms[1], tag, lcd, clue, t1p, FEE, to_u64(&fc), T, 0)
    };
    let judged = |laid| judged_t1(laid, None, None);
    let usdm_at = NoteSpendExtras::plain(T);
    let pay = witness(p.a, 5_000_000 + FEE, lanes_of(&[1, 1, 1, 1]));
    // a SAT payment: leg A pays nothing, leg B is a stamp in leg A's key word
    let sat_pay = SpendValidityWitness { value_out: 5_000_000, fee: 0, out0_value: 5_000_000, value_in: 5_000_000, ..pay };
    let stamp = FeeStamp { seed: { let mut s = lanes_of(&[0x57A, 1, 2, 3]); s[0] = sat_pay.owner.seed[0]; s }, blind: [5, 6, 7, 8, 9, 10, 11] };
    let sat_at = NoteSpendExtras::plain(T).in_asset(sat).with_stamp(stamp);
    // (h1) USDm, dummy B
    let (c1, cms1, nf1, lc1, t1_1) = prove_note_spend_bytes(&pay, &usdm_at, clue, pay.lc_blind, 0).expect("(h1) the USDm payment proves");
    let fc1 = payment_fee_commitment(pay.fee, false, &pay.lc_blind);
    assert_eq!(fc1, crate::whir_rec_block::fee_commitment(FEE, &pay.lc_blind), "(h1) a USDm payment commits F");
    assert!(verify_note_spend_bytes(&c1, cms1[0], cms1[1], nf1, lc1, clue, t1_1, FEE, fc1, T, 0), "CALIBRATION (h1): the USDm payment verifies");
    assert_eq!(t1_1, payment_t1(&pay, None, 0), "(h1) the row's t1 is the native τ_B (one spelling)");
    let laid1 = note_spend_row_as_said(&pay, &usdm_at, pay.lc_blind, 0).expect("lays");
    assert_ne!(to_u64(&cell(&laid1.0, SV_CB2 + po)), lc1, "(h1) the published commitment folds leg B (it is not leg A's alone)");
    assert_eq!(laid1.0[SV_ORD], Fa4::ONE, "(h1) an ordinary payment");
    // (h2) SAT, stamp
    let (c2, cms2, nf2, lc2, t1_2) = prove_note_spend_bytes(&sat_pay, &sat_at, clue, sat_pay.lc_blind, 0).expect("(h2) the SAT payment proves");
    let fc2 = payment_fee_commitment(0, true, &sat_pay.lc_blind);
    assert_eq!(fc2, crate::whir_rec_block::fee_commitment(FEE, &sat_pay.lc_blind), "(h2) a stamped payment commits F, as a USDm one does");
    assert!(verify_note_spend_bytes(&c2, cms2[0], cms2[1], nf2, lc2, clue, t1_2, FEE, fc2, T, 0), "CALIBRATION (h2): the SAT payment with its stamp verifies");
    assert_eq!(t1_2, payment_t1(&sat_pay, Some(&stamp), 0), "(h2) the row's t1 is the stamp's τ_B (one spelling)");
    // (h2b) a MINTED stamp (the wallet's `SlotSend::Stamp`): its seed lane 0 is the canonical lane of leg A's KEY WORD
    // (`seed_lane_with_key_word`), not leg A's own lane — the gate's bucket law compares key words, and so does the honest bound
    let kw = crate::whir_rec_block::seed_key_word(&sat_pay.owner.seed);
    let minted = FeeStamp { seed: { let mut s = lanes_of(&[0x5A11, 4, 5, 6]); s[0] = crate::whir_rec_block::seed_lane_with_key_word(0x1234_5678, kw); s }, blind: [9; 7] };
    assert_ne!(minted.seed[0], sat_pay.owner.seed[0], "CALIBRATION (h2b): the minted stamp's lane 0 is not leg A's");
    let mx = NoteSpendExtras::plain(T).in_asset(sat).with_stamp(minted);
    let (c2b, cms2b, nf2b, lc2b, t1_2b) = prove_note_spend_bytes(&sat_pay, &mx, clue, sat_pay.lc_blind, 0).expect("(h2b) a minted stamp in leg A's key word proves");
    assert!(verify_note_spend_bytes(&c2b, cms2b[0], cms2b[1], nf2b, lc2b, clue, t1_2b, FEE, fc2, T, 0), "CALIBRATION (h2b): it verifies");
    assert_eq!(t1_2b[0], nf2b[0], "(h2b) the minted stamp's tag sits in the payment's key word");
    assert_eq!(c1.len(), c2.len(), "(h1)/(h2) a USDm and a SAT payment carry carriers of one length");
    assert_eq!(t1_1[0], nf1[0], "(h1) t1 sits in the payment's key word");
    assert_eq!(t1_2[0], nf2[0], "(h2) the stamp's tag sits in the payment's key word (one shard)");
    // (h3) a zero-value leg beside its stamp (a payment that moves nothing still pays F, from the stamp)
    let zero = SpendValidityWitness { value_in: 0, value_out: 0, fee: 0, out0_value: 0, out1_value: 0, lc_blind: lanes_of(&[0x5A7, 9, 9, 9]), ..pay };
    let (c3, cms3, nf3, lc3, t1_3) = prove_note_spend_bytes(&zero, &usdm_at.with_stamp(stamp), clue, zero.lc_blind, 0).expect("(h3) the stamped zero-value leg proves");
    assert!(verify_note_spend_bytes(&c3, cms3[0], cms3[1], nf3, lc3, clue, t1_3, FEE, payment_fee_commitment(0, true, &zero.lc_blind), T, 0), "CALIBRATION (h3): it verifies, committing F");
    // (l12) ⛔ A-F200: a ZERO spend paying nothing (leg A pays 0 beside a dummy) — the honest prover lays none, and the gate refuses
    // the liar's row (it filled a real slot of the part's tie unpaid)
    assert!(prove_note_spend_bytes(&zero, &usdm_at, clue, zero.lc_blind, 0).is_none(), "⛔ (l12) the honest prover laid a zero spend");
    assert!(!judged(note_spend_row_as_said(&zero, &usdm_at, zero.lc_blind, 0).expect("a liar lays it")), "⛔ (l12) A-F200: a zero spend verified");
    // the judge itself verifies honest rows (so every refusal below is the gate's)
    assert!(judged(note_spend_row_as_said(&pay, &usdm_at, pay.lc_blind, 0).expect("lays")), "CALIBRATION: the judge verifies (h1)'s row");
    assert!(judged(note_spend_row_as_said(&sat_pay, &sat_at, sat_pay.lc_blind, 0).expect("lays")), "CALIBRATION: the judge verifies (h2)'s row");
    // (l1) ⛔ A-F197: a note of exactly p atomic, paying nothing, beside a dummy — the old law read value_in = p as 0
    let pk = 0x7f00_0001u64;
    let aliased = SpendValidityWitness { value_in: pk, value_out: pk, fee: 0, out0_value: pk, out1_value: 0, ..pay };
    assert!(prove_note_spend_bytes(&aliased, &usdm_at, clue, aliased.lc_blind, 0).is_none(), "⛔ (l1) the honest prover laid a free send of p atomic");
    assert!(!judged(note_spend_row_as_said(&aliased, &usdm_at, aliased.lc_blind, 0).expect("a liar lays it")), "⛔ (l1) A-F197: a note of p atomic moved with no fee");
    // (l2) both legs pay: leg A F and a stamp F (the committed fee 2F)
    assert!(!judged(note_spend_row_as_said(&pay, &usdm_at.with_stamp(stamp), pay.lc_blind, 0).expect("lays")), "⛔ (l2) both legs paid the fee");
    // (l3) a token leg paying F beside its stamp
    let sat_paying = SpendValidityWitness { value_out: 5_000_000 - FEE, fee: FEE, out0_value: 5_000_000 - FEE, ..sat_pay };
    assert!(!judged(note_spend_row_as_said(&sat_paying, &sat_at, sat_paying.lc_blind, 0).expect("lays")), "⛔ (l3) a token leg paid a USDm fee");
    // (l4) a dummy carrying F: the stamp's row with the dummy bit set (leg B re-laid as the liar says)
    let relay_b = |w: &SpendValidityWitness, x: &NoteSpendExtras, seed: &Digest, value: u64, dummy: bool| {
        let (mut row, cms, nf, _) = note_spend_row_as_said(w, x, w.lc_blind, 0).expect("lays");
        let lc_a = cell(&row, SV_CB2 + po);
        let (_, blind, _) = leg_b(w, x.stamp.as_ref());
        let lc = lay_leg_b(&mut row, w, seed, &blind, value, dummy, &lc_a);
        (row, cms, nf, lc)
    };
    assert!(!judged(relay_b(&sat_pay, &sat_at, &stamp.seed, FEE, true)), "⛔ (l4) a dummy leg B carried F");
    // (l5) a stamp holding nothing (B claims to pay F from a zero note)
    assert!(!judged(relay_b(&sat_pay, &sat_at, &stamp.seed, 0, false)), "⛔ (l5) a stamp of 0 paid the fee");
    // (l6) a stamp of 2F
    assert!(!judged(relay_b(&sat_pay, &sat_at, &stamp.seed, 2 * FEE, false)), "⛔ (l6) a stamp of 2F verified");
    // (l7) a stamp in another key word (its tag would sit in another shard, and a second payment could pair it with another A)
    let mut far = stamp.seed;
    far[0] ^= 0x7_0000;
    assert!(!judged(relay_b(&sat_pay, &sat_at, &far, FEE, false)), "⛔ (l7) a stamp in another key word verified");
    // (l8) a claim tag published beside a real stamp (`ord = 0`)
    let mut l8 = note_spend_row_as_said(&sat_pay, &sat_at, sat_pay.lc_blind, 0).expect("lays");
    l8.0[SV_ORD] = Fa4::ZERO;
    assert!(!judged(l8), "⛔ (l8) a claim tag published beside a real stamp");
    // (l9) leg B's tag published on a vault spend: the vault's release with `ord = 1` (a delivery would hide its key this way)
    let vw = vault_spend(&p, &p.b);
    let vx = spending(vault(&p, &p.a), VaultBranch::Lock1, p.k, T);
    let mut l9 = note_spend_row_as_said(&vw, &vx, vw.lc_blind, 0).expect("the vault spend lays");
    assert!(judged_t1(l9.clone(), None, None), "CALIBRATION (l9): the honest vault spend verifies with its claim tag");
    l9.0[SV_ORD] = Fa4::ONE;
    assert!(!judged(l9), "⛔ (l9) a vault spend published leg B's tag in place of its claim");
    // (l10) the pre-SAT-PRIV ordinary claim tag as t1
    let old_t1 = crate::whir_rec_block::ordinary_claim_tag_of_seed(pay.lc_blind, &pay.owner.seed);
    assert!(!judged_t1(note_spend_row_as_said(&pay, &usdm_at, pay.lc_blind, 0).expect("lays"), Some(old_t1), None), "⛔ (l10) the old ordinary claim tag verified as t1");
    // (l11) leg A's own leaf commitment published (leg B dropped from the statement)
    let l11 = note_spend_row_as_said(&sat_pay, &sat_at, sat_pay.lc_blind, 0).expect("lays");
    let lc_a = cell(&l11.0, SV_CB2 + po);
    assert_ne!(cell(&l11.0, SV_LC_BLK + po), lc_a, "the two commitments differ");
    assert!(!judged_t1(l11, None, Some(lc_a)), "⛔ (l11) leg A's commitment verified as the payment's");
    let _ = published_t1;
    eprintln!("[sat-priv-2] 3 honest payments verify (USDm + dummy, SAT + stamp, a zero-value leg + stamp), t1 and fee_cm native = row; 12 lies refused");
}

/// ⭐ PILLAR 11 PIN (lane eco, 2026-12-06) — THE GATE'S CLAIM TAG IS THE PROVER'S: [`claim_tag_lane`] (what gate H welds the
/// public tag to) read on an honest row equals [`published_claim_tag`] (what the prover publishes) in every lane `c ≥ 1`, on a
/// DELIVERY claim (the key plus the vault's opening, then the vault note's hash), on an ORDINARY lock claim (the claim block's
/// output) and on a row with no vault region (`None`: the claim block's output). LYING — the same delivery row with its slot
/// cell cleared reads another lane at the gate than the honest tag, so the weld is not vacuous.
/// TWO-PARTY-REVIEWED: one row read two ways (the prover's spelling and the gate's); the parties' boundary is the carrier
/// pins above (`honest`, `forged_verifies`), proven against the production verifier.
#[test]
fn pillar11_the_gates_claim_tag_is_the_tag_the_prover_publishes() {
    let p = parties();
    let at = T - 1;
    let (base, in_inner) = (spend_validity_row_width(), SV_TAIL + SV_TAIL_IN_BLK);
    let gate_lanes = |row: &[Fa4], vault: bool| -> Vec<Fa4> {
        let oob = crate::air_zerocheck::OobLatch::new();
        let local = crate::air_zerocheck::Row::new(row, &oob);
        let mut cs: Vec<Fa4> = Vec::new();
        let w = vault.then(|| push_vault(&mut cs, &local, base, local[in_inner + NOTE_KIND_LANE], Fa4::from_u64(at)));
        let lanes = (1..DIGEST_LANES).map(|c| claim_tag_lane(w.as_ref(), &local, in_inner, c)).collect();
        assert!(!oob.hit(), "the gate read past the row");
        lanes
    };
    let v = download_vault(&p, &CONTENT_KEY);
    let (deliver, ..) = honest_tagged_row(&vault_spend(&p, &p.b), &NoteSpendExtras::delivering(v, CONTENT_KEY, SALT, at)).expect("the delivery row lays");
    assert_eq!(deliver[SV_CLAIM_D], Fa4::ONE, "a delivery claim's slot cell");
    let plain = vault(&p, &p.a);
    let (lock, ..) = honest_tagged_row(&vault_spend(&p, &p.b), &spending(plain, VaultBranch::Lock1, p.k, at)).expect("the lock row lays");
    for (name, row) in [("delivery", &deliver), ("ordinary lock", &lock)] {
        let published = published_claim_tag(row, base, in_inner);
        assert_eq!(gate_lanes(row, true), published[1..].to_vec(), "⛔ {name}: the gate's claim tag is not the published one");
    }
    let claim_out: Vec<Fa4> = (1..DIGEST_LANES).map(|c| lock[SV_CLAIM_BLK + crate::pow_pq_air::PERM_OUT + c]).collect();
    assert_eq!(gate_lanes(&lock, false), claim_out, "no vault region: the claim block's output");
    let mut lie = deliver.clone();
    lie[SV_CLAIM_D] = Fa4::ZERO;
    assert_ne!(gate_lanes(&lie, true), published_claim_tag(&deliver, base, in_inner)[1..].to_vec(), "⛔ a cleared slot cell still reads the delivery's tag");
}

// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ THE LEVEL AGGREGATE, MILESTONE 2 — THE NODE'S SIDE OF THE PROOF TREE, TWO-NODE PINS (lane aggnode, piece F;
//! docs/LEVEL-AGGREGATE-SPEC-20261115.md §11).
//!
//! WHAT THESE PIN, AND WHAT THEY DO NOT. The tree itself (the leaf and merge proofs and their verifier) is lane agg's
//! crate (`usdm_agg::tree_ssa`, its own lying-prover pins); the first pin below is a real peer refusing a root the tree
//! did not make. The others run under `agg_root::with_plumbing_stand_in`, a TEST-ONLY stand-in that PROVES NOTHING (a
//! keyed hash of the statements in order). They pin the node's own rules, which hold whatever the tree is: a tree-form
//! body carries no carrier and is its own statement's; the block carries exactly one root; the root is judged over the
//! statements the PEER derives from the bodies it was handed, in carried order; a block whose root is another block's,
//! missing, doubled or altered, or whose body states something else, enters no peer and no peer holds its payment.
//! Soundness — that a root exists only for carriers that verify — is the tree's own lying-prover row, never these.
//!
//! THE CLAIM IS THE PEER'S: `node_b` never saw the payment, is fed the block as a peer receives it (`gossip_encode` →
//! `gossip_decode`) and judges it at its own door.
use super::tests::testnet_party_folding_at_tip;
use super::*;

/// ⭐⭐ SAT-PRIV step 4 (lane o1, 2026-12-02) — A PRODUCTION PAYMENT'S TWO ABSENCE WRAPPERS, as the wallet lays them
/// (`canon_carrier::absence_hex` = leg A's wrapper + `dummy_beside`): leg A's over the funded note under the spend's blind, stating its
/// own leaf commit `P(P(leaf, nf), blind)`, and the DUMMY leg B's over the same list at the same end, anchor and epoch, stating `lc_b`
/// (`whir_rec_block::dummy_leg_parts`, the gate's one spelling). FIXTURE-DEFECT ported: these pins attached leg A's wrapper alone with
/// a zero `lc`, a statement `canon_chain::canon_payment_legs` refuses since step 4 (MEASURED red on 441b80a6a, ntest45). The bucket's
/// key word is the spent seed's (calibrated here), as the wallet reads it from the carrier's entry.
fn two_leg_absence(
    car: &crate::canon_carrier_core::CanonCarrier,
    w: &usdm_decider::whir_rec_block::SpendValidityWitness,
    nf: &[u8; 32],
    leaf: &crate::spend_frontier::Digest4,
) -> Vec<u8> {
    let (tl, ol) = (crate::canon_chain::to_lanes, crate::canon_chain::of_lanes);
    let (wrapper, end, now, r, epoch) = car.spend(0, tl(&w.lc_blind)).expect("leg A's wrapper proves");
    let binder = crate::spend_frontier::cm_bytes_to_root(nf).expect("canonical nullifier");
    let lc_a = ol(&usdm_agg::absence_ssa::leaf_commit(&tl(leaf), &tl(&binder), &tl(&w.lc_blind)));
    let beta = crate::canon_chain::tag_bucket(nf).expect("the spend's tag is in a bucket's form");
    let kw = u64::from(p3_field::PrimeField32::as_canonical_u32(&beta));
    assert_eq!(kw, usdm_decider::whir_rec_block::seed_key_word(&w.owner.seed), "CALIBRATION: the tag's bucket is the spent seed's key word");
    let (nf_b, blind_b, lc_b) = usdm_decider::whir_rec_block::dummy_leg_parts(&w.lc_blind, kw);
    let proof_b = car.spend_dummy(tl(&nf_b), beta, tl(&blind_b), r).expect("the dummy leg's wrapper proves");
    let a = crate::nf_sparse::CanonAbsence { proof: wrapper, end: ol(&end), now: ol(&now), r: ol(&r), epoch, window_of: [0; 32], lc: lc_a };
    let b = crate::nf_sparse::CanonAbsence { proof: proof_b, end: a.end, now: a.now, r: a.r, epoch, window_of: [0; 32], lc: lc_b };
    postcard::to_allocvec(&vec![a, b]).expect("encodes")
}

type History = Vec<(Block, u64)>;

fn fresh_peer_node(history: &History) -> Node {
    let mut peer_node = testnet_party_folding_at_tip();
    for (b, at) in history {
        let whole = crate::block::gossip_decode(&crate::block::gossip_encode(b)).expect("the envelope decodes");
        assert!(matches!(peer_node.ingest_block(whole, *at), RelayOutcome::Added(_)), "PRECONDITION: a peer grafts the producer's history");
    }
    peer_node
}

/// On `node_a`, under the stand-in: a funded, confirmed note; one production-shaped spend of it HELD in tree form and
/// laid in A's next block. Returns the history before the spend block, the spend block, its arrival time, the first
/// output and the FULL tx.
fn lay_one_tree_spend(node_a: &mut Node, seed: u64) -> (History, Block, u64, [u8; 32], PqTx) {
    let mut history: History = Vec::new();
    let mut ts = 5_000u64;
    let (note, cm) = Node::test_spendable_note(seed);
    let (funding, _) = node_a.carry_notes_in_a_block_for_test(ts, &note);
    history.push((funding, ts + 100));
    ts += 600;
    for i in 0..6u64 {
        if node_a.member_path_ready_for_test(&cm) {
            break;
        }
        let blk = node_a.produce(ts, Hash32::hash(&i.to_le_bytes()), Hash32::hash(b"tree-a")).expect("A produces an empty block");
        history.push((blk, ts + 100));
        ts += 600;
    }
    assert!(node_a.member_path_ready_for_test(&cm), "PRECONDITION: the note confirmed on the producer");
    let (mut tx, _nf) = node_a.production_spend_tx_for_test(&cm, seed).expect("the wallet-shaped spend builds");
    tx.membership_carrier.clear();
    tx.membership_tip.clear();
    let held = node_a.hold_for_aggregation(tx.clone(), usize::MAX);
    let crate::node::AggHold::Held(tree_id) = held else { panic!("⛔ the holder did not hold an honest pushed send: {held:?}") };
    assert!(node_a.mempool().get(&tx.id).is_none(), "⛔ the FULL send stayed pooled beside its tree form");
    assert!(node_a.mempool().get(&tree_id).is_some(), "⛔ the tree form is not pooled");
    let mut out = [0u8; 32];
    out.copy_from_slice(&tx.output_notes[..32]);
    let blk = node_a.produce(ts, Hash32::hash(b"tree-spend"), Hash32::hash(b"tree-a")).expect("A lays the tree-form spend's block");
    (history, blk, ts + 100, out, tx)
}

fn delivered(b: &Block) -> Block {
    crate::block::gossip_decode(&crate::block::gossip_encode(b)).expect("the envelope decodes")
}

/// ⭐ A-F213c/d's FIXTURE (lane eco, 2026-12-06) — A TREE-FORM BLOCK A REAL NODE STORED, AS SAVED BYTES. `lay_one_tree_spend` lays no
/// block in a test party today: its producer refuses ("[produce-refused] the block's ledgers did not finish (finish_block_ledgers) —
/// its 31 stated item(s)", MEASURED red on 9b5c8aaa7 and on the 08:25 build before A-F213b, in this file's own
/// `tree_a_peer_fed_only…` too). So these pins read one whole pruning-window entry of lap 5's cash rig (eco4, after pay, change and
/// tap): a block both rig nodes grafted, so its root io tied there, whose body carries a tree-form payment (a blob starting `AGT1`).
/// It is read by the node's one decode ([`crate::block_window::decode_entry`], side bodies and tables reinstalled), never a copy.
fn saved_tree_block() -> Block {
    let rel = "tests/fixtures/af213-tree-block-20261206/block.blk";
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = [dir.join("..").join(rel), dir.join(rel)].into_iter().find(|p| p.exists()).unwrap_or_else(|| panic!("the saved block {rel} is missing"));
    // O1-INFINITY-REVIEWED: a TEST reads one saved fixture file (one block, ~200 KB, fixed); no node authority is read back from storage
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("the saved block {}: {e}", path.display()));
    crate::block_window::decode_entry(&bytes).expect("the saved window entry decodes").block
}

/// A-F331. Observe the actual writer used by both memo lookups. A whole-block
/// temporary has the right bytes but cannot forward either original slice.
#[test]
fn parts_carried_streams_the_original_columns_and_preserves_the_length_framed_bytes() {
    struct Watch<'a> {
        fields: [&'a [u8]; 2],
        direct: usize,
        bytes: Vec<u8>,
    }
    impl std::io::Write for Watch<'_> {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.fields.iter().any(|field| std::ptr::eq(*field, data)) {
                self.direct += data.len();
            }
            self.bytes.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut block = saved_tree_block();
    for len in [None, Some(0), Some(127), Some(128), Some(8191), Some(8192), Some(8193), Some(131_072)] {
        if let Some(n) = len {
            block.pair_notes = vec![19; n];
            block.oli_tags = vec![41; n + 1];
        }
        let reference = postcard::to_allocvec(&block).expect("the saved block encodes");
        let mut watch = Watch { fields: [&block.pair_notes, &block.oli_tags], direct: 0, bytes: Vec::new() };
        super::write_parts_carried(&block, &mut watch).expect("the memo prefix encodes");
        assert_eq!(watch.bytes[..8], (reference.len() as u64).to_le_bytes());
        assert!(watch.bytes[8..] == reference);
        let mut short = vec![0_u8; watch.bytes.len() - 1];
        assert!(super::write_parts_carried(&block, short.as_mut_slice()).is_none(), "a truncated prefix cannot become a memo key");
        if len == Some(131_072) {
            eprintln!("memo prefix {} bytes, direct {} bytes from two original fields", watch.bytes.len(), watch.direct);
            assert_eq!(watch.direct, block.pair_notes.len() + block.oli_tags.len());
        }
    }
}

/// ⭐ A-F213c (lane eco, 2026-12-06) — THE FOLD PARTS ARE REMEMBERED AS EXACTLY THE BUILDER'S, AT EVERY INDEX, AND ONLY FOR THE SAME
/// CONTENT. A real tree-form block ([`saved_tree_block`]): the parts read through the memo equal the builder's at three indexes, on
/// the first (filling) read and the second (remembered) one. CONTROL: the same block without its body (`tx_bodies` is serde-skipped,
/// so neither the id nor the encoding sees it) is another key and answers its OWN parts, which differ — a key that left the body
/// out answers the whole block's remembered parts for it, and this pin is red. And each serde-skipped field moves the key.
#[test]
fn af213c_the_fold_parts_are_remembered_as_exactly_the_builders_at_every_index() {
    {
        let blk = saved_tree_block();
        assert!(!crate::node::solstice_block_statements(&blk).is_empty(), "PRECONDITION: the saved block carries a tree-form payment");
        let built = Node::solstice_block_parts_uncached(&blk, 0).expect("the tree-form block has fold parts");
        assert!(built.iter().any(|p| !p.payments.is_empty()), "PRECONDITION: the block's parts carry its payment");
        for index in [0u64, 7, 1 << 40] {
            let want = Node::solstice_block_parts_uncached(&blk, index);
            assert_eq!(Node::solstice_block_parts(&blk, index), want, "⛔ the parts read at index {index} are not the builder's");
            assert_eq!(Node::solstice_block_parts(&blk, index), want, "⛔ the remembered parts at index {index} are not the builder's");
        }
        // CONTROL: the block without its body
        let mut bare = blk.clone();
        bare.tx_bodies.clear();
        assert_eq!(bare.id(), blk.id(), "PRECONDITION: the body is not bound into the id");
        let bare_want = Node::solstice_block_parts_uncached(&bare, 0);
        assert_ne!(bare_want, Node::solstice_block_parts_uncached(&blk, 0), "PRECONDITION: without its body the block's parts differ");
        assert_eq!(Node::solstice_block_parts(&bare, 0), bare_want, "⛔ the block without its body answered the whole block's remembered parts");
        // every serde-skipped field moves the key
        let k = crate::node::parts_content_key(&blk);
        assert!(k.is_some(), "the block encodes");
        let mut moved: Vec<(&str, Option<[u8; 32]>)> = Vec::new();
        let mut x = blk.clone();
        x.output_notes.push(1);
        moved.push(("output_notes", crate::node::parts_content_key(&x)));
        let mut x = blk.clone();
        x.cover_key = Some(x.cover_key.map_or([9u8; 32], |mut c| {
            c[0] ^= 1;
            c
        }));
        moved.push(("cover_key", crate::node::parts_content_key(&x)));
        let mut x = blk.clone();
        x.wide_objects.push(vec![1]);
        moved.push(("wide_objects", crate::node::parts_content_key(&x)));
        let mut x = blk.clone();
        x.tx_bodies.push(vec![1]);
        moved.push(("tx_bodies", crate::node::parts_content_key(&x)));
        let mut x = blk.clone();
        x.agg_tables.push(vec![1]);
        moved.push(("agg_tables", crate::node::parts_content_key(&x)));
        let mut x = blk.clone();
        x.da_fronts.push(1);
        moved.push(("da_fronts", crate::node::parts_content_key(&x)));
        let mut x = blk.clone();
        x.part_ties.clear();
        x.pair_notes.push(1);
        moved.push(("a serde-carried field (pair_notes)", crate::node::parts_content_key(&x)));
        for (f, kx) in moved {
            assert_ne!(kx, k, "⛔ a changed {f} keeps the key");
        }
    }
}

/// ⭐ A-F213d (lane eco, 2026-12-06) — A PASSING ROOT-IO TIE IS REMEMBERED ONLY FOR THE SAME BLOCK AND THE SAME STATEMENTS. A real
/// tree-form block ([`saved_tree_block`]) whose tie passes: the memoized verdict passes on the first (filling) and the second
/// (remembered) read. CONTROLS, each refused by the computation itself (PRECONDITION) and so refused through the memo: the same
/// block with one statement's fee changed (a memo keyed on the block alone answers the remembered pass, and this pin is red), and
/// the same statements against the block with a second aggregate table (another content key).
#[test]
fn af213d_a_passing_tie_is_remembered_only_for_the_same_block_and_statements() {
    {
        let blk = saved_tree_block();
        let sts = crate::node::solstice_block_statements(&blk);
        assert!(!sts.is_empty(), "PRECONDITION: the block carries a tree-form statement");
        assert_eq!(crate::node::solstice_root_io_tie_refusal_uncached(&blk, &sts), None, "PRECONDITION: the block's tie passes");
        assert_eq!(crate::node::solstice_root_io_tie_refusal(&blk, &sts), None, "⛔ the tie read through the memo refused a passing block");
        assert_eq!(crate::node::solstice_root_io_tie_refusal(&blk, &sts), None, "⛔ the remembered tie refused a passing block");
        // CONTROL 1: the same block, one statement changed
        let mut lie = sts.clone();
        lie[0].fee ^= 1;
        let want = crate::node::solstice_root_io_tie_refusal_uncached(&blk, &lie);
        assert!(want.is_some(), "PRECONDITION: a changed statement does not tie");
        assert_eq!(crate::node::solstice_root_io_tie_refusal(&blk, &lie), want, "⛔ a changed statement was answered the remembered pass");
        // CONTROL 2: the same statements, the block with a second aggregate table
        let mut two = blk.clone();
        two.agg_tables.push(vec![1]);
        let want = crate::node::solstice_root_io_tie_refusal_uncached(&two, &sts);
        assert!(want.is_some(), "PRECONDITION: a block with two tables does not tie");
        assert_eq!(crate::node::solstice_root_io_tie_refusal(&two, &sts), want, "⛔ a changed block was answered the remembered pass");
        // and the passing block still passes after the refusals (they were never remembered over it)
        assert_eq!(crate::node::solstice_root_io_tie_refusal(&blk, &sts), None, "⛔ the passing block's tie changed after a refusal");
    }
}

// TWO-PARTY-REVIEWED: A-F213H's gate pin (lane eco, 2026-12-07): a new test; it weakens, deletes or rewrites no assertion.
/// ⛔ A-F213H (lane eco, 2026-12-07) — A STEP WHOSE ROOT NO OFF-LOCK PASS VERIFIED WAITS FOR ITS WARM JOB, THEN APPLIES. A real
/// tree-form block ([`saved_tree_block`]) held whole and unfolded: with the gate off (a node no runtime polls) the ready check
/// passes it (PRECONDITION: nothing else holds this step); with the gate on it holds the step, names the block for the runtime's
/// warm job, and records NO fold wait (the warm wait never escalates to a jump); once the block is noted warmed the step passes
/// and nothing is asked again. CONTROL: a block with no single root is never held (nothing to verify). BOUND: past
/// `ROOT_WARMED_MAX` later ids the warmed block's id is dropped and the step is held again (one more warm, never a decision).
/// RED FIRST: `cold_root_members` answering empty (the gate removed) lets the cold step through, and this pin is red.
#[test]
fn af213h_a_step_whose_root_no_off_lock_pass_verified_waits_for_its_warm_job() {
    let mut blk = saved_tree_block();
    blk.credit_set.clear(); // the rig's sealed credit set has no key in a test party; the root gate is what this pin judges
    assert_eq!(blk.agg_tables.len(), 1, "PRECONDITION: the saved block carries one root");
    let id = blk.id();
    let mut node = testnet_party_folding_at_tip();
    node.push_unfolded_for_test(blk.clone());
    assert!(node.fold_step_ready(&[id]), "PRECONDITION: with the gate off nothing else holds this step");
    assert!(node.take_root_warm_wanted().is_empty(), "⛔ a node no runtime polls asked for a warm job");
    node.set_root_warm_gate(true);
    let wait_before = node.fold_wait_on;
    assert!(!node.fold_step_ready(&[id]), "⛔ a step whose root no off-lock pass verified went on to verify it under the lock");
    assert_eq!(node.take_root_warm_wanted(), vec![id], "⛔ the cold member was not asked for");
    assert_eq!(node.fold_wait_on, wait_before, "⛔ the warm wait was recorded as a fold wait (it would escalate to a jump)");
    node.note_root_warmed(id);
    assert!(node.fold_step_ready(&[id]), "⛔ a step whose root was warmed is still held");
    assert!(node.take_root_warm_wanted().is_empty(), "⛔ a warmed member was asked for again");
    // CONTROL: a block with no single root has nothing to warm and is never held
    let mut bare = blk.clone();
    bare.agg_tables.clear();
    let mut other = testnet_party_folding_at_tip();
    other.push_unfolded_for_test(bare);
    other.set_root_warm_gate(true);
    assert!(other.fold_step_ready(&[id]), "⛔ a block with no single root was held for a warm job");
    assert!(other.take_root_warm_wanted().is_empty(), "⛔ a block with no single root was asked for");
    // BOUND: the warmed ids are kept to `ROOT_WARMED_MAX`, the oldest dropped first
    for i in 0..Node::ROOT_WARMED_MAX {
        node.note_root_warmed(Hash32::hash(&(i as u64).to_le_bytes()));
    }
    assert!(!node.root_warmed(&id), "⛔ the warmed ids grew past ROOT_WARMED_MAX");
    assert_eq!(node.root_warmed.1.len(), Node::ROOT_WARMED_MAX, "⛔ the warmed ids' order and set disagree on the bound");
    assert!(!node.fold_step_ready(&[id]), "⛔ a block whose warmed id was dropped was let through cold");
}

/// ⛔⛔⛔ A ROOT THE TREE DID NOT MAKE IS REFUSED: a block whose tree-form payment rides a STAND-IN root (made under the
/// test-only stand-in, which proves nothing) is judged by a peer WITHOUT the stand-in — by the real tree
/// (`usdm_agg::tree_ssa::verify_root`), as every node of this build judges — and enters no peer, nor does its payment.
#[test]
fn tree_a_block_whose_root_the_tree_did_not_make_is_refused_by_every_peer() {
    let mut node_a = testnet_party_folding_at_tip();
    let (history, blk, at, out, _tx) = crate::agg_root::with_plumbing_stand_in(|| lay_one_tree_spend(&mut node_a, 2201));
    let mut node_b = fresh_peer_node(&history);
    let got = node_b.ingest_block(delivered(&blk), at);
    assert!(
        !matches!(got, RelayOutcome::Added(_) | RelayOutcome::Buffered { .. }),
        "⛔⛔⛔ a peer of this build grafted a block whose payment no proof it can check established: {got:?}"
    );
    assert!(!node_b.holds_record_with_cm(&out), "⛔⛔⛔ a peer holds a payment whose carriers nobody verified to it");
}

/// ⭐ THE HONEST PATH'S PLUMBING (stand-in): the holder's block carries the payment as a TREE-FORM body — no carrier,
/// a 36-byte blob that is the tree tag and its own statement's commitment, a new id that is that blob's — and exactly
/// one root; the hashed block carries neither; the envelope delivers both; a peer that never saw the payment derives
/// the statement itself, judges the root over it, grafts the block and holds the payment. Prints the bytes a peer pulls.
#[test]
fn tree_a_peer_fed_only_the_block_derives_the_statement_judges_the_root_and_holds_the_payment() {
    crate::agg_root::with_plumbing_stand_in(|| {
        let mut node_a = testnet_party_folding_at_tip();
        let (history, blk, at, out, tx) = lay_one_tree_spend(&mut node_a, 2202);
        assert_eq!(blk.tx_bodies.len(), 1, "⛔ the block does not carry its stated spend");
        let body = crate::chain_object::decode_exact::<PqTx>(&blk.tx_bodies[0]).expect("the carried body is a transaction");
        assert!(crate::spend_evidence::is_tree_form(&body), "⛔ the carried body is not the tree form");
        assert!(body.member_carrier.is_empty() && body.spend_or_decoy.is_empty() && body.blob.len() == 36, "⛔ a tree-form body carries a carrier");
        assert_eq!(body.blob[4..], crate::spend_evidence::tree_statement_commit(&body), "the blob is its own statement's commitment");
        assert_ne!(body.id, tx.id, "the tree-form body has its own id");
        assert_eq!(body.id, PqTx::content_id(&body.blob), "the tree-form body's id is its own blob's");
        assert_eq!((&body.nullifiers, &body.output_notes), (&tx.nullifiers, &tx.output_notes), "the payment itself is unchanged");
        assert_eq!(blk.agg_tables.len(), 1, "⛔ the block does not carry exactly one root");
        eprintln!(
            "[tree-node] a payment on the envelope: full {} B → tree-form body {} B + one root of {} B (the stand-in's; the real root's size is lane agg's to measure)",
            postcard::to_allocvec(&tx).expect("encodes").len(),
            blk.tx_bodies[0].len(),
            blk.agg_tables[0].len()
        );
        let bare: Block = postcard::from_bytes(&postcard::to_allocvec(&blk).expect("the hashed block encodes")).expect("decodes");
        assert!(bare.agg_tables.is_empty() && bare.tx_bodies.is_empty(), "⛔ the hashed block carries a body or a root");
        let whole = delivered(&blk);
        assert_eq!((&whole.agg_tables, &whole.tx_bodies), (&blk.agg_tables, &blk.tx_bodies), "the envelope delivers the root and the body");
        let mut node_b = fresh_peer_node(&history);
        assert!(node_b.mempool().get(&tx.id).is_none() && node_b.mempool().get(&body.id).is_none(), "PRECONDITION: the peer never saw the payment");
        let outcome = node_b.ingest_block(whole, at);
        assert!(matches!(outcome, RelayOutcome::Added(_)), "⛔ the peer refused an honest tree-form block: {outcome:?}");
        assert!(node_b.holds_record_with_cm(&out), "⛔ node B does not hold the tree-form payment");
        assert!(node_a.holds_record_with_cm(&out), "CONTROL: the holder holds it too");
    });
}

/// ⭐⭐ THE LYING PRODUCER, at the node's own rules (stand-in): each block is RE-SEALED and RE-MINED by its producer, so
/// its id commits every lie and no copy check stands in the way. CONTROL: the honest block re-sealed and re-mined
/// unchanged enters. Refused, each by a fresh peer that then holds nothing: another block's root; no root; two roots;
/// one root byte moved; a tree-form body that carries a carrier after all; a body whose blob is not its own statement's
/// commitment; the tree-form body replaced by its FULL twin (a copy the block does not name).
#[test]
fn tree_a_producer_that_seals_a_root_that_is_not_its_payments_is_refused_by_every_peer() {
    crate::agg_root::with_plumbing_stand_in(|| {
        let mut node_a = testnet_party_folding_at_tip();
        let (history, blk, at, out, tx) = lay_one_tree_spend(&mut node_a, 2203);
        let mut other_node = testnet_party_folding_at_tip();
        let (_, other_blk, _, _, _) = lay_one_tree_spend(&mut other_node, 2204);
        assert_ne!(other_blk.agg_tables, blk.agg_tables, "CALIBRATION: two payments have two roots");
        let body = crate::chain_object::decode_exact::<PqTx>(&blk.tx_bodies[0]).expect("a transaction");
        let sealed = |f: &dyn Fn(&mut Block)| -> Block {
            let mut b = blk.clone();
            f(&mut b);
            b.seal_transitions_root();
            super::tests::mine_fixture_block(&mut b);
            b
        };
        let with_body = |b: &mut Block, t: &PqTx| {
            b.tx_ids.iter_mut().filter(|i| **i == body.id).for_each(|i| *i = t.id);
            b.tx_bodies = vec![postcard::to_allocvec(t).expect("encodes")];
        };
        let mut peer = fresh_peer_node(&history);
        let got = peer.ingest_block(delivered(&sealed(&|_| {})), at);
        assert!(matches!(got, RelayOutcome::Added(_)), "CALIBRATION: the honest block re-sealed and re-mined must enter: {got:?}");
        assert!(peer.holds_record_with_cm(&out), "CALIBRATION: and deliver the payment");
        let lies: Vec<(&str, Block)> = vec![
            ("the producer sealed another block's root", sealed(&|b| b.agg_tables = other_blk.agg_tables.clone())),
            ("the producer sealed its tree-form payment with no root", sealed(&|b| b.agg_tables.clear())),
            ("the producer sealed two roots", sealed(&|b| b.agg_tables.push(blk.agg_tables[0].clone()))),
            ("the producer moved one byte of the root", sealed(&|b| b.agg_tables[0][0] ^= 1)),
            ("the producer sealed a tree-form body that carries a carrier after all", sealed(&|b| {
                let mut t = body.clone();
                t.member_carrier = tx.member_carrier.clone();
                with_body(b, &t);
            })),
            ("the producer sealed a body whose blob is not its own statement's commitment", sealed(&|b| {
                let mut t = body.clone();
                t.blob[35] ^= 1;
                t.id = PqTx::content_id(&t.blob);
                with_body(b, &t);
            })),
            ("the tree-form body replaced by its FULL twin", {
                let mut b = blk.clone();
                b.tx_bodies = vec![postcard::to_allocvec(&tx).expect("encodes")];
                b
            }),
        ];
        for (what, lie) in lies {
            let mut node_b = fresh_peer_node(&history);
            let got = node_b.ingest_block(delivered(&lie), at);
            eprintln!("[tree-node] {what}: {got:?}");
            assert!(
                !matches!(got, RelayOutcome::Added(_) | RelayOutcome::Buffered { .. }),
                "⛔⛔⛔ a peer grafted a block whose root is not its payments' — {what}: {got:?}"
            );
            assert!(!node_b.holds_record_with_cm(&out), "⛔⛔⛔ a peer holds a payment no root established — {what}");
        }
    });
}

/// ⭐ THE HYBRID NEVER HOLDS WHAT IT CANNOT PROVE: no room, nothing held (the send then takes today's path); a pushed
/// send that is not an ordinary send (no member leg) is never held; with room the same send is held in tree form and
/// the full send leaves the pool. Carried over from milestone 1's room pin when its core form was deleted (2026-11-16).
#[test]
fn tree_the_holder_holds_only_what_its_room_covers() {
    let mut node_a = testnet_party_folding_at_tip();
    let (note, cm) = Node::test_spendable_note(2204);
    let mut ts = 5_000u64;
    let _ = node_a.carry_notes_in_a_block_for_test(ts, &note);
    ts += 600;
    for i in 0..6u64 {
        if node_a.member_path_ready_for_test(&cm) {
            break;
        }
        let _ = node_a.produce(ts, Hash32::hash(&i.to_le_bytes()), Hash32::hash(b"tree-room"));
        ts += 600;
    }
    let (mut tx, _nf) = node_a.production_spend_tx_for_test(&cm, 2204).expect("the wallet-shaped spend builds");
    tx.membership_carrier.clear();
    tx.membership_tip.clear();
    assert_eq!(node_a.hold_for_aggregation(tx.clone(), 0), crate::node::AggHold::NotHeld, "⛔ held with no room");
    assert!(node_a.mempool().get(&tx.id).is_none(), "⛔ a refused hold pooled the send (the caller's ordinary path pools it)");
    let mut framed = tx.clone();
    framed.member_carrier.clear();
    assert_eq!(node_a.hold_for_aggregation(framed, usize::MAX), crate::node::AggHold::NotHeld, "⛔ held a send with no member leg");
    let held = node_a.hold_for_aggregation(tx.clone(), usize::MAX);
    let crate::node::AggHold::Held(tree_id) = held else { panic!("CONTROL: with room the same send is held — {held:?}") };
    assert!(node_a.mempool().get(&tx.id).is_none(), "⛔ the FULL send stayed pooled beside its tree form");
    let pooled = node_a.mempool().get(&tree_id).expect("the tree form is pooled");
    assert!(crate::spend_evidence::is_tree_form(pooled), "⛔ the held form is not the tree form");
}

/// The room rule's arithmetic is the tree's own: `agg_root::merges_for(k)` is the number of merges in
/// `usdm_agg::tree_ssa::tree_of(k)` (a merge of one child counts: it is proved like any other), for every k a hold admits.
#[test]
fn tree_merges_for_counts_the_canonical_trees_merges() {
    fn count(t: &usdm_agg::tree_ssa::Tree) -> usize {
        match t {
            usdm_agg::tree_ssa::Tree::Leaf(_) | usdm_agg::tree_ssa::Tree::Ledger(_) => 0,
            usdm_agg::tree_ssa::Tree::Merge(cs) => 1 + cs.iter().map(count).sum::<usize>(),
        }
    }
    for k in 1..=crate::node::AGG_HOLD_MAX {
        let t = usdm_agg::tree_ssa::tree_of(k).expect("a tree");
        assert_eq!(crate::agg_root::merges_for(k), count(&t), "⛔ merges_for({k}) is not the canonical tree's merge count");
    }
    // CONTROL under the level arities (`tree_ssa::LEVEL_LOG_ARITY` = [4, 1] since FAN8/FAN16, 407b0d5f1): up to 16 leaves are ONE merge,
    // 17 are two leaf merges (16 + 1) under one binary merge. (The binary-tree control (0, 1, 3) was red since that change: stale, as t4.)
    assert_eq!(
        (crate::agg_root::merges_for(1), crate::agg_root::merges_for(2), crate::agg_root::merges_for(3), crate::agg_root::merges_for(17)),
        (0, 1, 1, 3),
        "CONTROL: the shapes the pins prove"
    );
}

/// ⭐⭐⭐ A-F114 (B′) — A TREE-FORM PAYMENT UNDER THE CONSTANT CHAIN, ON TWO PARTIES, BY THE REAL TREE. The switch on for this
/// thread; a note funded on both parties and one span of records after it; the production spend of it, its member leg
/// dropped, its blinded wrapper (the production `CanonCarrier` over A's window) attached; A holds it for aggregation, so it
/// rides A's block as a TREE-FORM body (no carrier, its wrapper's END only) under A's REAL root (the canon leaf verifies the
/// wrapper in circuit, `usdm_agg::tree_ssa` t9). B is fed the block as a peer, admits it at its own door (the root over the
/// statements it derives), and both parties fold it by the ROOT-PROVEN path (the fold re-checks the roots, then judges the
/// nullifier by its window): the nullifier is a tag of both windows.
#[test]
fn af114_under_the_switch_a_tree_form_payment_folds_on_two_parties_by_its_root() {
    crate::params::set_canon_live_for_test(Some(true));
    let seed = 2_301u64;
    let mut a = testnet_party_folding_at_tip();
    let mut b = testnet_party_folding_at_tip();
    let mut ts = 5_000u64;
    let (note, cm) = Node::test_spendable_note(seed);
    let (funding, _) = a.carry_notes_in_a_block_for_test(ts, &note);
    assert!(matches!(b.ingest_block(delivered(&funding), ts + 100), RelayOutcome::Added(_)), "PRECONDITION: B grafts the funding");
    let _ = a.fold_canonical_records();
    let _ = b.fold_canonical_records();
    ts += 600;
    let mut step = |a: &mut Node, b: &mut Node, ts: &mut u64, tag: &[u8]| {
        let blk = a.produce(*ts, Hash32::hash(tag), Hash32::hash(b"af114-tree")).expect("A produces");
        let got = b.ingest_block(delivered(&blk), *ts + 100);
        assert!(matches!(got, RelayOutcome::Added(_)), "⛔ B refused A's block: {got:?}");
        let _ = a.fold_canonical_records();
        let _ = b.fold_canonical_records();
        *ts += 600;
    };
    // the record that made the note, then one span after it
    let leaf = crate::spend_frontier::note_leaf_of(&cm);
    let span = crate::canon_carrier_core::EPOCH;
    let mut made: Option<(u64, crate::spend_frontier::Digest4)> = None;
    for k in 0..400u64 {
        if made.is_none() {
            let ring = a.canon_recent.range(0, crate::canon_chain::CANON_RECENT_RECORDS);
            if let Some(i) = ring.iter().position(|(_, _, _, l, _)| l.contains(&leaf)) {
                let before = if i > 0 { ring[i - 1].1 } else { crate::canon_chain::genesis() };
                made = Some((ring[i].0, before));
            }
        }
        if let Some((m, _)) = made {
            if a.canon_recent.range(m, span).len() == span {
                break;
            }
        }
        step(&mut a, &mut b, &mut ts, &k.to_le_bytes());
    }
    let (made_ord, start_end) = made.expect("⛔ CALIBRATION: no record in A's window outputs the funded note's commitment");
    let recs = a.canon_recent.range(made_ord, span);
    assert_eq!(recs.len(), span, "⛔ A's window never held a span after the note's record");
    // the production spend, its member leg dropped, its wrapper attached
    let w = Node::test_spend_witness(seed);
    let (mut tx, nf) = a.production_spend_tx_for_test(&cm, seed).expect("the wallet-shaped spend builds");
    tx.membership_carrier.clear();
    tx.membership_tip.clear();
    tx.member_carrier.clear();
    tx.member_tuple.clear();
    let mut car = crate::canon_carrier_core::CanonCarrier::starting_at(crate::canon_chain::to_lanes(&start_end), made_ord);
    car.pending = vec![(crate::canon_chain::tag_lanes(&nf), crate::canon_chain::to_lanes(&leaf), crate::canon_chain::tag_bucket(&nf).unwrap_or_default())];
    for (ord, _, tags, leaves, _) in &recs {
        car.absorb(*ord, &crate::canon_chain::record(tags, leaves, *ord)).expect("the carrier follows the window");
    }
    tx.nullifier_absence = vec![crate::nf_sparse::NfAbsenceWitness { proof: two_leg_absence(&car, &w, &nf, &leaf), ..Default::default() }];
    let held = a.hold_for_aggregation(tx.clone(), usize::MAX);
    let crate::node::AggHold::Held(tree_id) = held else { panic!("⛔ A did not hold the switch-form payment for the tree: {held:?}") };
    let body = a.mempool().get(&tree_id).expect("⛔ the tree form is not pooled").clone();
    assert!(
        crate::nf_sparse::canon_wrappers(body.nullifier_absence.first().expect("the body keeps its wrapper's end")).iter().all(|c| c.proof.is_empty()),
        "⛔ the tree-form body carries the wrapper's bytes"
    );
    for k in 0..(a.params().record_fold_depth + 3) {
        step(&mut a, &mut b, &mut ts, &(50_000 + k).to_le_bytes());
    }
    for (who, n) in [("A", &a), ("B", &b)] {
        assert!(n.canon_recent.holds(&nf), "⛔ {who}'s canonical chain does not carry the tree-form payment's nullifier: it did not fold");
    }
    crate::params::set_canon_live_for_test(None);
}

/// ⛔⛔⛔ A-F114 RED TEAM — A DOUBLE SPEND OF ONE NOTE IN TWO CONCURRENT BLOCKS UNDER THE CONSTANT CHAIN. Two valid spends of the
/// SAME note (one witness, two output sets: `production_spend_tx_for_test`'s salt moves only the outputs), each carrying the
/// note's real wrapper at the same end; A pools one, B pools the other, and both produce on the SAME parent (concurrent
/// blocks, the DAG's width). Both blocks enter both parties. REFUSED when: the nullifier is spent on both parties, EXACTLY
/// ONE of the two spends' outputs is credited, and both parties credit the SAME one (the canonically first fold spends the
/// note; the second spend reads "spent after its end" and loses). Anything else is a double spend.
#[test]
fn af114_red_a_double_spend_in_two_concurrent_blocks_under_the_switch_pays_once_on_both_parties() {
    red_double_spend_concurrent(true);
}

/// The same attack on TODAY's chain (the switch off, the spent set and member legs): the control that tells a defect the
/// switch adds from one it inherits.
#[test]
fn af114_red_control_a_double_spend_in_two_concurrent_blocks_without_the_switch() {
    red_double_spend_concurrent(false);
}

fn red_double_spend_concurrent(switch: bool) {
    crate::params::set_canon_live_for_test(Some(switch));
    let seed = 2_401u64;
    let mut a = testnet_party_folding_at_tip();
    let mut b = testnet_party_folding_at_tip();
    let mut ts = 5_000u64;
    let (note, cm) = Node::test_spendable_note(seed);
    let (funding, _) = a.carry_notes_in_a_block_for_test(ts, &note);
    assert!(matches!(b.ingest_block(delivered(&funding), ts + 100), RelayOutcome::Added(_)), "PRECONDITION: B grafts the funding");
    let _ = a.fold_canonical_records();
    let _ = b.fold_canonical_records();
    ts += 600;
    let mut step = |a: &mut Node, b: &mut Node, ts: &mut u64, tag: &[u8]| {
        let blk = a.produce(*ts, Hash32::hash(tag), Hash32::hash(b"af114-red")).expect("A produces");
        let got = b.ingest_block(delivered(&blk), *ts + 100);
        assert!(matches!(got, RelayOutcome::Added(_)), "⛔ B refused A's block: {got:?}");
        let _ = a.fold_canonical_records();
        let _ = b.fold_canonical_records();
        *ts += 600;
    };
    let leaf = crate::spend_frontier::note_leaf_of(&cm);
    let span = crate::canon_carrier_core::EPOCH;
    let mut made: Option<(u64, crate::spend_frontier::Digest4)> = None;
    for k in 0..400u64 {
        if made.is_none() {
            let ring = a.canon_recent.range(0, crate::canon_chain::CANON_RECENT_RECORDS);
            if let Some(i) = ring.iter().position(|(_, _, _, l, _)| l.contains(&leaf)) {
                made = Some((ring[i].0, if i > 0 { ring[i - 1].1 } else { crate::canon_chain::genesis() }));
            }
        }
        if let Some((m, _)) = made {
            if a.canon_recent.range(m, span).len() == span {
                break;
            }
        }
        step(&mut a, &mut b, &mut ts, &k.to_le_bytes());
    }
    let (made_ord, start_end) = made.expect("⛔ CALIBRATION: no record outputs the funded note");
    let recs = a.canon_recent.range(made_ord, span);
    // the two spends of ONE note, each with the note's wrapper
    let w = Node::test_spend_witness(seed);
    let mut spend = |salt: u64| -> (PqTx, [u8; 32]) {
        let (mut tx, nf) = a.production_spend_tx_for_test(&cm, salt).expect("the wallet-shaped spend builds");
        tx.membership_carrier.clear();
        tx.membership_tip.clear();
        if switch {
            tx.member_carrier.clear();
            tx.member_tuple.clear();
        }
        (tx, nf)
    };
    let (mut tx1, nf) = spend(1);
    let (mut tx2, nf2) = spend(2);
    assert_eq!(nf, nf2, "PRECONDITION: the two spends spend ONE note (one nullifier)");
    assert_ne!(tx1.output_notes, tx2.output_notes, "PRECONDITION: the two spends pay different outputs");
    let mut car = crate::canon_carrier_core::CanonCarrier::starting_at(crate::canon_chain::to_lanes(&start_end), made_ord);
    car.pending = vec![(crate::canon_chain::tag_lanes(&nf), crate::canon_chain::to_lanes(&leaf), crate::canon_chain::tag_bucket(&nf).unwrap_or_default())];
    for (ord, _, tags, leaves, _) in &recs {
        car.absorb(*ord, &crate::canon_chain::record(tags, leaves, *ord)).expect("the carrier follows the window");
    }
    let witness = vec![crate::nf_sparse::NfAbsenceWitness { proof: two_leg_absence(&car, &w, &nf, &leaf), ..Default::default() }];
    if switch {
        tx1.nullifier_absence = witness.clone();
        tx2.nullifier_absence = witness;
    }
    let out = |tx: &PqTx| -> [u8; 32] { tx.output_notes[..32].try_into().expect("an output") };
    let (o1, o2) = (out(&tx1), out(&tx2));
    assert!(a.ingest_tx(tx1).is_ok(), "⛔ A's pool refused spend 1");
    assert!(b.ingest_tx(tx2).is_ok(), "⛔ B's pool refused spend 2");
    // two CONCURRENT blocks on one parent, each carrying its own spend of the note
    let ba = a.produce(ts, Hash32::hash(b"red-a"), Hash32::hash(b"af114-red-a")).expect("A produces its block");
    let bb = b.produce(ts + 1, Hash32::hash(b"red-b"), Hash32::hash(b"af114-red-b")).expect("B produces its block");
    let _ = a.ingest_block(delivered(&bb), ts + 200);
    let _ = b.ingest_block(delivered(&ba), ts + 200);
    let _ = a.fold_canonical_records();
    let _ = b.fold_canonical_records();
    ts += 600;
    for k in 0..(a.params().record_fold_depth + 3) {
        step(&mut a, &mut b, &mut ts, &(60_000 + k).to_le_bytes());
    }
    if switch {
        for (who, n) in [("A", &a), ("B", &b)] {
            assert!(n.canon_recent.holds(&nf), "⛔ {who} never spent the note at all");
        }
    }
    // ⭐ A-F114 U3 (docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md U3) — under the switch, what each party CREDITED is consensus state:
    // the output leaf a record of its canonical window carries (a loser's notes leave the row before the record steps the
    // chain), and the two parties' chains must be ONE chain (index, end, nothing missing). `holds_record_with_cm` read only the
    // DA rows a node holds, so a node without a row read "not credited" whatever its fold decided.
    if switch {
        for (who, n) in [("A", &a), ("B", &b)] {
            assert_eq!(n.canon_missing, 0, "⛔ {who} folded a record whose tags or leaves it did not hold");
        }
        assert_eq!((a.canon_index, a.canon_c), (b.canon_index, b.canon_c), "⛔⛔⛔ A SPLIT: the parties' canonical chains differ");
    }
    let in_window = |n: &Node, o: &[u8; 32]| {
        let leaf = crate::spend_frontier::note_leaf_of(o);
        n.canon_recent.range(0, usize::MAX).iter().any(|(_, _, _, l, _)| l.contains(&leaf))
    };
    let paid = |n: &Node| {
        if switch {
            (in_window(n, &o1), in_window(n, &o2))
        } else {
            (n.holds_record_with_cm(&o1), n.holds_record_with_cm(&o2))
        }
    };
    let (pa, pb) = (paid(&a), paid(&b));
    eprintln!("[af114-red] switch {switch}: credited on A (spend 1, spend 2) = {pa:?}, on B = {pb:?}");
    assert!(!(pa.0 && pa.1), "⛔⛔⛔ DOUBLE SPEND on A: both spends of one note credited");
    assert!(!(pb.0 && pb.1), "⛔⛔⛔ DOUBLE SPEND on B: both spends of one note credited");
    assert!(pa.0 || pa.1, "⛔ neither spend credited on A (a spend that pays nothing burned the note)");
    assert_eq!(pa, pb, "⛔ the parties credit DIFFERENT spends of one note (a split)");
    crate::params::set_canon_live_for_test(None);
}

/// ⭐ A-F114 UPGRADE (U2, docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md) — A JOINER UNDER THE SWITCH STANDS ON THE VOUCHED
/// CANONICAL CHAIN. Its bundle commits `(index, end, window digest, counters)` in the state the 32 mined vouchers vouch; the
/// joiner installs the index and end, PULLS the window run by run from a peer, checking each record link by link back from
/// the vouched end, and only then folds; from there it keeps ONE chain with its peer. Two tamper arms: a bundle whose
/// canonical end was edited is refused at the join door, and a page with one record edited is refused by the pull.
/// RED before U2: the joiner started at `canon_c = genesis`, index 0, and every record it folded left its peer's chain.
#[test]
fn af114_upgrade_a_joiner_under_the_switch_pulls_the_vouched_window_and_keeps_one_chain_with_its_peer() {
    crate::params::set_canon_live_for_test(Some(true));
    let mut a = testnet_party_folding_at_tip();
    let resp = a.serve_production_bundle_for_test(5_000, "u2-join");
    let crate::protocol::WireMsg::SyncResponse(wire) = &resp else { unreachable!() };
    let bundle = crate::sync::SyncBundle::from_wire(wire).expect("the bundle decodes");
    let vouched = bundle.nullifier.canon;
    assert!(vouched.index > 0, "CALIBRATION: the served state stands past record 0 (index {})", vouched.index);
    // TAMPER 1: a bundle whose canonical end was edited is not adopted
    let mut forged = bundle.clone();
    forged.nullifier.canon.c[0] ^= 1;
    let mut d = testnet_party_folding_at_tip();
    let got = d.handle_sync_response(&crate::protocol::WireMsg::SyncResponse(forged.to_wire()));
    assert!(!matches!(got, Some(AdoptOutcome::Adopted(_))), "⛔ a bundle with a forged canonical end was adopted: {got:?}");
    let mut c = testnet_party_folding_at_tip();
    let outcome = c.handle_sync_response(&resp);
    assert!(matches!(outcome, Some(AdoptOutcome::Adopted(_))), "PRECONDITION: the joiner adopts the honest bundle: {outcome:?}");
    assert_eq!((c.canon_index, crate::canon_chain::digest_bytes(&c.canon_c)), (vouched.index, vouched.c), "⛔ the joiner did not install the vouched chain");
    assert!(c.canon_fill.is_some(), "⛔ the joiner did not start pulling its window");
    assert_eq!(c.fold_canonical_records(), 0, "⛔ the joiner folded past its anchor before its window was whole");
    // TAMPER 2: one record of an honest page edited
    let req = c.canon_fill_ask().expect("the pull asks for a run");
    let honest = a.canon_page_serve(&req);
    assert!(honest.len() > 8, "PRECONDITION: the peer serves the asked run");
    let mut page: crate::canon_chain::CanonPage = crate::chain_object::decode_exact(&honest[8..]).expect("the page decodes");
    match page.records[0].leaves.first_mut() {
        Some(l) => l[0] ^= 1,
        None => page.records[0].end[0] ^= 1,
    }
    assert!(!c.canon_page_take(&postcard::to_allocvec(&page).expect("encodes")), "⛔ a page with an edited record was taken");
    assert_eq!(c.canon_fill_ask(), Some(req), "the refused page leaves the pull where it was");
    let mut pages = 0usize;
    while let Some(req) = c.canon_fill_ask() {
        let ans = a.canon_page_serve(&req);
        assert!(c.canon_page_take(&ans[8..]), "⛔ an honest page was refused (run {req:?})");
        pages += 1;
        assert!(pages <= 64, "⛔ the pull does not end");
    }
    assert!(c.canon_fill.is_none(), "⛔ the pull ended without installing the window");
    assert_eq!(c.canon_recent.window_digest(), vouched.window, "⛔ the installed window is not the vouched one");
    // from here the two parties fold the same blocks and must keep one chain
    let step = a.params().target_spacing_ms.max(1);
    let mut ts = a.selected_tip().and_then(|t| a.dag().get(&t).map(|n| n.header.timestamp)).unwrap_or(5_000);
    let _ = crate::node::tests::db270_backfill_pages(&a, &mut c, ts);
    let _ = c.fold_canonical_records();
    for k in 0..12u64 {
        ts += step;
        a.produce(ts, Hash32::hash(&k.to_le_bytes()), Hash32::hash(b"u2-follow")).expect("A produces");
        let _ = crate::node::tests::db270_backfill_pages(&a, &mut c, ts + 100);
        let _ = a.fold_canonical_records();
        let _ = c.fold_canonical_records();
    }
    eprintln!("[af114-u2] window {} pages; A at record {}, the joiner at record {}", pages, a.canon_index, c.canon_index);
    assert!(c.canon_index > vouched.index, "⛔ the joiner never folded a record past its anchor (at {})", c.canon_index);
    assert_eq!(c.canon_missing, 0, "⛔ the joiner folded a record whose tags or leaves it did not hold");
    assert_eq!((c.canon_index, c.canon_c), (a.canon_index, a.canon_c), "⛔⛔⛔ the joiner's canonical chain left its peer's");
    crate::params::set_canon_live_for_test(None);
}

/// ⭐ A-F114 UPGRADE (U5, docs/SPENT-SET-GROWTH-DEEP-AUDIT-20261122.md) — A RESTARTED NODE RESUMES THE SAME CANONICAL CHAIN, and a
/// chain written AHEAD of its checkpoint (a crash between the two writes) is rolled back to the checkpoint's fold.
/// RED before U5: the chain was written only at a clean shutdown, so every crash resumed a chain older than its checkpoint.
#[test]
fn af114_upgrade_a_restart_resumes_the_canonical_chain_and_a_chain_ahead_of_its_checkpoint_rolls_back() {
    crate::params::set_canon_live_for_test(Some(true));
    let dir = std::env::temp_dir().join(format!(
        "usdmd-u5-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let snap_path = dir.join("state.snap");
    // FIXTURE-DEFECT (lane o1, 2026-11-30, S-RESTART-PIN-BOOT): both lives boot as the daemon's one boot does (`Node::boot` names
    // the on-disk block window before the checkpoint resumes, persist.rs), so the restart reads its held bodies where a real node
    // reads them; the census found this pin restarting with its window in RAM only. No assertion is changed.
    let window_path = crate::persist::BootFiles::in_dir(&dir, 0).window;
    let mut p = crate::params::ChainParams::default();
    p.record_fold_depth = 0;
    let boot = |p: &crate::params::ChainParams| Node::with_params(super::tests::genesis_block(), p.clone()).expect("a node builds");
    let mut first = boot(&p);
    first.enable_block_window(window_path.clone());
    first.enable_persist(snap_path.clone()).expect("the persist door");
    let step = first.params().target_spacing_ms.max(1);
    let mut ts = 5_000u64;
    let mut grow = |n: &mut Node, k: u64, ts: &mut u64| {
        for i in 0..k {
            *ts += step;
            n.produce(*ts, Hash32::hash(&i.to_le_bytes()), Hash32::hash(b"u5")).expect("produces");
            let _ = n.fold_canonical_records();
        }
    };
    grow(&mut first, 12, &mut ts);
    assert!(first.canon_index >= 12, "CALIBRATION: the chain stepped a record per block (at {})", first.canon_index);
    let at_stop = (first.canon_index, first.canon_c, first.canon_recent.window_digest());
    first.persist_blocking();
    // a chain written AHEAD of the checkpoint: three more blocks fold, and only the canonical ring reaches the disk
    grow(&mut first, 3, &mut ts);
    let (head, slots, _, _, _) = first.capture_canon_ring().expect("the switch is on");
    crate::persist::save_canon_ring(&snap_path, &head, &slots).expect("the ring writes");
    assert!(first.canon_index > at_stop.0, "CALIBRATION: the ring on disk stands past the checkpoint");
    drop(first);
    let mut second = boot(&p);
    second.enable_block_window(window_path.clone());
    assert!(second.enable_persist(snap_path.clone()).expect("the persist door"), "PRECONDITION: resumes the checkpoint");
    assert!(second.canon_fill.is_none(), "⛔ the restart did not hold its window (it would pull from a peer a lone node does not have)");
    assert_eq!(
        (second.canon_index, second.canon_c, second.canon_recent.window_digest()),
        at_stop,
        "⛔ the resumed canonical chain is not the checkpoint's (a chain ahead of it was not rolled back)"
    );
    // and it keeps folding on from there, one record a block
    let before = second.canon_index;
    grow(&mut second, 2, &mut ts);
    assert_eq!(second.canon_missing, 0, "⛔ the resumed node folded a record whose tags or leaves it did not hold");
    assert!(second.canon_index > before, "⛔ the resumed node's chain did not move on");
    let _ = std::fs::remove_dir_all(&dir);
    crate::params::set_canon_live_for_test(None);
}

/// ⭐ A-F128 MEASURE INPUT (the reach model's `frame_bytes_switch`) — the frame a block puts on EVERY node under the switch, as
/// `gossip_encode` writes it, for a quiet block (the cover's constant shape: a block's bytes never say how many payments it
/// holds). `RELAY_BLOCK_BYTES` (510,303) is a PRE-switch median plus the DA bundle; under the switch the note payload is
/// stripped and the pair lane added, so the width rule's frame room is unknown until this is read. Prints one `[measure]` line
/// with the per-field sizes; asserts the frame is the block (it decodes to the same id) and carries no note payload.
#[test]
fn a_f128_measure_the_frame_a_switch_block_puts_on_every_node() {
    crate::params::set_canon_live_for_test(Some(true));
    let mut a = testnet_party_folding_at_tip();
    let blk = a.produce(5_000, Hash32::hash(b"af128-frame"), Hash32::hash(b"af128")).expect("A produces a quiet block under the switch");
    let wire = crate::block::gossip_encode(&blk);
    let back = crate::block::gossip_decode(&wire);
    crate::params::set_canon_live_for_test(None);
    let back = back.expect("⛔ the frame does not decode");
    assert_eq!(back.id(), blk.id(), "⛔ the frame is not the block it was encoded from");
    assert!(back.output_notes.is_empty(), "⛔ under the switch the frame still carries the note payload");
    // ⭐ SC8 (A-F129/A-F130): a quiet block's ledger travels with its PROOF (no root to lean on): its bytes size a part's frame
    let (agg, tuples) = blk.note_transition.as_ref().map_or((0, 0), |nt| (nt.agg.len(), nt.tuples.len()));
    println!("[measure] ledger_proof_bytes {agg} (ledger rows {tuples})");
    println!(
        "[measure] frame_bytes_switch {} (pair_notes {}, note_commitments {}, oli_tags {}, da_bundle {}, ledgers {}, tx_bodies {}, roots {})",
        wire.len(),
        blk.pair_notes.len(),
        blk.note_commitments.len(),
        blk.oli_tags.len(),
        blk.da_bundle.len(),
        blk.solstice_ledgers.len(),
        blk.tx_bodies.iter().map(Vec::len).sum::<usize>(),
        blk.agg_tables.iter().map(Vec::len).sum::<usize>()
    );
}

/// ⭐ SOLSTICE SC2 — THE SHARD-COUNT RING IS A CHAIN VALUE: it advances only where an epoch's FIRST record steps (k(e + 2) from the
/// fold-applied seats), keeps the open epoch's and the next one's k as fixed before, is idempotent at one index, and a block fits
/// only with exactly k(open epoch) parts. CALIBRATION: genesis is one shard for its first three epochs.
#[test]
fn sc2_the_shard_count_ring_advances_only_at_an_epochs_first_record_and_judges_the_part_count() {
    crate::params::set_canon_live_for_test(Some(true));
    let mut a = testnet_party_folding_at_tip();
    let ep = crate::canon_carrier_core::EPOCH as u64;
    assert_eq!(a.canon_k, crate::canon_chain::GENESIS_K, "CALIBRATION: one shard for the first three epochs");
    a.canon_k = [(4, 1, 0), (5, 1, 0), (6, 1, 0)];
    a.canon_index = 5 * ep + 3; // inside epoch 5: no advance
    a.advance_k_ring();
    assert_eq!(a.canon_k, [(4, 1, 0), (5, 1, 0), (6, 1, 0)], "⛔ the ring moved inside an epoch");
    a.canon_index = 6 * ep; // epoch 6's first record
    a.advance_k_ring();
    let seats = a.validators.finality_seats().len() as u64;
    let k8 = Node::parts_of_seats(seats);
    let sp8 = if k8 > 1 { usdm_ledger::chain_timing::spacing_of(k8, seats) } else { 0 };
    assert_eq!(a.canon_k, [(6, 1, 0), (7, 1, 0), (8, k8, sp8)], "⛔ epoch 6's first record did not fix k(8) and keep k(6), k(7)");
    a.advance_k_ring();
    assert_eq!(a.canon_k, [(6, 1, 0), (7, 1, 0), (8, k8, sp8)], "⛔ a retried step advanced the ring twice");
    let blk = a.produce(5_000, Hash32::hash(b"sc2"), Hash32::hash(b"sc2")).expect("A produces under the switch");
    assert!(a.parts_fit(&blk), "CALIBRATION: an honest block carries k(open epoch) parts");
    let mut wide = blk.clone();
    wide.solstice_ledgers.push(wide.note_transition.clone().expect("a note transition"));
    assert!(!a.parts_fit(&wide), "⛔⛔⛔ a block with another part count fits the chain's k");
    crate::params::set_canon_live_for_test(None);
}

/// ⭐ SOLSTICE SC8-da — A SHARD'S RECORD ADDRESSES are their own dense space: distinct for every (shard, index, sub), dense by index,
/// disjoint from every shard-0 address (`da_record_id_for_block` < 2^58) and from the pair ordinal range; shard 0 and out-of-range
/// inputs have none.
#[test]
fn sc8_a_shard_records_addresses_are_dense_by_index_and_disjoint_from_shard_zero() {
    let id = |j: u64, i: u64, s: u16| Node::shard_record_id(j, i, s);
    assert!(id(0, 5, 0).is_none() && id(usdm_ledger::chain_timing::PARTS_CEILING, 5, 0).is_none() && id(1, 5, 2).is_none(), "⛔ an out-of-range address was named");
    // ⭐ U1d: the index WRAPS at 2^36 (never refused), and the coords round-trip to the wrapped index
    let span = 1u64 << Node::SHARD_ADDR_INDEX_BITS;
    assert_eq!(id(1, span + 5, 0), id(1, 5, 0), "⛔ the index does not wrap at 2^36: an index past it would stop being addressable");
    assert_eq!(Node::part_record_coords(id(7, span + 9, 1).expect("in range")), Some((7, 9, 1)), "⛔ the coords do not round-trip");
    for (cur, full) in [(100u64, 100u64), (100, 95), (span + 3, span - 2), (span - 2, span + 3), (3 * span + 7, 3 * span + 7)] {
        assert_eq!(Node::shard_index_near(cur, full & (span - 1)), full, "⛔ a wrapped index {full} near {cur} unwrapped wrong");
    }
    let a = id(3, 100, 0).expect("in range");
    assert_eq!(id(3, 101, 0), Some(a + 1), "⛔ a shard's records are not dense by index");
    assert!(a >= Node::SHARD_RECORD_BIT && a < crate::oli::PAIR_ORDINAL_BIT, "⛔ a shard address leaves its range");
    assert!(Node::da_record_id_for_block(&Hash32::hash(b"x"), 3) < 1 << 58, "CALIBRATION: shard-0 addresses stay below 2^58");
    let mut seen = std::collections::HashSet::new();
    for j in [1u64, 2, usdm_ledger::chain_timing::PARTS_CEILING - 1] {
        for i in [0u64, 1, (1 << Node::SHARD_ADDR_INDEX_BITS) - 1] {
            for s in [0u16, 1] {
                assert!(seen.insert(id(j, i, s).expect("in range")), "⛔ two (shard, index, sub) share an address");
            }
        }
    }
}

/// ⭐ SC3p — the ledger crate's part size is the tree's, and a header stating no part counts reads D5's consecutive form.
#[test]
fn sc3p_the_part_size_is_one_constant_and_an_unstated_header_is_d5s_form() {
    assert_eq!(crate::block::PART_PAYMENTS, usdm_agg::tree_ssa::PART_PAYMENTS, "⛔ two part sizes");
    let mut h = crate::block::genesis_header();
    for (n, want) in [(0u32, vec![0usize]), (5, vec![5]), (32, vec![32]), (33, vec![32, 1]), (64, vec![32, 32]), (70, vec![32, 32, 6])] {
        h.solstice_pay = n;
        assert_eq!(crate::block::block_part_counts(&h), want, "⛔ the consecutive form at {n} payments");
    }
    h.solstice_part_counts = vec![3, 0, 5];
    assert_eq!(crate::block::block_part_counts(&h), vec![3, 0, 5], "⛔ a stated shape was not read");
}

/// ⭐ SC3p — at one shard the template order is untouched and states no part counts (D5's form); the order function is the
/// identity there whatever the ids.
#[test]
fn sc3p_a_one_shard_template_keeps_its_order_and_states_no_counts() {
    let a = testnet_party_folding_at_tip();
    let ids: Vec<Hash32> = (0..5u8).map(|i| Hash32::hash(&[i])).collect();
    let (order, counts) = a.order_by_shard(&ids);
    assert_eq!(order, ids, "⛔ a one-shard template was reordered");
    assert!(counts.is_empty(), "⛔ a one-shard template stated part counts");
}

/// ⭐ SC8-g2b — a pair ordinal names its main record AND its lane, lane 0 is today's encoding, and a shard record's address is never
/// read as a block's pair record.
#[test]
fn sc8_a_pair_ordinal_names_its_lane_and_a_shard_address_is_no_pair_record() {
    for (main, lane) in [(0u64, 0u64), (7, 0), (123_456, 1), ((1 << 40) - 1, 8191)] {
        let o = crate::oli::pair_ordinal(main, lane);
        assert_eq!(crate::oli::pair_ordinal_parts(o), Some((main, lane)), "⛔ ({main}, {lane}) did not round-trip");
    }
    assert_eq!(crate::oli::pair_ordinal(42, 0), 42 | crate::oli::PAIR_ORDINAL_BIT, "⛔ lane 0 is not today's pair ordinal");
    assert_eq!(crate::oli::pair_ordinal_parts(42), None, "⛔ a plain ordinal read as a pair ordinal");
    for i in [3u64, 7, 11, 1_000_003] {
        let a = Node::shard_record_id(1, i, 0).expect("in range");
        assert_eq!(Node::main_of_pair_record(a), None, "⛔ a shard record at index {i} read as a block's pair record");
    }
    assert_eq!(Node::main_of_pair_record(4 * 9 + 3), Some(4 * 9), "CALIBRATION: a block's pair record still maps to its main");
}

/// ⭐ SC8-g2b (2) — a wide block's pair lanes j ≥ 1 are LOCATED: the one writer files lane 0 at the pair record and lane 1 at
/// `(pair record, 1)`, the locator log names each at the pair ordinal of ITS lane, and releasing the main record releases both.
/// RED-first by construction: before SC8-g2b (2) lane 1's tags were filed nowhere (the log held no lane-1 ordinal) and nothing
/// released the pair row.
#[test]
fn sc8_b_a_wide_blocks_lane_one_is_located_and_released_with_its_record() {
    use crate::cover::{BLOCK_FIXED_PAIR_COUNT, PAIR_LANE_BYTES, PAIR_TAG_REC};
    let mut n = Node::new(super::tests::genesis_block()).expect("a node builds");
    // a lane with one real pair note at slot 0 and its tag entry (slot 0, key `key`); the other entries name no real slot
    let lane = |key: u8| {
        let mut l = vec![0u8; PAIR_LANE_BYTES];
        let at = BLOCK_FIXED_PAIR_COUNT * crate::faucet::PAIR_NOTE_BYTES;
        l[at..at + 2].copy_from_slice(&1u16.to_le_bytes());
        let e = at + 2;
        l[e] = 0;
        l[e + 1..e + PAIR_TAG_REC].fill(key);
        for x in l[e + PAIR_TAG_REC..].chunks_exact_mut(PAIR_TAG_REC) {
            x[0] = 255; // past the real count: padding, never filed
        }
        l
    };
    let blob = [lane(0xA0), lane(0xB1)].concat();
    let b = crate::hash::Hash32::hash(b"sc8-b wide block");
    let main = Node::da_record_id_for_block(&b, 0);
    n.da_ord_mem.insert(main, 17);
    assert_eq!(n.file_pair_lanes(&b, &blob, &[0, 1]), 2, "⛔ both lanes' real tags are filed");
    assert_eq!(n.file_pair_lanes(&b, &blob, &[0, 1]), 0, "replay must leave both lanes untouched");
    assert_eq!(n.file_pair_lanes(&b, &[lane(0xA0), lane(0xC2)].concat(), &[0, 1]), 1, "only the changed lane was written");
    assert_eq!(n.file_pair_lanes(&b, &blob, &[0, 1]), 1, "restore the original second lane");
    let log = n.oli_klog_entries();
    let k0 = [0xA0u8; crate::oli::K_BYTES];
    let k1 = [0xB1u8; crate::oli::K_BYTES];
    assert!(log.contains(&(crate::oli::pair_ordinal(17, 0), 0, k0)), "⛔ lane 0's note is not located at its pair ordinal");
    assert!(log.contains(&(crate::oli::pair_ordinal(17, 1), 0, k1)), "⛔ lane 1's note is not located at lane 1's pair ordinal");
    assert_eq!(log.len(), 2, "⛔ a padding entry was filed");
    n.release_pair_tags_of(main);
    assert!(n.oli_klog_entries().is_empty(), "⛔ the pair rows outlived their record");
    assert!(n.da_pair_lane_tags.is_empty() && n.da_tags_mem.is_empty(), "⛔ a pair row is still held");
}

/// ⭐ SC8-L2 (A-F129) — A LEDGER PROOF LEAVES THE COMMON WIRE ONLY WHERE THE ROOT PROVES IT: under the switch the transitions
/// commitment is the same for a ledger carrying its proof and one carrying the proof's digest form (so the envelope's strip keeps
/// the block id); and the envelope strips only a block whose header states payments. (The native verify's digest-form branch —
/// `root_proves && tag_agg empty`, else nothing — needs a real ledger to reach; it is held by the batch's one measurement.) RED-first: before SC8-L2 the commitment hashed the proof bytes (a
/// stripped ledger was another block) and every node re-verified, and downloaded, every part's proof.
#[test]
fn sc8_l2_a_ledger_proof_leaves_the_wire_only_where_the_root_proves_it() {
    let nt = crate::note_transition::NoteTransition {
        agg: vec![7u8; 4_000],
        tag_agg: Vec::new(),
        tuples: vec![1u8; 64],
        shape: [0; 8],
        clock_ms: 0,
        bodies: [0; 32],
        tag_epoch: 0,
    };
    let form = crate::block::agg_digest_form(&nt.agg);
    assert!(crate::block::is_agg_digest_form(&form) && form.len() == crate::block::AGG_DIGEST_FORM_BYTES, "⛔ the digest form's shape");
    assert_eq!(crate::block::agg_digest_form(&form), form, "⛔ the digest form is not its own form");
    assert!(crate::block::agg_digest_form(&[]).is_empty(), "⛔ an empty proof gained a form");
    let stripped = crate::note_transition::NoteTransition { agg: form.clone(), ..nt.clone() };
    crate::params::set_canon_live_for_test(Some(true));
    let same = crate::block::transitions_root_of(Some(&nt), None, None) == crate::block::transitions_root_of(Some(&stripped), None, None);
    let other = crate::note_transition::NoteTransition { agg: vec![8u8; 4_000], ..nt.clone() };
    let differs = crate::block::transitions_root_of(Some(&nt), None, None) != crate::block::transitions_root_of(Some(&other), None, None);
    let mut h = super::tests::genesis_block().header;
    h.solstice_pay = 0;
    let quiet = crate::block::root_proves_ledgers(&h);
    h.solstice_pay = 3;
    let busy = crate::block::root_proves_ledgers(&h);
    crate::params::set_canon_live_for_test(None);
    assert!(same, "⛔ the strip changed the block's transitions commitment (another block id)");
    assert!(differs, "⛔ the commitment no longer binds the proof (by its digest)");
    assert!(!quiet && busy, "⛔ the strip predicate: a block stating no payments has no root to lean on");
    // the calibration asks the switch OFF explicitly: since af833a45f (2026-11-22) `params::CANON_LIVE` is true, so the default
    // (`None`) is the switch ON and this read was never "before the switch" (stale since then; red before SAT-PRIV too)
    crate::params::set_canon_live_for_test(Some(false));
    let off = crate::block::transitions_root_of(Some(&nt), None, None) != crate::block::transitions_root_of(Some(&stripped), None, None);
    crate::params::set_canon_live_for_test(None);
    assert!(off, "CALIBRATION: before the switch the commitment hashes the proof bytes as today");
}

/// ⭐ SC6 (a′) — THE COMBINED EPOCH CHAIN: an epoch closes over its shards' proven closes by the bucket trees, only once all k are
/// held (a shard past k and an epoch whose k was never noted change nothing), epochs close in order, and the ring keeps the end
/// and the inputs a carrier reads.
#[test]
fn sc6_the_combined_epoch_chain_closes_over_every_shards_close() {
    type L = [usdm_decider::hiding_decider::Fa4; 8];
    let lanes = |k: u64| -> L { core::array::from_fn(|i| p3_field::PrimeCharacteristicRing::from_u64((k * 0x9E37 + i as u64 * 7919 + 11) % 2_130_706_433)) };
    let u = |l: &L| -> [u32; 8] { core::array::from_fn(|i| p3_field::PrimeField32::as_canonical_u32(&l[i])) };
    let mut ce = crate::node::objects::span_proof_tx::CombinedEpoch::at_genesis();
    let e0 = ce.next_epoch;
    let start: L = core::array::from_fn(|i| p3_field::PrimeCharacteristicRing::from_u32(ce.c[i]));
    let close = |s: u64| (u(&lanes(s)), u(&lanes(s + 1)), u(&lanes(s + 2)));
    ce.offer(e0, 0, close(10));
    assert_eq!(ce.advance(), 0, "⛔ an epoch closed before its k was noted");
    ce.note_k(e0, 2);
    ce.offer(e0, 2, close(20)); // past k: nothing
    ce.offer(e0, 1, close(30));
    assert_eq!(ce.advance(), 0, "⛔ a two-shard epoch closed with one shard");
    ce.offer(e0, 0, close(10));
    assert_eq!(ce.advance(), 1, "⛔ the epoch did not close with both shards");
    let want = usdm_agg::epoch_chain::epoch_step_of(
        &start,
        &usdm_agg::span_chain::bucket_root(&[lanes(10), lanes(30)]).unwrap(),
        &usdm_agg::span_chain::bucket_root(&[lanes(11), lanes(31)]).unwrap(),
        &usdm_agg::span_chain::combine_tags(&[lanes(12), lanes(32)]).unwrap(),
        e0,
    );
    assert_eq!(
        usdm_agg::epoch_chain::combined_close(&start, &[(lanes(10), lanes(11), lanes(12)), (lanes(30), lanes(31), lanes(32))], e0),
        Some(want),
        "⛔ combined_close is not the bucket trees' step"
    );
    assert_eq!(ce.c, u(&want), "⛔ the combined close is not the bucket trees' close");
    assert_eq!(ce.epoch_inputs(e0).map(|(ins, end)| (ins.len(), end)), Some((2, u(&want))), "⛔ the kept inputs or end are not the epoch's");
    assert_eq!(ce.next_epoch, e0 + 1, "⛔ the next epoch did not open");
}

/// ⭐⭐ SC9-PAIR-LANE-COUNT (2026-11-25) — the pair lane states no count of its reals. MEASURED why: `assemble_pair_lane` wrote
/// `reals.len()` as a clear u16 and a pad carries no pair note (`pad::pad_tx`), so every node read the block's real pair outputs.
/// RED on the old assembler: the count field read 1 and 2 for one and two reals.
#[test]
fn sc9_pair_lane_states_no_real_count() {
    use crate::cover::{pair_lane_count, pair_lane_reals, pair_lane_tags, BLOCK_FIXED_PAIR_COUNT, PAIR_TAG_ENTRIES};
    use crate::faucet::PAIR_NOTE_BYTES;
    let n = Node::new(super::tests::genesis_block()).expect("a node builds");
    let real = |b: u8| vec![b; PAIR_NOTE_BYTES];
    let key = |b: u8| Some([b; crate::oli::K_BYTES]);
    let one = n.assemble_pair_lane(&[real(7)], &[key(1)]);
    let two = n.assemble_pair_lane(&[real(7), real(9)], &[key(1), key(2)]);
    let none = n.assemble_pair_lane(&[], &[]);
    for lane in [&one, &two, &none] {
        assert_eq!(pair_lane_count(lane), Some(BLOCK_FIXED_PAIR_COUNT), "⛔ the count field states the reals");
        assert_eq!(pair_lane_reals(lane).len(), BLOCK_FIXED_PAIR_COUNT, "every slot is a candidate");
        assert_eq!(pair_lane_tags(lane).len(), PAIR_TAG_ENTRIES, "⛔ the filed entry count states the reals");
    }
    // each real is at the slot its own entry names, and its owner's key finds exactly it
    for (lane, reals) in [(&one, vec![(7u8, 1u8)]), (&two, vec![(7, 1), (9, 2)])] {
        let slots = pair_lane_reals(lane);
        for (b, k) in reals {
            let hits: Vec<_> = pair_lane_tags(lane).into_iter().filter(|(_, kk)| *kk == [k; crate::oli::K_BYTES]).collect();
            assert_eq!(hits.len(), 1, "the real's key is filed once");
            assert_eq!(slots[hits[0].0 as usize], &real(b)[..], "the entry names the real's slot");
        }
    }
    // a keyless real (a pad's unit) is named by an entry too, so entries at real slots number the reals, keyed or not
    let mixed = n.assemble_pair_lane(&[real(7), real(9)], &[key(1), None]);
    let ms = pair_lane_reals(&mixed);
    let at_reals = pair_lane_tags(&mixed).into_iter().filter(|(s, _)| ms[*s as usize] == &real(7)[..] || ms[*s as usize] == &real(9)[..]).count();
    assert_eq!(at_reals, 2, "⛔ a keyless real has no entry: the entries at real slots count the keyed ones");
    // no entry of a padding key names a real's slot (a padding key filed at a real slot would claim the note for no owner)
    let slots = pair_lane_reals(&two);
    for (s, k) in pair_lane_tags(&two) {
        if k != [1; crate::oli::K_BYTES] && k != [2; crate::oli::K_BYTES] {
            assert!(slots[s as usize] != &real(7)[..] && slots[s as usize] != &real(9)[..], "⛔ a padding entry names a real slot");
        }
    }
}

/// ⭐⭐ SC9-PADS-PAYOUT-FIND F1 (2026-11-25) — a tied block's lane carries ONE unit per tie leaf: a live payout's own sealed pair
/// note under its owner's key at the leaf it commits to, every other leaf a unit with that leaf's front and no key. MEASURED why: a
/// tied block laid no payout note copy (`produce.rs` `tied_tmpl`), so a prover's credited share was on chain and no sweep found it.
#[test]
fn sc9_tied_lane_carries_a_unit_per_tie_leaf_and_the_live_payout_under_its_key() {
    use crate::cover::{pair_lane_reals, pair_lane_tags, pair_lanes};
    crate::params::set_canon_live_for_test(Some(true));
    let mut n = Node::new(super::tests::genesis_block()).expect("a node builds");
    let leaves: Vec<[u32; 8]> = (0..crate::block::TIED_LEAVES as u32).map(|i| core::array::from_fn(|l| 1_000 * i + l as u32 + 1)).collect();
    let front = |l: &[u32; 8]| crate::spend_frontier::leaf_to_cm_bytes(core::array::from_fn(|i| u64::from(l[i])));
    let lanes8 = |l: &[u32; 8]| -> crate::spend_frontier::Digest4 { core::array::from_fn(|i| u64::from(l[i])) };
    let live_note = crate::pad::pad_pair_note(&lanes8(&leaves[3])).expect("a unit").to_vec();
    let clue = vec![5u8; crate::omr::Clue::BYTES];
    let _ = n.record_note_clue(front(&leaves[3]), clue.clone());
    let payout = crate::prover_payout_tx::ProverPayoutTx { note: live_note.clone(), opening: [0u8; 32], owner_clue: clue.clone() };
    let mut block = super::tests::genesis_block();
    block.part_ties = vec![crate::block::PartTieBody { leaves: leaves.clone() }];
    let payment = vec![7u8; crate::faucet::PAIR_NOTE_BYTES];
    n.lay_tie_leaf_units(&mut block, &[(vec![payment.clone()], vec![None])], &[None, Some(payout)]);
    let lanes = pair_lanes(&block.pair_notes).expect("one whole lane");
    assert_eq!(lanes.len(), 1);
    let slots = pair_lane_reals(lanes[0]);
    assert!(slots.contains(&&payment[..]), "⛔ the re-lay dropped a payment's pair note");
    for l in &leaves {
        assert_eq!(slots.iter().filter(|s| s[..32] == front(l)).count(), 1, "⛔ a tie leaf has no unit (or two)");
    }
    let key = crate::oli::index_key(&clue);
    let hits: Vec<_> = pair_lane_tags(lanes[0]).into_iter().filter(|(_, k)| *k == key).collect();
    assert_eq!(hits.len(), 1, "⛔ the live payout's key is not filed once");
    assert_eq!(slots[hits[0].0 as usize], &live_note[..], "⛔ the owner's key does not name its own sealed note");
    assert_eq!(block.header.pair_notes_root, crate::cover::pair_notes_root_of(&block.pair_notes), "⛔ the lane root was not re-sealed");
    crate::params::set_canon_live_for_test(None);
}

/// ⭐ LEDGER-STATEMENT-MEMO PIN — `solstice_ledger_statement` answers exactly what its uncached function answers: on the first ask,
/// on a repeat (the memo), for a ledger whose clock or seed commit differs (a miss: each input is in the key), and again for the
/// first ledger after more distinct asks than the memo holds (an evicted entry is computed again, never answered stale).
/// RED before: the memo did not exist (every reader replayed the sponge); the key's inputs are what this pin moves.
/// TWO-PARTY-REVIEWED: one pure function and its memo on one node; the block door's two-node pins read it through the fold.
#[test]
fn ledger_statement_memo_answers_the_function_and_a_changed_input_misses() {
    let seed = usdm_decider::poseidon2_compress::lanes_of(&[0x5eed, 0x71ed, 1, 4]);
    let onr = crate::hash::Hash32::hash(b"onr-memo");
    let tags = crate::note_transition::uniform_ledger_filing(&[], &[], &[], seed, &[]).expect("the quiet filing");
    let (nt, commit, _) = crate::note_transition::build_ledger_with(&[], &[], &[], seed, &onr, &tags, true).expect("an armed producer lays a quiet ledger");
    let direct = super::solstice_ledger_statement_uncached(&nt, &onr, &commit);
    assert!(direct.is_some(), "PRECONDITION: the quiet ledger states its ledger node");
    assert_eq!(crate::node::solstice_ledger_statement(&nt, &onr, &commit), direct, "⛔ the first ask is not the function");
    assert_eq!(crate::node::solstice_ledger_statement(&nt, &onr, &commit), direct, "⛔ the remembered answer is not the function");
    let mut later = nt.clone();
    later.clock_ms += 2 * 3_600_000;
    let later_direct = super::solstice_ledger_statement_uncached(&later, &onr, &commit);
    assert_ne!(later_direct, direct, "PRECONDITION: the clock is in the statement");
    assert_eq!(crate::node::solstice_ledger_statement(&later, &onr, &commit), later_direct, "⛔ a ledger at another clock read the first's answer");
    let other_onr = crate::hash::Hash32::hash(b"onr-memo-other");
    assert_eq!(
        crate::node::solstice_ledger_statement(&nt, &other_onr, &commit),
        super::solstice_ledger_statement_uncached(&nt, &other_onr, &commit),
        "⛔ another output-notes root read the first's answer"
    );
    for i in 0..80u64 {
        let mut x = nt.clone();
        x.clock_ms += (10 + i) * 3_600_000;
        assert_eq!(crate::node::solstice_ledger_statement(&x, &onr, &commit), super::solstice_ledger_statement_uncached(&x, &onr, &commit));
    }
    assert_eq!(crate::node::solstice_ledger_statement(&nt, &onr, &commit), direct, "⛔ the first ledger, evicted, is not the function");
}

/// ⛔ SPAN-TIED-ROOT (lane speed5-tests, 2026-12-09) — the span prover reads a tied block's root under the block door's kind
/// (`block_root_kind_tied`, `node::solstice_root_proves`), never the parts shape. RED before the fix: `root_of_block` stated the
/// parts kind for every block, so the span's merge refused the tied root (its node proof states `PartTieHeld`) and the span never
/// proved (MEASURED in the forged-proof netsim quick proof). The root here is a node proof stating the tied kind, as `tie_part` lays it.
#[test]
fn span_tied_root_the_span_reads_a_tied_blocks_root_under_the_tied_kind() {
    crate::params::set_canon_live_for_test(Some(true));
    let mut block = super::tests::genesis_block();
    let k = 2usize;
    block.header.solstice_pay = (k * usdm_agg::tree_ssa::PART_PAYMENTS) as _;
    assert!(crate::node::root_is_tied(&block.header), "PRECONDITION: full parts under SC9 padding are a tied block");
    // the header's ledger bind is the producer's: the width of a real quiet ledger's statement (`solstice_ledger_statement`), as
    // `node::seal_solstice_root` writes it (a bind of 0 lays no ledger kind at all)
    let seed = usdm_decider::poseidon2_compress::lanes_of(&[0x5eed, 0x71ed, 1, 4]);
    let onr = crate::hash::Hash32::hash(b"onr");
    let tags = crate::note_transition::uniform_ledger_filing(&[], &[], &[], seed, &[]).expect("the quiet filing");
    let (nt, commit, _) = crate::note_transition::build_ledger_with(&[], &[], &[], seed, &onr, &tags, true).expect("an armed producer lays a quiet ledger");
    let ls = crate::node::solstice_ledger_statement(&nt, &onr, &commit).expect("the quiet ledger states its ledger node");
    block.header.solstice_ledger_bind = u32::try_from(ls.bind.len()).expect("a bind width fits");
    let bind = block.header.solstice_ledger_bind as usize;
    let tied = usdm_agg::tree_ssa::block_root_kind_tied(k, bind, crate::block::tied_held(&block.header)).expect("the tied kind lays");
    let parts = usdm_agg::tree_ssa::block_root_kind_parts(&crate::block::block_part_counts(&block.header), bind).expect("the parts kind lays");
    assert_ne!(tied, parts, "PRECONDITION: the two shapes differ (else this test decides nothing)");
    let np = usdm_agg::tree_ssa::NodeProof { proof: vec![1], nvars: 0, kind: tied.clone(), io: [7; 8], claims: Vec::new(), payments: k * usdm_agg::tree_ssa::PART_PAYMENTS };
    block.agg_tables = vec![postcard::to_allocvec(&np).expect("a node proof encodes")];
    let (kind, io, bytes) = crate::node::span_prover::root_of_block(&block).expect("a tied block's root is read");
    assert_eq!(kind, tied, "⛔ the span states a tied root under another kind than its node proof's (the span's merge refuses it)");
    assert_eq!(io.map(|v| p3_field::PrimeField32::as_canonical_u32(&v)), np.io);
    assert_eq!(bytes, block.agg_tables[0]);
    crate::params::set_canon_live_for_test(None);
}

/// ⭐⭐ SC9-LOCATED-LEAF (2026-11-25) — a pair-lane entry is filed only at a slot whose front is one of the block's candidate leaf
/// fronts (`Node::pair_leaf_fronts_of`): a phantom (a note a producer lays at a cover slot under a victim's key: it opens, and it
/// is no leaf) is never located, while the block's real notes are. RED on the unfiltered filing (both entries filed).
#[test]
fn sc9_a_pair_entry_at_a_slot_that_is_no_leaf_is_never_filed() {
    let mut n = Node::new(super::tests::genesis_block()).expect("a node builds");
    let real = vec![0x11u8; crate::faucet::PAIR_NOTE_BYTES];
    let phantom = vec![0x22u8; crate::faucet::PAIR_NOTE_BYTES];
    let lane = n.assemble_pair_lane(&[real.clone(), phantom.clone()], &[Some([0xA1; crate::oli::K_BYTES]), Some([0xB2; crate::oli::K_BYTES])]);
    let b = crate::hash::Hash32::hash(b"sc9 located leaf");
    let main = Node::da_record_id_for_block(&b, 0);
    n.da_ord_mem.insert(main, 23);
    let mut fronts = std::collections::HashSet::new();
    fronts.insert(<[u8; 32]>::try_from(&real[..32]).expect("32 bytes"));
    n.keep_pair_rows(main, &b, &lane, &[0]);
    assert_eq!(n.file_folded_pair_tags(&b, &lane, &[0], None), 0);
    assert!(n.da_load_tags(Node::pair_record_id(&b)).is_empty());
    let filed = n.file_folded_pair_tags(&b, &lane, &[0], Some(&fronts));
    assert_eq!(n.file_folded_pair_tags(&b, &lane, &[0], Some(&fronts)), 0);
    // the real slot's own entry, and the stream-keyed entries the lane names at that same real slot only (none at a cover)
    let tags = n.da_load_tags(Node::pair_record_id(&b));
    assert!(filed >= 1, "⛔ the real note's entry was not filed");
    let slots = crate::cover::pair_lane_reals(&lane);
    assert!(tags.iter().all(|(s, _)| slots[*s as usize][..32] == real[..32]), "⛔ an entry at a slot that is no leaf was filed");
    assert!(tags.iter().any(|(_, k)| *k == [0xA1; crate::oli::K_BYTES]), "⛔ the real note's owner key is not filed");
    assert!(tags.iter().all(|(_, k)| *k != [0xB2; crate::oli::K_BYTES]), "⛔ the phantom's key was filed");
}

/// ⭐⭐ OBJ-ROOM PIN (docs/SC9-PADS-OBJECT-ROOM-DEEP-AUDIT-20261125.md) — PART 0 AND ITS BLOCK'S UNSTATED TAGS FIT THE SLICE, FOR EVERY
/// COUNT: for every unstated tag count u ≤ 256 (the reward's, the payouts', objects', unstated spends'), part 0 filled to its slots less
/// `held_for(u)` (8 tags a slot) plus u stays within the 256-tag slice, and one held slot fewer does not (the room is the least that
/// fits). RED on the shape m19 measured: part 0 filled to 32 with the reward's tag and one unstated spend (32·8 + 9 = 265 > 256).
#[test]
fn obj_room_part_zero_and_the_unstated_tags_fit_the_slice_for_every_count() {
    use crate::cover::{BLOCK_FIXED_NULLIFIER_COUNT as SLICE, TX_FIXED_NULLIFIER_COUNT as T};
    use usdm_agg::tree_ssa::PART_PAYMENTS as S;
    assert!(S * T + 9 > SLICE, "CALIBRATION: the m19 shape (a full part 0, the reward's tag, one unstated spend) passes the slice");
    for u in 0..=SLICE {
        let h = crate::node::held_for(u);
        assert!((S - h) * T + u <= SLICE, "⛔ {u} unstated tag(s) with {h} held slot(s) pass the 256-tag slice");
        if h > 0 {
            assert!((S - h + 1) * T + u > SLICE, "⛔ {u} unstated tag(s) hold {h} slot(s) where {} would do", h - 1);
        }
    }
}

/// ⭐⭐ OBJ-ROOM PIN — THE HELD COUNT IS BOUND, SHAPED AND KEEPS OLD IDS: a header holding no slot has the preimage it had before the
/// field (no `HELD` tag); a held count changes the id (bound); a held count on a header that is not a tied part's is refused by the
/// shape door (`held_is_shaped`) and a held count past the part's slots by `root_is_tied`; and part 0 of a held block carries its slots
/// less the held ones (`part_real_count`).
#[test]
fn obj_room_the_held_count_is_bound_shaped_and_keeps_old_ids() {
    let g = super::tests::genesis_block();
    assert!(!g.header.preimage().windows(4).any(|w| w == b"HELD"), "⛔ a header holding nothing changed its preimage");
    let mut h = g.header.clone();
    h.solstice_held = 2;
    assert_ne!(h.id(), g.header.id(), "⛔ the held count is not bound into the id");
    assert!(!crate::node::held_is_shaped(&h), "⛔ an untied header's held count passed the shape door");
    let mut b = g.clone();
    b.header.solstice_part_counts = vec![usdm_agg::tree_ssa::PART_PAYMENTS as u32];
    b.header.solstice_pay = usdm_agg::tree_ssa::PART_PAYMENTS as u32;
    b.header.solstice_held = 2;
    assert_eq!(crate::block::part_real_count(&b, 0), Some(usdm_agg::tree_ssa::PART_PAYMENTS - 2), "⛔ part 0 does not carry its slots less the held");
    b.header.solstice_held = (usdm_agg::pad_tie::HELD_MAX + 1) as u32;
    assert!(!crate::node::root_is_tied(&b.header), "⛔ a held count past the part's slots is a tied shape");
}
/// ⭐ A-F139 (lane selfheal, 2026-11-25) — A RING FILE THAT DOES NOT LINK AT A RESTART IS RECOVERED FROM THIS NODE'S OWN DISK.
/// The head names an end its run does not reach (what a write that a rewind undid leaves: the live origin and wallet node,
/// 06:37/06:38, each pulled its window from the other for good). RED before A-F139: the node adopted a window pull
/// (`canon_fill`), so a lone node — or two that both restarted — never folded again. Now it resumes at the newest rewind state
/// its linked part reaches and the fold re-folds the steps after it: the chain it ends at is the checkpoint's, no peer asked.
#[test]
fn af139_a_ring_that_does_not_link_resumes_at_its_rewind_state_and_refolds_to_the_checkpoint_with_no_peer() {
    crate::params::set_canon_live_for_test(Some(true));
    let dir = std::env::temp_dir().join(format!(
        "usdmd-af139-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    // FIXTURE-DEFECT (lane o1, 2026-11-30): the node boots the way the daemon's ONE boot does (`Node::boot`: the data folder exists
    // and the on-disk block window is named BEFORE the checkpoint resumes, persist.rs). This pin named only the checkpoint, so its
    // window lived in RAM and was empty after the restart; since RESTART-FOLD (2026-11-29) the window is a held body's one source,
    // so the block the resume re-folds came back as a SHELL and the fold waited on a peer for ever (MEASURED on main, ring-relink
    // row 03:11:17 at 7dc582d7cffb: 11 against 12). A probe the daemon's way re-folds to the checkpoint in one pass and keeps
    // folding new blocks (13..16); finding A-F166 is refuted by it. No assertion is changed.
    // LOCAL-STORAGE-REQUIRED: a test's temporary data folder in the daemon's own datadir layout, nothing a node writes in production
    // bound: one folder for the test's life, removed at its end
    std::fs::create_dir_all(&dir).expect("the data folder exists, as a daemon's does");
    let snap_path = dir.join("state.snap");
    let window_path = crate::persist::BootFiles::in_dir(&dir, 0).window;
    let mut p = crate::params::ChainParams::default();
    p.record_fold_depth = 0;
    let boot = |p: &crate::params::ChainParams| Node::with_params(super::tests::genesis_block(), p.clone()).expect("a node builds");
    let mut first = boot(&p);
    first.enable_block_window(window_path.clone());
    first.enable_persist(snap_path.clone()).expect("the persist door");
    let step = first.params().target_spacing_ms.max(1);
    let mut ts = 5_000u64;
    for i in 0..12u64 {
        ts += step;
        first.produce(ts, Hash32::hash(&i.to_le_bytes()), Hash32::hash(b"af139")).expect("produces");
        let _ = first.fold_canonical_records();
    }
    assert!(first.canon_index >= 12 && !first.canon_rewind.is_empty(), "CALIBRATION: a chain with a rewind ring (at {})", first.canon_index);
    let at_stop = (first.canon_index, first.canon_c, first.canon_recent.window_digest());
    first.persist_blocking();
    // the head names an end its run does not reach: the run's records stay, the head's end is another value
    let (mut head, _, _, _, _) = first.capture_canon_ring().expect("the switch is on");
    head.1 = crate::canon_chain::genesis();
    crate::persist::save_canon_ring(&snap_path, &head, &[]).expect("the head writes");
    drop(first);
    let mut second = boot(&p);
    second.enable_block_window(window_path.clone());
    assert!(second.enable_persist(snap_path.clone()).expect("the persist door"), "PRECONDITION: resumes the checkpoint");
    assert!(second.canon_fill.is_none(), "⛔ A-F139: a ring that does not link sent the node to a window pull (a lone node waits for ever)");
    assert!(second.canon_resume_rewind.is_some(), "⛔ A-F139: the resume named no fold step to re-fold from");
    assert!(second.canon_index < at_stop.0, "CALIBRATION: the resume stands before the checkpoint's chain (at {})", second.canon_index);
    // the daemon folds every tick: the first pass rewinds to the resume's step, the next re-folds what it evicted
    for _ in 0..4 {
        let _ = second.fold_canonical_records();
    }
    assert_eq!(second.canon_missing, 0, "⛔ the re-fold stepped a record whose tags or leaves it did not hold");
    assert_eq!(
        (second.canon_index, second.canon_c, second.canon_recent.window_digest()),
        at_stop,
        "⛔⛔⛔ A-F139: the re-folded canonical chain is not the one the node held before its restart"
    );
    let _ = std::fs::remove_dir_all(&dir);
    crate::params::set_canon_live_for_test(None);
}

/// ⭐⭐ FOLD-UNJUSTIFIED-31 (lane speed5-b4, 2026-11-26; docs/SOLSTICE-M22-DEEP-AUDIT-20261126.md M22-4) — EVERY PAD A PRODUCER LAYS
/// IS A STATED SPEND. The body carries `all_stated_ids` (produce.rs:3108), so a pad that `states_spend` refuses is absent from it.
/// Its outputs are then stated by no ledger (the note door strips them from every record, publishing the real count), and the
/// fold's items builder finds fewer carried slots than the header's (node.rs:20396), so the canon record never steps.
/// MEASURED why (rig, 3647212a): every one of 386 padded blocks dropped its 31–32 pad notes, and the carrier waited on record 512.
/// The pin names the FIRST check of `states_spend` that refuses a pad, so the cause is read, never guessed.
#[test]
fn fold_unjustified_31_pads_before_ring_every_pad_a_producer_lays_is_a_stated_spend() {
    crate::params::set_canon_live_for_test(Some(true));
    // ⛔ PADS-BEFORE-RING: a producer whose ring is incomplete lays NO pad (a pad is a stated spend, and none lays before the ring:
    // MEASURED on the fresh rig at 0fafb359, every slot "a stated spend has no ledger lay — no block this slot", 0 blocks in 602 s)
    let mut fresh = Node::new(super::tests::genesis_block()).expect("a node builds");
    if fresh.member_ring_commit_for_produce().is_none() {
        let t = fresh.chain_time_ms().max(1);
        let parents = fresh.dag().template_parents();
        let laid = fresh.lay_pads(Vec::new(), t, &parents);
        assert!(laid.iter().all(|id| !fresh.pad_secrets.contains_key(id)), "⛔ a producer with an incomplete ring laid pads: a halt");
    }
    // every pad, made EXACTLY as `lay_pads` makes it (its context, `pad::pad_tx`, the pool's `accept_pad`), is a stated spend. Made
    // directly: an in-process switch node records no spine root at its fold (the spine is retired under the switch), so its
    // anchor ring never completes here, and `lay_pads` rightly lays none (the half above).
    let mut n = Node::new(super::tests::genesis_block()).expect("a node builds");
    let now = n.chain_time_ms().max(1);
    let parents = n.dag().template_parents();
    let base = n.pad_context_base(now, &parents).expect("a pad context on a fresh switch node");
    let mut pads: Vec<Hash32> = Vec::new();
    for _ in 0..usdm_agg::tree_ssa::PART_PAYMENTS {
        let sec = crate::pad::PadSecrets::fresh().expect("OS randomness");
        let mut r = [0u8; 4];
        getrandom::getrandom(&mut r).expect("OS randomness");
        let word = u64::from(u32::from_le_bytes(r)) & ((1u64 << usdm_decider::whir_rec_block::KEY_WORD_BITS) - 1);
        let tx = crate::pad::pad_tx(&sec, &crate::pad::PadContext { word, ..base.clone() }).expect("a pad");
        let id = tx.id;
        assert!(n.mempool.accept_pad(tx).is_ok(), "⛔ the pool refused a pad");
        n.pad_secrets.insert(id, sec);
        pads.push(id);
    }
    let ep = crate::canon_carrier_core::EPOCH as u64;
    let block_tag_epoch = n.canon_recent.next_index() / ep;
    let mut refused = Vec::new();
    for id in &pads {
        let tx = n.mempool.get(id).expect("a laid pad is pooled").clone();
        if n.states_spend(id) {
            continue;
        }
        let why: String = if !crate::spend_evidence::is_tree_form(&tx) {
            "not in tree form".into()
        } else if tx.nullifiers.len() != crate::cover::TX_FIXED_NULLIFIER_COUNT {
            format!("{} tags", tx.nullifiers.len())
        } else if let Some(t) = Node::spend_tuple_of(&tx) {
            if t.tag_epoch != block_tag_epoch {
                format!("its tag epoch {} is not the block's {block_tag_epoch}", t.tag_epoch)
            } else if Node::tx_filing_d(&tx).is_none() {
                "no filing digest (its clue list)".into()
            } else {
                format!("the tree member verdict is {:?} (canon index {}, ring next {})", n.tree_member_verdict(&tx), n.canon_index, n.canon_recent.next_index())
            }
        } else {
            format!("no spend tuple (usdm spend {}, output units {:?})", Node::is_usdm_spend_tx(&tx), tx.output_units().map(|u| u.len()))
        };
        refused.push(why);
    }
    crate::params::set_canon_live_for_test(None);
    assert!(refused.is_empty(), "⛔ {} of {} pads are not stated spends; the first: {}", refused.len(), pads.len(), refused[0]);
}

/// ⛔ A-F310 (lane speed5-tests, 2026-12-10) — A KEPT PAD A CANONICAL RECORD ALREADY CARRIES IS RETIRED, NEVER LAID AGAIN. A pad stays
/// kept (pooled, its secrets held) across templates until a block lays it; after a reorg or a certified re-anchor the producer's pool
/// can still hold pads whose tags the canonical ring already carries, and every block that lays them loses all 31 at its fold
/// (MEASURED netsim ui-live-coin-swaps c927bcdaa: folds 81–118, 3,516 losses). The control half: a kept pad no record carries stays
/// kept through `lay_pads`; then one record carrying its tags is folded into the ring, and the next `lay_pads` retires it (its
/// secrets and its pool entry both leave).
#[test]
fn af310_a_kept_pad_a_canonical_record_already_carries_is_retired_never_laid_again() {
    crate::params::set_canon_live_for_test(Some(true));
    let mut n = Node::new(super::tests::genesis_block()).expect("a node builds");
    let now = n.chain_time_ms().max(1);
    let parents = n.dag().template_parents();
    let base = n.pad_context_base(now, &parents).expect("a pad context on a fresh switch node");
    let sec = crate::pad::PadSecrets::fresh().expect("OS randomness");
    let tx = crate::pad::pad_tx(&sec, &crate::pad::PadContext { word: 1, ..base }).expect("a pad");
    let (id, tags) = (tx.id, tx.nullifiers.clone());
    assert!(n.mempool.accept_pad(tx).is_ok(), "⛔ the pool refused a pad");
    n.pad_secrets.insert(id, sec);
    n.pad_made_ms.insert(id, now);
    n.pad_epoch = n.canon_index / crate::canon_carrier_core::EPOCH as u64;
    assert!(!n.canon_holds_any_tag(&tags), "⛔ a fresh pad's tags read as carried by a record");
    let _ = n.lay_pads(Vec::new(), now, &parents);
    assert!(n.pad_secrets.contains_key(&id) && n.mempool.contains(&id), "⛔ CONTROL: a kept pad no record carries was retired");
    // one record carrying the pad's tags joins the canonical ring (the record a block that laid it before a re-anchor made)
    let at = n.canon_recent.next_index();
    let recorded: Vec<[u8; 32]> = tags.iter().map(|t| t.0).collect();
    n.canon_recent.push(at, [0u64; 8], std::sync::Arc::new(recorded), std::sync::Arc::new(Vec::new()), 0);
    assert!(n.canon_holds_any_tag(&tags), "⛔ the ring does not read the record's tags");
    let _ = n.lay_pads(Vec::new(), now, &parents);
    crate::params::set_canon_live_for_test(None);
    assert!(!n.pad_secrets.contains_key(&id), "⛔ A-F310: a kept pad a canonical record already carries is still kept");
    assert!(!n.mempool.contains(&id), "⛔ A-F310: a kept pad a canonical record already carries is still pooled, laid again next");
}

/// ⛔ A-F311 (lane speed5-tests, 2026-12-10) — A KEPT PAD DATED PAST THE BLOCK'S LEDGER CLOCK IS RETIRED, NEVER LAID. A pad is dated on
/// the chain clock when made; after the selected tip moves to a chain with a lower median time past, a kept pad's clock is past the
/// ledger the template lays, the whole lay failed and every real spend of the template was evicted, slot after slot (MEASURED netsim
/// ui-live-coin-swaps Earn d8cc1e635: 1,851 lays, the SAT deposit never landed). The control half: a kept pad dated on the chain
/// clock stays kept through `lay_pads`; one dated an hour past the ledger clock is retired (its secrets and its pool entry leave).
#[test]
fn af311_a_kept_pad_dated_past_the_ledger_clock_is_retired_never_laid() {
    crate::params::set_canon_live_for_test(Some(true));
    let mut n = Node::new(super::tests::genesis_block()).expect("a node builds");
    let now = n.chain_time_ms().max(1);
    let parents = n.dag().template_parents();
    let base = n.pad_context_base(now, &parents).expect("a pad context on a fresh switch node");
    let kept = |n: &mut Node, word: u64, clock_ms: u64| {
        let sec = crate::pad::PadSecrets::fresh().expect("OS randomness");
        let tx = crate::pad::pad_tx(&sec, &crate::pad::PadContext { word, clock_ms, ..base.clone() }).expect("a pad");
        let id = tx.id;
        assert!(n.mempool.accept_pad(tx).is_ok(), "⛔ the pool refused a pad");
        n.pad_secrets.insert(id, sec);
        n.pad_made_ms.insert(id, now);
        id
    };
    n.pad_epoch = n.canon_index / crate::canon_carrier_core::EPOCH as u64;
    let ledger = n.template_ledger_clock();
    assert!(base.clock_ms <= ledger, "⛔ CONTROL: a pad made now is dated past the ledger it is laid under");
    let on_time = kept(&mut n, 1, base.clock_ms);
    let ahead = kept(&mut n, 2, ledger + crate::note_transition::SPEND_CLOCK_GRID_MS);
    let _ = n.lay_pads(Vec::new(), now, &parents);
    crate::params::set_canon_live_for_test(None);
    assert!(n.pad_secrets.contains_key(&on_time) && n.mempool.contains(&on_time), "⛔ CONTROL: a kept pad dated on the chain clock was retired");
    assert!(!n.pad_secrets.contains_key(&ahead), "⛔ A-F311: a kept pad dated past the ledger clock is still kept");
    assert!(!n.mempool.contains(&ahead), "⛔ A-F311: a kept pad dated past the ledger clock is still pooled, and the lay fails on it");
}

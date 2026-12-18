// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn credit_read_borrows_complete_sets_and_never_exposes_a_partial_prefix() {
    let key = [12; 32];
    let large = vec![1; CREDIT_INLINE_MAX + 1];
    let entries = vec![large.clone(), vec![4; 19], large, vec![2; 4096]];
    let (sealed, mut wide) = seal_carriages(&entries, &key).unwrap();
    wide.reverse();
    let read = with_credit_set(&sealed, Some(&key), &wide, |items| {
        assert_eq!(items, entries);
        assert!(std::ptr::eq(items[0], wide[1].as_slice()));
        assert!(std::ptr::eq(items[2], items[0]));
        assert!(std::ptr::eq(items[3], wide[0].as_slice()));
        items.len()
    });
    assert_eq!(read, Some(4));
    assert_eq!(with_credit_set(&[], None, &[], |items| items.len()), Some(0));
    assert_eq!(credit_set_real_len(&[], None), Some(0));
    assert!(credit_set_has_entries(&sealed, Some(&key)));
    assert!(!credit_set_has_entries(&sealed, None));
    let refused = |_: &[&[u8]]| -> () { panic!("no prefix may be observed") };
    assert!(with_credit_set(&sealed, Some(&[13; 32]), &wide, refused).is_none());
    assert!(with_credit_set(&sealed[1..], Some(&key), &wide, refused).is_none());
    wide[0][0] ^= 1;
    assert!(with_credit_set(&sealed, Some(&key), &wide, refused).is_none());
    assert!(credit_set_iter(&sealed, Some(&key), &wide).is_none());
}

#[test]
fn credit_read_checked_carriage_opens_once_and_still_requires_its_subject() {
    use crate::consensus::{checked_credit_objects, ConsensusError};
    let mut b = genesis_block();
    let key = [37; 32];
    let note = vec![51; crate::cover::PQ_NOTE_BYTES];
    let tx = crate::bridge_credit_tx::BridgeCreditTx {
        deposit_id: [51; 32],
        asset_tag: usdm_decider::whir_rec_block::USDM_ASSET_TAG,
        amount: 1_000,
        note: note.clone(),
        owner_clue: Vec::new(),
        attestors: Vec::new(),
    };
    let expected = vec![crate::chain_object::carriage_of(&tx.wire()).unwrap()];
    (b.credit_set, b.wide_objects) = seal_carriages(&expected, &key).unwrap();
    b.solstice_object_items = solstice_object_items_of(&expected);
    b.note_commitments = vec![0; crate::cover::BLOCK_NOTE_COMMITMENTS_BYTES];
    b.note_commitments[..32].copy_from_slice(crate::hash::Hash32::hash(&note).as_bytes());
    CREDIT_OPENINGS.with(|n| n.set(0));
    assert!(checked_credit_objects(&b, &key).as_ref() == Ok(&expected));
    let reads = CREDIT_OPENINGS.with(|n| n.get());
    assert_eq!(checked_credit_objects(&b, &[38; 32]), Err(ConsensusError::CreditSetNotCarriage));
    b.note_commitments[0] ^= 1;
    assert_eq!(checked_credit_objects(&b, &key), Err(ConsensusError::CreditObjectWithoutSubject));
    b.note_commitments.clear();
    assert_eq!(checked_credit_objects(&b, &key), Err(ConsensusError::CreditObjectWithoutSubject));
    // The verdict alone permits the reduced or deferred checks. Neither may
    // supply an object to the full reader, even after the earlier success.
    assert_eq!(crate::consensus::credit_set_is_carried_with_its_subjects(&b, Some(&key), true), Ok(()));
    assert_eq!(crate::consensus::credit_set_is_carried_with_its_subjects(&b, None, false), Ok(()));
    b.credit_set.clear();
    b.solstice_object_items.clear();
    assert_eq!(checked_credit_objects(&b, &key), Ok(Vec::new()));
    assert_eq!(reads, 1);
}

#[test]
fn credit_read_hashes_each_attachment_at_most_once_per_reader() {
    let key = [73; 32];
    let wide: Vec<_> = (1..=3).map(|i| vec![i; CREDIT_INLINE_MAX + i as usize]).collect();
    let wanted = vec![wide[2].clone(), vec![5; 17], wide[1].clone(), wide[0].clone(), wide[2].clone()];
    let (sealed, _) = seal_carriages(&wanted, &key).unwrap();
    let count = |call: &dyn Fn()| {
        CREDIT_READ_HASHES.with(|n| n.set(0));
        call();
        CREDIT_READ_HASHES.with(|n| n.get())
    };
    let read = count(&|| assert!(credit_set_iter(&sealed, Some(&key), &wide).as_ref() == Some(&wanted)));
    let check = count(&|| assert!(!credit_set_wide_missing(&sealed, Some(&key), &wide)));
    let mut block = genesis_block();
    block.credit_set = sealed.clone();
    block.wide_objects = wide.clone();
    let door = count(&|| {
        // Fully resolvable frames, but arbitrary bytes are not valid carriages.
        assert_eq!(crate::consensus::credit_set_is_carried_with_its_subjects(&block, Some(&key), false),
            Err(crate::consensus::ConsensusError::CreditSetNotCarriage));
    });
    assert_eq!([read, check, door], [3; 3]);
    block.wide_objects[1][0] ^= 1;
    assert!(credit_set_wide_missing(&sealed, Some(&key), &block.wide_objects));
    assert!(credit_set_iter(&sealed, Some(&key), &block.wide_objects).is_none());
    assert_eq!(crate::consensus::credit_set_is_carried_with_its_subjects(&block, Some(&key), false),
        Err(crate::consensus::ConsensusError::CreditSetWideMissing));
    // An earlier inline-size error takes precedence over a later missing object.
    let missing = wide_ref_of(&wide[1]);
    let oversized = wide[0].clone();
    for (frames, refusal) in [
        (vec![oversized.clone(), missing.clone()], crate::consensus::ConsensusError::CreditSetNotCarriage),
        (vec![missing, oversized], crate::consensus::ConsensusError::CreditSetWideMissing),
    ] {
        block.credit_set = credit_set_seal(&frames, &key).unwrap();
        assert_eq!(crate::consensus::credit_set_is_carried_with_its_subjects(&block, Some(&key), false), Err(refusal));
    }
    let inline = credit_set_seal(&[vec![1; 9]], &key).unwrap();
    assert_eq!(count(&|| assert!(credit_set_iter(&inline, Some(&key), &wide).is_some())), 0);
}

#[test]
fn credit_read_preserves_the_full_seal_and_opening_check() {
    let key = [21; 32];
    for size in [0, 1, 1023, 1024, 1025, CREDIT_SET_FRAME_BUDGET - 4] {
        let frames = if size == 0 { Vec::new() } else { vec![vec![23; size]] };
        let mut reference = credit_seal_check(&key).to_vec();
        reference.extend(credit_set_encode(&frames));
        reference.extend(u32::MAX.to_le_bytes());
        reference.resize(CREDIT_SET_SEALED_BYTES, 0);
        let mut old_mask = vec![0; CREDIT_SET_SEALED_BYTES];
        blake3::Hasher::new_keyed(&key).update(b"MUSD-credit-seal-v1").update(b"mask")
            .finalize_xof().fill(&mut old_mask);
        let mut sealed = credit_set_seal(&frames, &key).unwrap();
        assert_eq!(sealed.len(), CREDIT_SET_SEALED_BYTES);
        assert!(sealed.iter().zip(&old_mask).map(|(a, b)| a ^ b).eq(reference.iter().copied()));
        assert!(credit_set_open(&sealed, Some(&key)).as_deref() == Some(&reference[CREDIT_SET_CHECK_BYTES..]));
        assert!(credit_set_frames(&sealed, Some(&key)).as_ref() == Some(&frames));
        assert!(credit_set_open(&sealed, None).is_none());
        assert!(credit_set_open(&sealed, Some(&[20; 32])).is_none());
        assert!(credit_set_open(&sealed[1..], Some(&key)).is_none());
        sealed[0] ^= 1;
        assert!(credit_set_open(&sealed, Some(&key)).is_none());
    }
    assert_eq!(credit_set_open(&[], None), Some(Vec::new()));
    assert!(credit_set_seal(&[vec![0; CREDIT_SET_FRAME_BUDGET - 3]], &key).is_none());
}

/// Count calls dispatched to the actual serializer, independently of CPU or memory pressure.
#[derive(Default)]
struct Writes {
    bytes: Vec<u8>,
    single: usize,
    bulk: usize,
}

impl postcard::ser_flavors::Flavor for Writes {
    type Output = Self;

    fn try_push(&mut self, x: u8) -> Result<(), postcard::Error> {
        self.single += 1;
        self.bytes.push(x);
        Ok(())
    }

    fn try_extend(&mut self, xs: &[u8]) -> Result<(), postcard::Error> {
        self.bulk += usize::from(xs.len() >= 128);
        self.bytes.extend_from_slice(xs);
        Ok(())
    }

    fn finalize(self) -> Result<Self, postcard::Error> {
        Ok(self)
    }
}

fn body() -> Block {
    let mut b = genesis_block();
    b.pow_proof = vec![21; 45_000];
    b.pair_notes = vec![22; 127];
    b.note_commitments = vec![23; 128];
    b.oli_tags = vec![24; 255];
    b.account_targets = vec![25; 256];
    b.bond_set = vec![26; 16_383];
    b.credit_set = vec![27; 16_384];
    b.dir_set = vec![28; 1];
    b.letter_set = vec![29; 777];
    b.tag_evidence = vec![30; 513];
    b.da_bundle = vec![31; 295_000];
    b.nullifier_proof.carrier = vec![41; 16_384];
    b.nullifier_proof.fold = vec![42; 4096];
    b.nullifier_proof.sparse_carrier = vec![43; 512];
    b.note_transition = Some(crate::note_transition::NoteTransition {
        agg: vec![44; 4096],
        tag_agg: vec![45; 8192],
        tuples: vec![46; 256],
        shape: [0; 8],
        clock_ms: 33,
        bodies: [5; 32],
        tag_epoch: 2,
    });
    b.member_transition = Some(crate::member_transition::MemberTransition {
        agg: vec![47; 4096],
        tuples: vec![48; 2048],
        shape: [0; 8],
    });
    b.cover_transition = Some(crate::note_transition::CoverTransition {
        agg: vec![49; 2048],
        tags: vec![50; 1024],
        shape: [0; 8],
    });
    b
}

#[test]
fn binary_fields_keep_old_lengths_contents_and_json_types() {
    #[derive(Serialize, Deserialize)]
    struct Field(#[serde(with = "crate::block::byte_field")] Vec<u8>);
    for len in [0, 1, 127, 128, 255, 256, 16_383, 16_384, 295_000] {
        let field = Field((0..len).map(|i| i as u8).collect());
        let legacy = postcard::to_allocvec(&field.0).unwrap();
        let bulk = postcard::to_allocvec(&field).unwrap();
        assert_eq!(legacy, bulk);
        assert_eq!(postcard::from_bytes::<Field>(&legacy).unwrap().0, field.0);
        assert_eq!(postcard::from_bytes::<Vec<u8>>(&bulk).unwrap(), field.0);
        assert!(postcard::from_bytes::<Field>(&legacy[..legacy.len() - 1]).is_err());
    }
    assert!(serde_json::from_str::<Field>(r#""ab""#).is_err());
    assert_eq!(
        serde_json::from_str::<Field>("[0,255]").unwrap().0,
        [0, 255]
    );
}

#[test]
fn block_storage_bulk_writes_preserve_the_entire_postcard_record() {
    let block = body();
    let mut empty = body();
    let nt = empty.note_transition.as_mut().unwrap();
    let mt = empty.member_transition.as_mut().unwrap();
    let ct = empty.cover_transition.as_mut().unwrap();
    for field in [
        &mut empty.pow_proof,
        &mut empty.pair_notes,
        &mut empty.note_commitments,
        &mut empty.oli_tags,
        &mut empty.account_targets,
        &mut empty.bond_set,
        &mut empty.credit_set,
        &mut empty.dir_set,
        &mut empty.letter_set,
        &mut empty.tag_evidence,
        &mut empty.da_bundle,
        &mut empty.nullifier_proof.carrier,
        &mut empty.nullifier_proof.fold,
        &mut empty.nullifier_proof.sparse_carrier,
        &mut nt.agg,
        &mut nt.tag_agg,
        &mut nt.tuples,
        &mut mt.agg,
        &mut mt.tuples,
        &mut ct.agg,
        &mut ct.tags,
    ] {
        field.clear();
    }
    let base: Writes = postcard::serialize_with_flavor(&empty, Writes::default()).unwrap();
    let got: Writes = postcard::serialize_with_flavor(&block, Writes::default()).unwrap();
    assert_eq!(got.bytes, postcard::to_allocvec(&block).unwrap());
    // Recorded by the original Vec<u8> serializer at 79aa511d2024.
    assert_eq!(
        blake3::hash(&got.bytes).to_hex().as_str(),
        "539715344a3b9a00755ce1d94cbe5d94c8eba02a21a3cf11a7e89ec23d565b61"
    );
    let decoded: Block = postcard::from_bytes(&got.bytes).unwrap();
    assert_eq!(decoded, block);
    let original = serde_json::to_value(&block).unwrap();
    assert!(original["pow_proof"].is_array());
    assert_eq!(serde_json::from_value::<Block>(original).unwrap(), block);
    let record = postcard::to_allocvec(&(vec![(block.clone(), 9u128, 12u64)], 8u32)).unwrap();
    let (restored, end): (Vec<(Block, u128, u64)>, u32) = postcard::from_bytes(&record).unwrap();
    assert_eq!((restored, end), (vec![(block, 9, 12)], 8));
    for len in [
        0,
        base.bytes.len(),
        got.bytes.len() - 100,
        got.bytes.len() - 1,
    ] {
        assert!(postcard::from_bytes::<Block>(&got.bytes[..len]).is_err());
    }
    let extra = got.single.saturating_sub(base.single);
    eprintln!(
        "fixture {} bytes, digest {}, extra single writes {extra}, large slices {}",
        got.bytes.len(),
        blake3::hash(&got.bytes),
        got.bulk - base.bulk
    );
    assert!(
        extra <= 21 * 3,
        "only length prefixes should need single writes"
    );
    assert_eq!(got.bulk - base.bulk, 19);
}

#[test]
fn envelope_three_segments_read_each_body_once_and_reject_bad_endings() {
    use std::cell::Cell;
    thread_local! { static READS: Cell<usize> = const { Cell::new(0) }; }
    struct Body;
    impl<'de> Deserialize<'de> for Body {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let _bytes = Vec::<u8>::deserialize(d)?;
            READS.with(|c| c.set(c.get() + 1));
            Ok(Self)
        }
    }
    let wide = vec![vec![1u8; 256]];
    let bodies = vec![vec![2u8; 65_536], vec![4u8; 128]];
    let notes = vec![3u8; 512];
    let three = postcard::to_allocvec(&(&wide, &bodies, &notes)).unwrap();
    let tables = vec![vec![5u8; 16_384]];
    let four = postcard::to_allocvec(&(&wide, &bodies, &notes, &tables)).unwrap();
    assert_eq!(
        decode_tail::<Vec<u8>>(&four),
        Some((wide.clone(), bodies.clone(), notes.clone(), tables))
    );
    for bad in [
        vec![0, 0, 0],
        [three.as_slice(), &[0]].concat(),
        [four.as_slice(), &[1]].concat(),
        four[..four.len() - 1].to_vec(),
        three[..three.len() - 1].to_vec(),
    ] {
        assert!(decode_tail::<Vec<u8>>(&bad).is_none());
    }
    READS.with(|c| c.set(0));
    let (w, tx, payload, tables) = decode_tail::<Body>(&three).unwrap();
    assert_eq!(
        (w, tx.len(), payload, tables),
        (wide, bodies.len(), notes, Vec::new())
    );
    let reads = READS.with(Cell::get);
    eprintln!(
        "three-segment envelope: {} transaction bodies, {reads} body reads",
        bodies.len()
    );
    assert_eq!(reads, bodies.len());
}

#[test]
fn relay_full_and_compact_preserve_the_legacy_envelopes_and_local_payload() {
    let tx = crate::defi_batch::as_pq_tx(vec![42; 16_384], 1);
    let wire = postcard::to_allocvec(&tx).unwrap();
    let key = [27; 32];
    for canon in [false, true] {
        crate::params::set_canon_live_for_test(Some(canon));
        for bits in 0..32u8 {
            let mut b = genesis_block();
            b.cover_key = (bits & 1 != 0).then_some(key);
            if bits & 2 != 0 {
                b.wide_objects.push(vec![62; 4096]);
            }
            if bits & 4 != 0 {
                b.tx_ids.push(tx.id);
                b.tx_bodies.push(wire.clone());
            }
            if bits & 8 != 0 {
                b.output_notes = vec![13; 4_096];
            }
            if bits & 16 != 0 {
                b.agg_tables.push(vec![73; 2048]);
            }
            let original = b.clone();
            let mut prefix = postcard::to_allocvec(&b).unwrap();
            if b.cover_key.is_some() {
                prefix.extend_from_slice(&key);
                envelope_put_fronts(&mut prefix, &fronts_or_derived(&b));
            }
            let mut full = prefix.clone();
            let mut compact = prefix;
            let notes = if canon {
                Vec::new()
            } else {
                b.output_notes.clone()
            };
            let ids: Vec<_> = b.tx_ids.iter().map(|h| h.0).collect();
            if b.cover_key.is_some()
                && !(b.wide_objects.is_empty()
                    && ids.is_empty()
                    && notes.is_empty()
                    && b.agg_tables.is_empty())
            {
                full.extend(
                    postcard::to_allocvec(&(&b.wide_objects, &b.tx_bodies, &notes)).unwrap(),
                );
                compact.extend(postcard::to_allocvec(&(&b.wide_objects, &ids, &notes)).unwrap());
                if !b.agg_tables.is_empty() {
                    let tables = postcard::to_allocvec(&b.agg_tables).unwrap();
                    full.extend(&tables);
                    compact.extend(&tables);
                }
            }
            assert_eq!(gossip_encode(&b), full);
            assert_eq!(gossip_encode_compact(&b), compact);
            assert_eq!(b, original);
            if bits == 5 || bits == 21 {
                let decoded = gossip_decode(&full).unwrap();
                assert_eq!(decoded.tx_bodies, b.tx_bodies);
                assert!(matches!(
                    gossip_decode_compact(&compact, |_| None),
                    Some(CompactFill::Miss)
                ));
                let rebuilt =
                    gossip_decode_compact(&compact, |id| (*id == tx.id).then(|| wire.clone()));
                let Some(CompactFill::Whole(rebuilt)) = rebuilt else {
                    panic!("named transaction not restored")
                };
                assert_eq!(gossip_encode(&rebuilt), full);
                full.push(0);
                compact.push(0);
                assert!(gossip_decode(&full).is_none());
                assert!(gossip_decode_compact(&compact, |_| Some(wire.clone())).is_none());
            }
        }
    }
    crate::params::set_canon_live_for_test(None);
}

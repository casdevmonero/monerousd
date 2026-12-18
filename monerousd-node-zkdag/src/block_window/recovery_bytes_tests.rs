// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//! Compare the stored shapes with the original postcard tuples independently of the
//! production adapters. Count how often the codec dispatches one byte at a time.

use super::*;
use crate::sync::FoldCarry;

use postcard::de_flavors::Flavor;

/// Measure the real Slice decoder's byte operations, independently of machine time.
struct Reads<'a> {
    input: postcard::de_flavors::Slice<'a>,
    one: usize,
    large: usize,
}
impl<'a> Flavor<'a> for Reads<'a> {
    type Remainder = (usize, usize);
    type Source = &'a [u8];

    fn pop(&mut self) -> postcard::Result<u8> {
        self.one += 1;
        self.input.pop()
    }
    fn size_hint(&self) -> Option<usize> {
        self.input.size_hint()
    }
    fn try_take_n(&mut self, n: usize) -> postcard::Result<&'a [u8]> {
        self.large += usize::from(n >= 128);
        self.input.try_take_n(n)
    }
    fn finalize(self) -> postcard::Result<Self::Remainder> {
        assert!(self.input.finalize()?.is_empty());
        Ok((self.one, self.large))
    }
}

fn read_counts<T: serde::de::DeserializeOwned>(wire: &[u8]) -> (usize, usize) {
    let mut de = postcard::Deserializer::from_flavor(Reads {
        input: postcard::de_flavors::Slice::new(wire),
        one: 0,
        large: 0,
    });
    let _value = T::deserialize(&mut de).unwrap();
    de.finalize().unwrap()
}

#[test]
fn block_recovery_reads_every_direct_byte_column_as_one_slice() {
    let mut b = crate::block::genesis_block();
    let empty = read_counts::<Block>(&postcard::to_allocvec(&b).unwrap());
    let mut legacy = Vec::new();
    for (i, column) in [
        &mut b.pow_proof,
        &mut b.pair_notes,
        &mut b.note_commitments,
        &mut b.oli_tags,
        &mut b.account_targets,
        &mut b.bond_set,
        &mut b.credit_set,
        &mut b.dir_set,
        &mut b.letter_set,
        &mut b.tag_evidence,
        &mut b.da_bundle,
    ]
    .into_iter()
    .enumerate()
    {
        *column = vec![i as u8; if i == 10 { 295_000 } else { 16_384 }];
        legacy.push(column.clone());
    }
    let old = read_counts::<Vec<Vec<u8>>>(&postcard::to_allocvec(&legacy).unwrap());
    let wire = postcard::to_allocvec(&b).unwrap();
    let actual = read_counts::<Block>(&wire);
    assert_eq!(crate::chain_object::decode_exact::<Block>(&wire), Some(b));
    eprintln!(
        "eleven columns: legacy vector reads {:?}, block reads above empty ({}, {})",
        old,
        actual.0 - empty.0,
        actual.1 - empty.1
    );
    assert_eq!(old.1, 0);
    assert!(old.0 >= 458_840);
    assert_eq!(actual.1 - empty.1, 11);
    assert!(actual.0 - empty.0 <= 33);
}

#[test]
fn saved_note_and_pair_rows_are_identical_across_codecs_and_reopens() {
    use crate::persist::*;
    let dir = std::env::temp_dir().join(format!("usdm-record-encoding-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let snap = dir.join("fixture.snap");
    let rows = vec![
        (
            1u64,
            [3; 32],
            vec![vec![], vec![41; 127], vec![42; 128], vec![43; 16_384]],
            [4; 32],
        ),
        (u64::MAX, [5; 32], vec![vec![44; 295_000]], [6; 32]),
    ];
    let pair: Vec<PairRow> = vec![
        (
            9,
            13,
            vec![(0, vec![]), (7, vec![51; 65]), (10, vec![52; 16_383])],
        ),
        (20, 24, vec![]),
    ];
    let legacy: Writes = postcard::serialize_with_flavor(&rows, Writes::default()).unwrap();
    let old_pair: Writes = postcard::serialize_with_flavor(&pair, Writes::default()).unwrap();
    let file = da_records_path(&snap);
    let pair_file = pair_rows_path(&snap);
    std::fs::write(&file, &legacy.bytes).unwrap();
    std::fs::write(&pair_file, &old_pair.bytes).unwrap();
    assert_eq!(load_da_records(&snap).as_ref(), Some(&rows));
    assert_eq!(load_pair_rows(&snap).as_ref(), Some(&pair));
    for (path, bytes) in [(&file, &legacy.bytes), (&pair_file, &old_pair.bytes)] {
        std::fs::write(path, &bytes[..bytes.len() - 1]).unwrap();
    }
    assert!(load_da_records(&snap).is_none() && load_pair_rows(&snap).is_none());
    std::fs::write(&file, [legacy.bytes.as_slice(), &[0]].concat()).unwrap();
    std::fs::write(&pair_file, [old_pair.bytes.as_slice(), &[0]].concat()).unwrap();
    assert!(load_da_records(&snap).is_none() && load_pair_rows(&snap).is_none());
    save_da_records(&snap, &rows).unwrap();
    save_pair_rows(&snap, &pair).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), legacy.bytes);
    assert_eq!(std::fs::read(&pair_file).unwrap(), old_pair.bytes);
    assert_eq!(load_da_records(&snap).as_ref(), Some(&rows));
    assert_eq!(load_pair_rows(&snap).as_ref(), Some(&pair));
    save_da_records(&snap, &[]).unwrap();
    save_pair_rows(&snap, &[]).unwrap();
    assert_eq!(load_da_records(&snap), Some(vec![]));
    assert_eq!(load_pair_rows(&snap), Some(vec![]));
    std::fs::remove_dir_all(&dir).unwrap();
    let current: Writes =
        postcard::serialize_with_flavor(&RecordBytes::new(&rows), Writes::default()).unwrap();
    let current_pair: Writes =
        postcard::serialize_with_flavor(&PairBytes::new(&pair), Writes::default()).unwrap();
    assert_eq!(current.bytes, legacy.bytes);
    assert_eq!(current_pair.bytes, old_pair.bytes);
    eprintln!(
        "record single writes {} to {}, pair single writes {} to {}",
        legacy.one, current.one, old_pair.one, current_pair.one
    );
    assert_eq!((current.large, current_pair.large), (3, 1));
    assert!(current.one < 512 && current_pair.one < 128);
}

#[derive(Default)]
struct Writes {
    one: usize,
    large: usize,
    bytes: Vec<u8>,
}

impl postcard::ser_flavors::Flavor for Writes {
    type Output = Self;

    fn try_push(&mut self, x: u8) -> postcard::Result<()> {
        self.one += 1;
        self.bytes.push(x);
        Ok(())
    }

    fn try_extend(&mut self, xs: &[u8]) -> postcard::Result<()> {
        self.large += usize::from(xs.len() >= 128);
        self.bytes.extend_from_slice(xs);
        Ok(())
    }

    fn finalize(self) -> postcard::Result<Self> {
        Ok(self)
    }
}

fn side_block(ts: u64) -> Block {
    let mut b = crate::block::genesis_block();
    b.header.timestamp = ts;
    b.pow_proof = vec![51; 16_384];
    b.cover_key = Some([3; 32]);
    b.wide_objects = vec![vec![], vec![61; 127], vec![62; 128]];
    b.tx_bodies = vec![vec![63; 16_383], vec![64; 16_384]];
    b.agg_tables = vec![vec![65; 295_000]];
    b
}

#[test]
fn checkpoint_and_window_bulk_sidecars_preserve_every_historical_field() {
    let b = side_block(123);
    let entry = WindowEntry {
        block: b.clone(),
        blue_work: 17,
        blue_score: 19,
        selected_parent: Some([33; 32]),
        side_cover_key: b.cover_key,
        side_wide: b.wide_objects.clone(),
        side_notes: vec![66; 65_536],
        side_txs: b.tx_bodies.clone(),
        side_tables: b.agg_tables.clone(),
    };
    let mut stored =
        postcard::to_allocvec(&(&b, entry.blue_work, entry.blue_score, entry.selected_parent))
            .unwrap();
    let v1 = decode_entry(&stored).unwrap();
    assert_eq!(v1.block.cover_key, None);
    assert!(
        v1.block.wide_objects.is_empty()
            && v1.block.tx_bodies.is_empty()
            && v1.block.agg_tables.is_empty()
    );
    stored.extend(postcard::to_allocvec(&(b.cover_key, &b.wide_objects)).unwrap());
    let v2 = decode_entry(&stored).unwrap();
    assert_eq!(
        (v2.block.cover_key, &v2.block.wide_objects),
        (b.cover_key, &b.wide_objects)
    );
    assert!(v2.block.tx_bodies.is_empty() && v2.block.agg_tables.is_empty());
    stored.extend(postcard::to_allocvec(&(&entry.side_notes, &b.tx_bodies)).unwrap());
    let v3 = decode_entry(&stored).unwrap();
    assert_eq!(v3.block.tx_bodies, b.tx_bodies);
    assert!(v3.block.agg_tables.is_empty());
    assert!(
        v3.block.output_notes.is_empty(),
        "unrelated notes must stay out"
    );
    stored.extend(postcard::to_allocvec(&b.agg_tables).unwrap());
    let v4 = decode_entry(&stored).unwrap();
    assert_eq!(v4.block, b);
    assert_eq!(v4.side_notes, entry.side_notes);
    assert_eq!(postcard::to_allocvec(&v4).unwrap(), stored);
    let window: Writes = postcard::serialize_with_flavor(&entry, Writes::default()).unwrap();
    assert_eq!(window.bytes, stored);
    assert!(decode_entry(&stored[..stored.len() - 1]).is_none());
    stored.push(0);
    assert!(decode_entry(&stored).is_none());
    let mut json = serde_json::to_value(&entry).unwrap();
    assert!(json["side_notes"].is_array() && json["side_txs"][0].is_array());
    json["side_txs"][0] = serde_json::json!("not an array");
    assert!(serde_json::from_value::<WindowEntry>(json).is_err());

    let mut carry = FoldCarry::default();
    carry.unfolded.push((b.clone(), 17, 19));
    carry.sidecars.push((
        *b.id().as_bytes(),
        b.cover_key,
        b.wide_objects.clone(),
        b.tx_bodies.clone(),
        b.agg_tables.clone(),
    ));
    carry
        .sidecars
        .push(([25; 32], None, vec![], vec![], vec![]));
    let old = postcard::to_allocvec(&(
        &carry.window,
        &carry.ancestors,
        &carry.ancestor_windows,
        &carry.unfolded,
        &carry.covered,
        &carry.sidecars,
    ))
    .unwrap();
    let checkpoint: Writes = postcard::serialize_with_flavor(&carry, Writes::default()).unwrap();
    assert_eq!(checkpoint.bytes, old);
    let window_reads = read_counts::<WindowEntry>(&window.bytes);
    let carry_reads = read_counts::<FoldCarry>(&checkpoint.bytes);
    eprintln!(
        "window reads {:?}, checkpoint reads {:?}",
        window_reads, carry_reads
    );
    assert_eq!((window_reads.1, carry_reads.1), (6, 5));
    assert!(window_reads.0 < 4096 && carry_reads.0 < 4096);
    let restored = crate::chain_object::decode_exact::<FoldCarry>(&old).unwrap();
    assert_eq!(restored.sidecars, carry.sidecars);
    assert_eq!(restored.digest(), carry.digest());
    assert_eq!(postcard::to_allocvec(&restored).unwrap(), old);
    assert!(crate::chain_object::decode_exact::<FoldCarry>(&old[..old.len() - 1]).is_none());
    let mut raw = serde_json::to_value(&carry).unwrap();
    assert!(raw["sidecars"][0][4][0].is_array());
    raw["sidecars"][0][4][0] = serde_json::json!("not an array");
    assert!(serde_json::from_value::<FoldCarry>(raw).is_err());
    eprintln!(
        "window {} bytes, {} single, {} large. checkpoint {} bytes, {} single, {} large",
        window.bytes.len(),
        window.one,
        window.large,
        checkpoint.bytes.len(),
        checkpoint.one,
        checkpoint.large
    );
    assert_eq!(
        (window.large, checkpoint.large),
        (6, 5),
        "proof and every large side field must use a slice"
    );
    assert!(window.one < 4096 && checkpoint.one < 4096);
}

#[test]
fn window_accounting_tracks_stripping_reopen_reorg_and_pruning() {
    let dir = std::env::temp_dir().join(format!("usdm-window-encoding-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let a = side_block(540);
    let b = side_block(541);
    let mut mem = BlockWindow::in_memory();
    let mut disk = BlockWindow::open(dir.clone());
    for w in [&mut mem, &mut disk] {
        assert!(w.keep(&a, 10, 5, None, 4));
        assert!(w.keep(&b, 20, 9, Some(a.id()), 6));
        assert_eq!(w.get(&a.id()).as_ref(), Some(&a));
        assert_eq!(w.get(&b.id()).as_ref(), Some(&b));
    }
    assert_eq!(mem.stored_bytes(), disk.stored_bytes());
    let whole = mem.stored_bytes();
    assert!(whole > 600_000);
    let sizes = mem.len() * std::mem::size_of::<u64>();
    assert_eq!(mem.ram_bytes(), disk.ram_bytes() + whole + sizes);
    for w in [&mut mem, &mut disk] {
        assert_eq!(w.strip_below(6), 1);
        assert_eq!(w.strip_below(6), 0);
        assert!(w.get_whole(&a.id()).is_none());
        assert_eq!(w.get_whole(&b.id()).as_ref(), Some(&b));
        assert_eq!(w.get(&a.id()).unwrap().wide_objects, a.wide_objects);
    }
    let mut disk = BlockWindow::open(dir.clone());
    eprintln!(
        "window encoded lengths before {whole}, stripped memory {}, reopened disk {}",
        mem.stored_bytes(),
        disk.stored_bytes()
    );
    assert_eq!(mem.stored_bytes(), disk.stored_bytes());
    assert!(mem.stored_bytes() < whole);
    assert_eq!(
        mem.ram_bytes(),
        disk.ram_bytes() + mem.stored_bytes() + sizes
    );
    for w in [&mut mem, &mut disk] {
        assert_eq!(w.take(&b.id()), Some((b.clone(), 6)));
        assert!(w.take(&b.id()).is_none());
        assert!(w.keep(&b, 20, 9, Some(a.id()), 6));
        let gone = w.prune_below(6);
        assert_eq!(gone.len(), 1);
        assert_eq!((gone[0].0.id(), gone[0].1), (a.id(), 4));
        let (_, unlinks) = w.seal_epoch();
        BlockWindow::flush_unlinks(&unlinks);
        assert_eq!(w.get_whole(&b.id()).as_ref(), Some(&b));
    }
    assert_eq!(mem.stored_bytes(), disk.stored_bytes());
    let mut disk = BlockWindow::open(dir.clone());
    for w in [&mut mem, &mut disk] {
        assert_eq!(w.take(&b.id()), Some((b.clone(), 6)));
        assert!(w.is_empty());
        assert_eq!(w.stored_bytes(), 0);
        assert_eq!(w.ram_bytes(), 0);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

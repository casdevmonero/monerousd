// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! Bridge payout books belong to node core. They read the current node and the peg
//! ledger when deciding which obligations survive a restart or reorganization.
//! Reuse the ledger's one file namespace, including the simulated process context.
//! Moving the module leaves the persisted records and their paths unchanged.

pub use usdm_ledger::node_files::*;
use std::collections::BTreeMap;

/// ⭐ A-F319 — A COIN LANE'S SETTLEMENT FLOOR, a sibling of its book (`<book>.floor`, through the keystore like the book): the
/// floor `at` (a Solana slot, an Ethereum block, a Zcash height) the lane's reserve reading must reach, and `seen`, the highest
/// final position this node's own source ever witnessed for its payouts, the payout id this node follows for each leg it still
/// owes (v12: a Solana signature it aggregated, sent or located, a Zcash txid it read from the PCZT it judged or located), and
/// (v13) where its search for each released leg's tagged payment resumes in its source's history (a page cursor), so a restart
/// still knows which transaction pays each leg and pages on from where it stopped. [`RECORD_MARK`] then the postcard of
/// [`SettleRecord`]; an older record of 8 bytes is a known floor, and any other content (an unknown floor of an earlier build
/// included) reads unknown. A lane writes it BEFORE its book ([`write_settle_floor`]), so the book never records a dropped
/// obligation without a floor that covers it. A record that does not read, or is missing (lost, never written, or written by a
/// build before floors), is recovered from the book's mark when that mark names the book on disk ([`recovered_from_mark`], v14),
/// and is unknown (HELD) otherwise, until a transaction this node makes in its run shows final ([`SettleFloor::settled_own`],
/// v15), or (A-F354 v17) until the lane sees its coin was never minted ([`SettleFloor::watch`]: known at 0). A sibling file, never a field of the book (books decode exactly, so an older build still reads its book).
/// CACHE-ONLY: this node's own observation of a foreign chain; it decides only its own issuance hold, never chain state.
#[must_use]
pub fn read_settle_floor(book: &std::path::Path) -> SettleRecord {
    // O1-INFINITY-REVIEWED: one record per coin lane: a floor, a mark, and one id and one cursor per leg still owed (the legs in flight).
    // SAFE-FALLBACK: a record that does not read is recovered only from a mark proving the book on disk; else unknown, held issuance
    let unknown = || recovered_from_mark(book);
    match crate::keystore::read_key_file(&book.with_extension("floor")) {
        Ok(bytes) => match bytes.split_first() {
            Some((&RECORD_MARK, rest)) => crate::chain_object::decode_exact::<SettleRecord>(rest).unwrap_or_else(unknown),
            _ => <[u8; 8]>::try_from(bytes.as_slice()).map_or_else(|_| unknown(), |b| SettleRecord { at: Some(u64::from_le_bytes(b)), seen: u64::from_le_bytes(b), ..SettleRecord::default() }),
        },
        // ⭐ A-F354 v17: no record is never a known floor, whatever else is missing (a lost lane's files look like a new lane's); an
        // untouched coin's empty history is made known at 0 by `SettleFloor::watch`, the one place that can tell the two apart
        Err(_) => unknown(),
    }
}

/// ⭐ A-F341 (the floor's v14) — THE BOOK'S MARK (`<book>.mark`, through the keystore like the book; Codex review of 1393135d4, REVIEW
/// abeebb58e5188012). Written right AFTER each book write ([`SettleFloor::write_book`]) while the record's floor is KNOWN, it
/// binds that floor `at` to the book's own digest. The record is written before the book and every floor raise is followed by
/// the lane's save, so every leg that book dropped was paid at or below `at`. [`BOOK_MARK`], then `at` (8 bytes, little-endian),
/// then the book's blake3 digest; [`BOOK_MARK`] alone is a cleared mark (written before each book, so no mark outlives its book).
pub const BOOK_MARK: u8 = 0xFD;

/// The mark of a book whose bytes are `book_bytes`, written while the record covering it had the known floor `at`.
#[must_use]
pub fn book_mark(at: u64, book_bytes: &[u8]) -> Vec<u8> {
    [&[BOOK_MARK][..], &at.to_le_bytes(), blake3::hash(book_bytes).as_bytes()].concat()
}

/// ⭐ A-F341 (the floor's v14) — a settlement record that does not read beside an existing book, recovered from the book's mark: the known floor
/// `at` the mark binds to the book ON DISK (`seen` = `at`), nothing followed and no cursor. The reading then waits for this node's
/// own source to show at least `at` final (the finalized history covering the previous high-water mark), and every leg the book
/// still holds stays owed until that source shows its payment (a released leg is found again by its tag, v13): after catch-up the
/// balances and obligations are those of a node that never lost the record. No payment, relay, clock, consensus-carried position
/// or vault fee. Unknown (HELD) when the mark is missing, cleared, does not read, or names another book: a book written while the
/// floor was unknown, by an older build, or stopped between its write and its mark's, recovers nothing.
/// CACHE-ONLY: this node's own note of its own record; it decides only its own issuance hold.
#[must_use]
fn recovered_from_mark(book: &std::path::Path) -> SettleRecord {
    // O1-INFINITY-REVIEWED: two reads of this lane's own files (its 41-byte mark and its book), only when its record does not read
    let marked = || -> Option<u64> {
        let mark = crate::keystore::read_key_file(&book.with_extension("mark")).ok()?;
        let body = crate::keystore::read_key_file(book).ok()?;
        let Some((&BOOK_MARK, rest)) = mark.split_first() else { return None };
        let (at, digest) = (<[u8; 8]>::try_from(rest.get(..8)?).ok()?, rest.get(8..)?);
        (digest == blake3::hash(&body).as_bytes().as_slice()).then_some(u64::from_le_bytes(at))
    };
    marked().map_or_else(SettleRecord::default, |at| SettleRecord { at: Some(at), seen: at, ..SettleRecord::default() })
}

/// A lane's settlement record ([`read_settle_floor`]): the floor (`None` unknown), the mark, the followed ids and the search cursors.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SettleRecord {
    pub at: Option<u64>,
    pub seen: u64,
    pub follows: BTreeMap<[u8; 32], String>,
    pub cursors: BTreeMap<[u8; 32], String>,
}

/// The first byte of a settlement record ([`read_settle_floor`]).
pub const RECORD_MARK: u8 = 0xFE;

/// Write a lane's settlement record beside `book` ([`read_settle_floor`]). `false` when it was not written (the lane then keeps
/// its book as it was on disk: an obligation still on disk is still owed, which only holds).
#[must_use]
pub fn write_settle_floor(book: &std::path::Path, record: &SettleRecord) -> bool {
    // O1-INFINITY-REVIEWED: one record per coin lane (see read_settle_floor).
    let Ok(body) = postcard::to_allocvec(record) else { return false };
    crate::keystore::write_key_file(&book.with_extension("floor"), &[&[RECORD_MARK][..], &body].concat()).is_ok()
}

/// ⭐ A-F319 v13 — THE TAG A PAYOUT CARRIES FOR EACH LEG IT PAYS: keyed by the paying vault's view seed (every member derives it at
/// key generation, `frost_lane::view_seed`), so only the vault's custodians can tell which payment pays which burn, and every one
/// of them, absent or not, finds a released leg's payment in its own source by it. Solana carries it as a read-only reference key
/// of the leg's transfer (`sol::transfers_message`); Zcash in the payout's encrypted memo (`zec_payout::payout_memo`), which only
/// the redeemer and the vault's outgoing key read. Custodians sign only the payout whose tags are exactly its legs'.
#[must_use]
// CACHE-ONLY: a key derived from this node's own view seed and a leg; it moves no chain state, only names a payment
pub fn payout_tag(view_seed: &[u8; 32], nf: &[u8; 32]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("musdm.payout.tag.v1").update(view_seed).update(nf).finalize().as_bytes()
}

/// ⭐ A-F339 v2 — THE ROW ARCHIVE'S LENGTH: the giving row's view seed and start tick, sealed (40 bytes), then their check (24).
pub const ROW_ARCHIVE_BYTES: usize = 64;

/// ⭐ A-F339 v2 — THE ROW ARCHIVE a replaced row's hand-over carries into the row that receives it: the giving row's view seed `seed`
/// and start tick `since`, sealed under the RECEIVING row's view seed `next` and keyed to the giving row's coin key `giver`, then a
/// 24-byte check over all four. Whoever reads the receiving row's view (its members, and the members of every live row by the
/// seed carry) opens it ([`open_row_archive`]) and so can search the giving row after the chain retires it and every member that
/// knew it is gone: the foreign chain keeps the archive, nothing grows here. Nobody without `next` learns the seed or makes a check
/// that holds. What it says is the giving row's own word: a lane takes it only from a hand-over the chain booked as that row's own
/// move (signed by the row's key, `PegLedger` reserve cost), so it is trusted exactly as far as the row's own signers are.
/// DIGITAL-CASH-PRIVACY-REVIEWED: the archive is sealed; to anyone without the receiving row's view seed it is 64 random bytes.
/// CACHE-ONLY: a derivation from view seeds and a key; it moves no chain state.
#[must_use]
pub fn row_archive(next: &[u8; 32], giver: &[u8; 32], seed: &[u8; 32], since: u64) -> [u8; ROW_ARCHIVE_BYTES] {
    let mut out = [0u8; ROW_ARCHIVE_BYTES];
    blake3::Hasher::new_derive_key("musdm.row-archive.pad.v1").update(next).update(giver).finalize_xof().fill(&mut out[..40]);
    for (o, p) in out[..40].iter_mut().zip(seed.iter().chain(since.to_le_bytes().iter())) {
        *o ^= p;
    }
    let check = blake3::Hasher::new_derive_key("musdm.row-archive.check.v1").update(next).update(giver).update(seed).update(&since.to_le_bytes()).finalize();
    out[40..].copy_from_slice(&check.as_bytes()[..24]);
    out
}

/// ⭐ A-F339 v2 — the giving row's `(view seed, start tick)` an archive `a` holds when it was sealed under `next` for the giving key
/// `giver` and its check holds; `None` otherwise (another receiving row, another giver, a forgery by anyone without `next`, any bit
/// changed).
#[must_use]
pub fn open_row_archive(next: &[u8; 32], giver: &[u8; 32], a: &[u8]) -> Option<([u8; 32], u64)> {
    let a: &[u8; ROW_ARCHIVE_BYTES] = a.try_into().ok()?;
    let mut plain = [0u8; 40];
    blake3::Hasher::new_derive_key("musdm.row-archive.pad.v1").update(next).update(giver).finalize_xof().fill(&mut plain);
    for (p, s) in plain.iter_mut().zip(a[..40].iter()) {
        *p ^= s;
    }
    let seed: [u8; 32] = plain[..32].try_into().ok()?;
    let since = u64::from_le_bytes(plain[32..].try_into().ok()?);
    (row_archive(next, giver, &seed, since) == *a).then_some((seed, since))
}

/// ⭐ A-F319 — ONE DECIDER OF A COIN LANE'S SETTLEMENT FLOOR (the SOL, ETH and ZEC lanes all keep theirs here).
///
/// `at` is the floor ([`read_settle_floor`]); the lane's reserve reading is taken no lower, and `None` is unknown (HELD).
/// A floor is only ever raised to a position this node's OWN source showed a payout final at, never to a source's current
/// reading (a source may lag behind payouts others already saw final; Codex REVIEW of da18ee18b). Every such position is also
/// kept in `seen`, known floor or not, across restarts too, so no later answer authorizes a reading below one of them (Codex
/// REVIEW of 926f7ea34). It is unknown when its record does not read or is missing (A-F354 v17: whether or not a book exists).
/// ⭐ v12, A RELEASE NEVER MAKES THE FLOOR UNKNOWN (Codex REVIEWS of 5fbecd6ed, 1393135d4, b82fd675d0d9f798): a burn the chain
/// released stays in the lane's book, OWED, until this node's own source shows the payment that pays it final. The reserve
/// reading is then exact: nothing is spent to recover, and a leg still counted after it was paid only holds. The payment is
/// found either way below, and each way names one exact transaction. BY ITS ID: the id this node follows for the leg
/// ([`Self::follow`]: a Solana signature it aggregated or sent, a Zcash txid it read from the PCZT it judged), kept in the record
/// so a restart still follows it. ⭐ v13, BY ITS TAG (Codex REVIEWS 51204cfff73e4a4f, 3b645b0c7de05cf6: independent recovery on a
/// quiet chain with no new payment, a peer absent beyond the block window included): every payout carries each leg's
/// [`payout_tag`], which custodians check before they sign, so a released leg this node follows no id of is found in its own
/// source's history of that tag (Solana: the reference key's signatures, paged newest first from the cursor kept in the record, so
/// pages advance across restarts; Zcash: its vault view's own decrypted sends), then followed by that id. Only a transaction the
/// vault itself signed counts, so a copy of a tag is never a payment. The position comes from this node's own source, never a
/// relay, a clock, a later burn or the chain. The floor rises to `max(floor, position)` ([`Self::settled`]) and the leg leaves the
/// book. Reviews kept: never a first relay (Codex REVIEW of a9e68df42), never a clock (REVIEW of bbf62e87d), never a
/// consensus-carried position (REVIEWS 2684f8852d6e5cea, a8578a8512ccd3a2), never a vault fee (REVIEW b82fd675d0d9f798). ⭐ v14 (A-F341),
/// A LOST RECORD (Codex review of 1393135d4, REVIEW abeebb58e5188012: independent finalized history covering every outstanding leg
/// and the previous high-water mark): recovered from the book's mark at that mark when it names the book on disk
/// ([`recovered_from_mark`], [`Self::write_book`]); HELD otherwise. ⭐ v15 (Codex review of 1393135d4, REVIEW 1a8afc2183517fad:
/// recovery without a new customer payment): HELD only until this node's own source shows final a transaction this node made in
/// this run ([`Self::settled_own`]), which was mined after every payment the lost record covered.
/// CACHE-ONLY: this node's own observation of a foreign chain; it decides only its own issuance hold.
/// ⭐ A-F354 v17 — A FLOOR STANDS ONLY ON HISTORY THIS LANE SAW ([`Self::watch`]; Codex REVIEW 3cab6247e369e550 keeps the
/// three cases apart). A lane books a burn only from the event of a block its node applied, while the chain still owes it
/// (`btc_payout::PayoutLane::absorb`), and a burn leaves the owed set only once its payout was final (`Class::ReleaseConfirm`).
/// So a burn this lane never booked was paid before the moment it learned of the miss, and a transaction this node makes after
/// that moment, final in its own source, puts the source past that payment. INITIAL LAUNCH: while nothing of the coin was ever
/// minted on this node's chain (`Node::coin_untouched`) no burn can exist, the empty history is whole, and the floor is known
/// at 0 with no transaction or fee. A RESTART, A RETURNING CUSTODIAN, OR LOST FILES: the lane keeps beside its book the fold of
/// its coin's minted commitments in every vault as they stood once it had taken in a tick's burns (`<book>.minted`,
/// `Node::coin_minted_mark`); every mint and burn of the coin changes it. A run whose chain no longer matches it (a burn applied,
/// saved and never taken in before the node stopped; no lane files at all; a lane older than this mark) is unknown until a
/// transaction this node makes in this run shows final (v15, v16). AFTER A GAP in this run (`Node::payout_gaps`: an adopt
/// jumped past blocks, or a burn's event reached the lane after the chain had paid it): unknown until a witness made after the
/// gap shows final; an own payout made before it no longer counts.
#[derive(Debug, Default)]
pub struct SettleFloor {
    record: SettleRecord,
    witness: Option<Witness>,
    /// ⭐ A-F354 v17: the coin's minted mark kept beside the book (`None`: none, or not 32 bytes)
    minted: Option<[u8; 32]>,
    /// ⭐ A-F354 v17: this run's first watch is done
    watched: bool,
    /// ⭐ A-F354 v17: the node's gap count this lane has answered (both start at 0 in a run)
    gaps_seen: u64,
    /// ⭐ A-F354 v17: a gap in this run made the floor unknown; only a witness made after it makes it known again
    gapped: bool,
    /// ⭐ A-F354 v17: a gap's unknown record, or the clearing of its marks, is not on disk yet: no witness and no new minted mark
    /// until it is (a restart would otherwise read the floor from before the gap)
    unsaved: bool,
}

/// ⭐ A-F354 v17 — the coin's minted mark kept beside `book` ([`SettleFloor`]); `None` when absent or not 32 bytes.
/// CACHE-ONLY: this node's own note of chain state it applied; it decides only its own issuance hold.
#[must_use]
fn kept_minted_mark(book: &std::path::Path) -> Option<[u8; 32]> {
    // O1-INFINITY-REVIEWED: one 32-byte note per coin lane, read once at open
    crate::keystore::read_key_file(&book.with_extension("minted")).ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
}

/// ⭐ A-F341 v16 (Codex review of 1253e4617, REVIEW 75a86fb22a5c018f: recovery without a new payout or hand-over) — A WITNESS IN
/// FLIGHT ([`SettleFloor::witness_in_flight`]): a transaction this node made in this run AND PAID FOR ITSELF, from its own account
/// on the coin's chain, never the vault's, so every reserve reading is exactly as it was. `id` and `lapse` are the lane's own: the
/// transaction its source answers for and what tells it can no longer land (Ethereum: its nonce and its hash; Solana: its
/// signature and its blockhash; Zcash: its txid and the height it was sent at).
/// KEPT ACROSS A RESTART, BOUND TO ITS RECORD (Codex review of d465bb8a1, REVIEW 56ff110f796c7060: an observation outstanding at a
/// restart had no record, so a second fee was paid): `<book>.witnessing` holds it with the digest of the exact record bytes on
/// disk ([`WITNESS_MARK`], then that digest, `lapse` and `id`), written whenever a witness is sent and whenever the record is
/// written while one is outstanding. A restart restores it only beside the same record bytes: a witness was sent after the loss
/// it answers, and every leg dropped since raised `seen` in a record written before its book, so a record lost AGAIN (or
/// rewritten without it) no longer matches and its witness is never taken; a new one is sent. A failed write only costs a fee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub id: String,
    pub lapse: [u8; 32],
}

/// ⭐ A-F341 v16 — the first byte of `<book>.witnessing` ([`Witness`]).
pub const WITNESS_MARK: u8 = 0xFB;

/// ⭐ A-F341 v16 — the witness kept beside `book` when it names the record on disk byte for byte ([`Witness`]); `None` otherwise.
/// CACHE-ONLY: this node's own note of its own transaction; it decides only its own issuance hold.
#[must_use]
fn restored_witness(book: &std::path::Path) -> Option<Witness> {
    // O1-INFINITY-REVIEWED: one fixed-size note per coin lane and its one record, read once at open; nothing grows with the chain
    let kept = crate::keystore::read_key_file(&book.with_extension("witnessing")).ok()?;
    let record = crate::keystore::read_key_file(&book.with_extension("floor")).ok()?;
    let (&mark, rest) = kept.split_first()?;
    let (digest, rest) = rest.split_at_checked(32)?;
    let (lapse, id) = rest.split_at_checked(32)?;
    (mark == WITNESS_MARK && digest == blake3::hash(&record).as_bytes())
        .then(|| Some(Witness { id: String::from_utf8(id.to_vec()).ok()?, lapse: lapse.try_into().ok()? }))
        .flatten()
}

/// ⭐ A-F341 v16 — THIS NODE'S OWN KEY ON A COIN'S CHAIN FOR ITS WITNESS (`<book>.witness`, through the keystore like the book):
/// 32 bytes the OS drew the first time a lane needed one, kept from then on so the account its operator funded stays its own. It
/// holds only what the operator put there for fees; the vault's keys never touch it. `None` when it cannot be read or made.
/// CACHE-ONLY: this node's own key for its own fee account; it moves no chain state.
#[must_use]
pub fn witness_seed(book: &std::path::Path) -> Option<[u8; 32]> {
    // O1-INFINITY-REVIEWED: one 32-byte key per coin lane
    let path = book.with_extension("witness");
    match crate::keystore::read_key_file(&path) {
        Ok(b) => <[u8; 32]>::try_from(b.as_slice()).ok(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            crate::oscall::os_random(&mut seed).ok()?;
            crate::keystore::write_key_file(&path, &seed).ok()?;
            Some(seed)
        }
        Err(_) => None,
    }
}

impl SettleFloor {
    /// The floor kept beside `book`, as [`read_settle_floor`] reads it.
    #[must_use]
    pub fn open(book: &std::path::Path) -> Self {
        // O1-INFINITY-REVIEWED: this lane's own files, read once at open
        let record = read_settle_floor(book);
        let witness = record.at.is_none().then(|| restored_witness(book)).flatten();
        Self { record, witness, minted: kept_minted_mark(book), ..Self::default() }
    }

    /// A known floor (a lane built in memory).
    #[must_use]
    pub fn known(at: u64) -> Self {
        Self { record: SettleRecord { at: Some(at), seen: at, ..SettleRecord::default() }, ..Self::default() }
    }

    /// ⭐ A-F354 v17 — what this lane may stand on, read at every poll after the payout lane took in the tick's burns and before
    /// the lane settles anything ([`SettleFloor`]): `untouched` is whether nothing of its coin was ever minted on this node's chain
    /// (`Node::coin_untouched`), `gaps` the node's gap count (`Node::payout_gaps`), `minted` the coin's minted mark now
    /// (`Node::coin_minted_mark`). Untouched: an unknown floor becomes known at 0, written first. Otherwise this run's first watch
    /// on a chain that does not match the mark kept beside the book, or a gap since the last poll, makes the floor unknown: the
    /// record is written unknown, the book's mark is cleared (so a lost record never recovers to a floor from before) and a
    /// witness sent before is forgotten here and beside the book. Until all of that is on disk, written again at every poll, the
    /// lane sends no witness and keeps no new mark. Then the mark is kept as it stands now: every burn applied so far was taken in.
    /// CACHE-ONLY: this node's own record; it decides only its own issuance hold.
    pub fn watch(&mut self, book: &std::path::Path, untouched: bool, gaps: u64, minted: [u8; 32]) {
        let gap = gaps > self.gaps_seen;
        self.gaps_seen = gaps;
        let first = !std::mem::replace(&mut self.watched, true);
        if untouched {
            let known = SettleRecord { at: Some(0), ..self.record.clone() };
            if self.record.at.is_none() && write_settle_floor(book, &known) {
                (self.record, self.witness, self.gapped) = (known, None, false);
            }
            return;
        }
        if gap || (first && self.minted != Some(minted)) {
            self.gapped |= gap;
            (self.record.at, self.witness, self.unsaved) = (None, None, true);
        }
        if self.unsaved {
            let written = write_settle_floor(book, &self.record);
            let cleared = crate::keystore::write_key_file(&book.with_extension("mark"), &[BOOK_MARK]).is_ok()
                && crate::keystore::write_key_file(&book.with_extension("witnessing"), &[WITNESS_MARK]).is_ok();
            if !(written && cleared) {
                // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed line
                eprintln!("[settle-floor] ⛔ this lane's history has a gap and its unknown record could not be written: held, written again at the next poll");
                return;
            }
            self.unsaved = false;
        }
        if self.minted != Some(minted) && crate::keystore::write_key_file(&book.with_extension("minted"), &minted).is_ok() {
            self.minted = Some(minted);
        }
    }

    /// ⭐ A-F341 v16 — whether the lane should make a witness ([`Witness`]): only while the floor is unknown (HELD), and (A-F354
    /// v17) not while a gap's unknown record is still unwritten.
    #[must_use]
    pub fn wants_witness(&self) -> bool {
        self.record.at.is_none() && !self.unsaved
    }

    /// ⭐ A-F354 v17 — whether an own payout landing can make an unknown floor known ([`Self::settled_own`]): not after a gap in
    /// this run, so a lane then sends its witness without waiting for a payout it has in flight.
    #[must_use]
    pub fn own_payout_counts(&self) -> bool {
        !self.gapped
    }

    /// ⭐ A-F341 v16 — the witness in flight while the floor is unknown; none once it is known.
    #[must_use]
    pub fn witness_in_flight(&self) -> Option<Witness> {
        self.record.at.is_none().then(|| self.witness.clone()).flatten()
    }

    /// ⭐ A-F341 v16 — the lane is about to hand `w` over (every lane calls this BEFORE its chain sees it: Ethereum and Solana with
    /// the id of the bytes they signed, Zcash with the id of the transaction zec-light built and has not broadcast). `true` when it
    /// is kept beside `book` with the record it answers ([`Witness`]) and outstanding from now; its receipt final in this node's
    /// own source goes to [`Self::settled_own`]. `false` (Codex review of 25915ec9d, REVIEW 01d2dec7dc2bfdaa: a write failure was
    /// invisible, so the lane paid and a reopen paid again): nothing is outstanding and the lane must not hand it over, so no fee
    /// is ever paid for a witness a restart could not follow.
    #[must_use]
    pub fn witness_sent(&mut self, w: Witness, book: &std::path::Path) -> bool {
        self.witness = Some(w);
        let kept = write_settle_floor(book, &self.record) && self.bind_witness(book);
        if !kept {
            self.witness = None;
        }
        kept
    }

    /// ⭐ A-F341 v16 — the outstanding witness, written beside `book` bound to the record bytes on disk ([`Witness`]); `true` when
    /// there is none or it was written. Called right after the record itself was written.
    fn bind_witness(&self, book: &std::path::Path) -> bool {
        // O1-INFINITY-REVIEWED: one fixed-size note per coin lane (a mark, a 32-byte digest, a 32-byte lapse, one transaction id)
        let Some(w) = self.witness_in_flight() else { return true };
        crate::keystore::read_key_file(&book.with_extension("floor")).is_ok_and(|record| {
            let kept = [&[WITNESS_MARK][..], blake3::hash(&record).as_bytes(), &w.lapse, w.id.as_bytes()].concat();
            crate::keystore::write_key_file(&book.with_extension("witnessing"), &kept).is_ok()
        })
    }

    /// ⭐ A-F341 v16 — the witness can no longer land (dropped, expired): the lane's next poll sends a new one.
    pub fn witness_lapsed(&mut self) {
        self.witness = None;
    }

    /// The position the reserve reading must reach; `None` = unknown (HELD).
    #[must_use]
    pub fn reading(&self) -> Option<u64> {
        self.record.at
    }

    /// This node's own source shows a payout final at `position`: kept in `seen`, and a known floor rises to it. An unknown floor (a
    /// missing record) stays unknown: it has no history to stand on.
    // CACHE-ONLY: this node's own reading of a foreign chain; it decides only its own issuance hold
    pub fn settled(&mut self, position: u64) {
        self.record.seen = self.record.seen.max(position);
        if let Some(f) = self.record.at {
            self.record.at = Some(f.max(position));
        }
    }

    /// ⭐ A-F341 v15 (Codex review of 1393135d4, REVIEW 1a8afc2183517fad: a record lost beside its book recovers on independent
    /// evidence, with no new customer payment) — A TRANSACTION THIS NODE ITSELF MADE IN THIS RUN shows final at `position` in this
    /// node's own source. A record is lost only between runs (it is read once, at open), and every leg the book dropped before was
    /// paid in a block this node's source showed final before this run began. A transaction first made in this run (its bytes hold
    /// what only this run chose: a PCZT this node built, a signature it aggregated from this run's nonces, an Ethereum signature
    /// whose nonce it freshened) was mined after all of them, so a source that shows it final has reached past the lost high-water
    /// mark: an unknown floor becomes known at everything this node has seen since (`seen`, this position included). Its book's
    /// legs stay owed until their own payments show, as always. A KNOWN floor is left where it is: an own transaction tells nothing
    /// about payments, and a floor raised past a hand-over's reading block refuses that hand-over (`eth_payout`'s judge reads its
    /// block no lower than the floor), so a reverted one could never be sent again.
    /// DURABLE BEFORE IT LIFTS THE HOLD (Codex review of 1253e4617, REVIEW 75a86fb22a5c018f): the known floor is written beside
    /// `book` first and taken only once that write succeeded, so a restart at any moment after reads it known; an unwritten one
    /// stays unknown (HELD) and the next own transaction tries again. Writing the record alone is what `write_before_book` does at
    /// any save: an older book beside it only owes more.
    /// ⭐ A-F354 v17: after a gap in this run ([`Self::watch`]) an own payout may have been made before the gap, so it no longer
    /// counts; only [`Self::witnessed`] does.
    // CACHE-ONLY: this node's own reading of its own transaction; it decides only its own issuance hold
    pub fn settled_own(&mut self, position: u64, book: &std::path::Path) {
        self.record.seen = self.record.seen.max(position);
        if self.record.at.is_some() || self.gapped {
            return;
        }
        self.lift(book);
    }

    /// ⭐ A-F354 v17 — the lane's WITNESS ([`Witness`]) shows final at `position`: as [`Self::settled_own`], after a gap too,
    /// since a gap forgets every witness sent before it, so the one that lands was made after it.
    // CACHE-ONLY: this node's own reading of its own transaction; it decides only its own issuance hold
    pub fn witnessed(&mut self, position: u64, book: &std::path::Path) {
        self.record.seen = self.record.seen.max(position);
        if self.record.at.is_none() {
            self.lift(book);
        }
    }

    /// The unknown floor becomes known at `seen`, written first and taken only once written.
    fn lift(&mut self, book: &std::path::Path) {
        let known = SettleRecord { at: Some(self.record.seen), ..self.record.clone() };
        if write_settle_floor(book, &known) {
            (self.record, self.gapped) = (known, false);
        }
    }

    /// Follow `id`, the transaction that pays each of `legs` (kept in the record by the lane's next write); a search ends.
    pub fn follow(&mut self, legs: &[[u8; 32]], id: &str) {
        for nf in legs {
            self.record.follows.insert(*nf, id.to_string());
            self.record.cursors.remove(nf);
        }
    }

    /// The id this node follows for `nf`, if any.
    #[must_use]
    pub fn followed(&self, nf: &[u8; 32]) -> Option<&str> {
        self.record.follows.get(nf).map(String::as_str)
    }

    /// `nf` left the book, or the transaction followed for it can no longer pay it (failed, lapsed): no id followed, and a search
    /// for it starts again from the newest.
    pub fn unfollow(&mut self, nf: &[u8; 32]) {
        self.record.follows.remove(nf);
        self.record.cursors.remove(nf);
    }

    /// Where the search for `nf`'s tagged payment resumes in this node's source's history; `None` = at the newest.
    #[must_use]
    pub fn cursor(&self, nf: &[u8; 32]) -> Option<&str> {
        self.record.cursors.get(nf).map(String::as_str)
    }

    /// The search for `nf`'s tagged payment resumes at `at` (`None`: at the newest), kept in the record by the lane's next write.
    pub fn set_cursor(&mut self, nf: &[u8; 32], at: Option<String>) {
        match at {
            Some(c) => self.record.cursors.insert(*nf, c),
            None => self.record.cursors.remove(nf),
        };
    }

    /// Write the record beside `book` BEFORE the book; `false` = not done, and the lane must then leave its book as it is on disk.
    #[must_use]
    pub fn write_before_book(&self, book: &std::path::Path) -> bool {
        let written = write_settle_floor(book, &self.record);
        // ⭐ A-F341 v16: an outstanding witness follows its record to the new bytes. Not written, it no longer matches them, so a
        // restart sends a new witness (one more fee), never takes it beside another record.
        // ROOT-LAYER: the record's one writer is where its bytes are made, so the binding to those bytes is made here
        // MUST-STAY-GREEN: floor_witness.py (the record and its durability), floor_v14.py and coin_solvency.py (the book and its mark)
        let _bound = written && self.bind_witness(book);
        written
    }

    /// ⭐ A-F341 (the floor's v14) — write the lane's book between its mark's clearing and, while this record's floor is known, the mark binding
    /// that floor to those exact bytes ([`book_mark`]); only after [`Self::write_before_book`] succeeded. A mark that cannot be
    /// cleared leaves the book as it was on disk (an `Err`: an obligation on disk stays owed, which only holds), so no mark ever
    /// outlives its book; a mark not written after it leaves the cleared one, which recovers nothing (HELD).
    /// CACHE-ONLY: this node's own files; it moves no chain state.
    pub fn write_book(&self, book: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        crate::keystore::write_key_file(&book.with_extension("mark"), &[BOOK_MARK])?;
        crate::keystore::write_key_file(book, bytes)?;
        let marked = self.record.at.is_some_and(|at| crate::keystore::write_key_file(&book.with_extension("mark"), &book_mark(at, bytes)).is_ok());
        if self.record.at.is_some() && !marked {
            eprintln!("[settle-floor] ⛔ the book's mark was not written: a settlement record lost now stays unknown (held)");
        }
        Ok(())
    }
}

/// ⭐ A-F340 — EACH BOOKED BURN'S SET NULLIFIER (the ETH, SOL and ZEC lanes keep theirs beside the book, `<book>.tags`): the
/// nullifier the chain's spent set holds for the burn a leg pays. That is the leg's own key for a cash-out and a pool withdrawal,
/// and the unit close's own nullifier for each of its pieces (a piece's key, `unit_close_tx::piece_key`, is never in the set).
/// A leg goes DORMANT ([`Self::dormant`]) once the chain no longer holds its burn: an adopt abandoned the block that applied it
/// (`Node::burn_on_chain`). It is then counted owed no more and searched for no more, but it is KEPT. DB-125: a burn a jump
/// takes off returns with its block, and its sealed leg is the only copy this custodian holds. It is live again when it returns.
/// Kept in a sibling file, never a field of the book or of the settlement record: both are postcard, and an older record would
/// read unknown. A leg with no tag (booked before this record existed) is never dormant.
/// CACHE-ONLY: this node's own note of which set nullifier proves each burn its book holds; it moves no chain state.
#[derive(Debug, Default)]
pub struct BurnTags {
    tags: BTreeMap<[u8; 32], [u8; 32]>,
}

impl BurnTags {
    /// The tags kept beside `book`.
    /// SAFE-FALLBACK: a missing or unreadable tag file reads as no tags; every leg is then counted owed (held), never dormant.
    #[must_use]
    pub fn open(book: &std::path::Path) -> Self {
        let tags = crate::keystore::read_key_file(&book.with_extension("tags"))
            .ok()
            .and_then(|b| crate::chain_object::decode_exact::<BTreeMap<[u8; 32], [u8; 32]>>(&b))
            .unwrap_or_default();
        Self { tags }
    }

    /// Leg `key` pays the burn whose set nullifier is `tag` (kept by the lane's next write).
    pub fn note(&mut self, key: [u8; 32], tag: [u8; 32]) {
        self.tags.insert(key, tag);
    }

    /// Write the tags of the legs `booked` still holds beside `book`, before the book itself (a leg written without its tag is
    /// only counted owed; a tag left without its leg is dropped here next time). `false` when not written.
    /// O1-INFINITY-REVIEWED: one tag per leg the book holds, the others dropped here
    #[must_use]
    pub fn write_before_book(&mut self, book: &std::path::Path, booked: impl Fn(&[u8; 32]) -> bool) -> bool {
        self.tags.retain(|k, _| booked(k));
        let Ok(body) = postcard::to_allocvec(&self.tags) else { return false };
        crate::keystore::write_key_file(&book.with_extension("tags"), &body).is_ok()
    }

    /// ⭐ A-F340 — whether leg `nf` is DORMANT: it has a tag, the chain no longer shows its release pending, and the chain this node
    /// follows provably does not hold its burn (`Node::burn_on_chain` reads `Some(false)` only on a proof of absence). A leg the
    /// chain released (its burn stays spent for good) is never dormant, nor one whose burn the index cannot describe.
    /// CACHE-ONLY: a read of this node's own chain state; it decides only whether its own lane counts the leg as owed.
    #[must_use]
    pub fn dormant(&self, node: &crate::node::Node, nf: &[u8; 32]) -> bool {
        self.tags.get(nf).is_some_and(|tag| !node.peg().release_pending(nf) && node.burn_on_chain(tag) == Some(false))
    }
}

/// ⭐ A-F343 — THE TICKET KEYS THIS CUSTODIAN OPENED (the BTC ticket book keeps them beside its book, `<book>.ticketkeys`): for each
/// cash-out, or unit close, whose ticket opened here and whose release the chain still owes, the ticket key and the unit close's
/// piece count (0 for a cash-out). An epoch's secret is erased with its round (§19 item 6), so a vault mate that missed the epoch's
/// release hour can open that ticket only with a key handed to it (`btc_payout::LegShare::GiveKey`); a restart must not lose it.
/// Kept in a sibling file, never a field of the book: the book is postcard, and an older build would read it unknown.
/// PRIVACY: sealed at rest through the custody keystore. It reveals nothing this custodian's own book does not: the opened
/// destination already sits in its obligation, and the key goes only to a seated custodian of the paying vault, which signs a
/// payout to that destination anyway.
/// CACHE-ONLY: this custodian's own copy of keys it opened; it moves no chain state.
#[derive(Debug, Default)]
pub struct TicketKeys {
    /// O1-INFINITY-REVIEWED: one 36-byte entry per opened release still owed (the open obligations), dropped by `retain_owed`
    keys: BTreeMap<[u8; 32], ([u8; 32], u32)>,
}

impl TicketKeys {
    /// The keys kept beside `book`.
    /// SAFE-FALLBACK: a missing or unreadable key file reads as no keys; a vault mate that missed a release then asks another seat.
    #[must_use]
    pub fn open(book: &std::path::Path) -> Self {
        let keys = crate::keystore::read_key_file(&book.with_extension("ticketkeys"))
            .ok()
            .and_then(|b| crate::chain_object::decode_exact::<BTreeMap<[u8; 32], ([u8; 32], u32)>>(&b))
            .unwrap_or_default();
        Self { keys }
    }

    /// The key that opened ticket `nf` here, and its piece count.
    #[must_use]
    pub fn get(&self, nf: &[u8; 32]) -> Option<([u8; 32], u32)> {
        self.keys.get(nf).copied()
    }

    /// The releases whose tickets opened here.
    pub fn nullifiers(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.keys.keys()
    }

    /// ⭐ A-F346 — the unit close whose ladder piece `piece` is, among the closes whose ticket opened here (one hash per kept piece).
    #[must_use]
    pub fn unit_of_piece(&self, piece: &[u8; 32]) -> Option<[u8; 32]> {
        self.keys
            .iter()
            .find(|(nf, (_, pieces))| (0..*pieces as usize).any(|i| crate::unit_close_tx::piece_key(nf, i) == *piece))
            .map(|(nf, _)| *nf)
    }

    /// Ticket `nf` opened here under `key` (with `pieces` ladder pieces); written beside `book` at once. `false` when not written.
    #[must_use]
    pub fn note(&mut self, book: &std::path::Path, nf: [u8; 32], key: [u8; 32], pieces: u32) -> bool {
        if self.keys.get(&nf) == Some(&(key, pieces)) {
            return true;
        }
        self.keys.insert(nf, (key, pieces));
        self.write(book)
    }

    /// Drop every key whose release `owed` no longer shows owed, and write beside `book` when one left.
    pub fn retain_owed(&mut self, book: &std::path::Path, owed: impl Fn(&[u8; 32], u32) -> bool) {
        let before = self.keys.len();
        self.keys.retain(|nf, (_, pieces)| owed(nf, *pieces));
        if self.keys.len() != before && !self.write(book) {
            eprintln!("[btc-payout] ⛔ the opened ticket keys did not persist after a release was paid");
        }
    }

    fn write(&self, book: &std::path::Path) -> bool {
        let Ok(body) = postcard::to_allocvec(&self.keys) else { return false };
        crate::keystore::write_key_file(&book.with_extension("ticketkeys"), &body).is_ok()
    }
}

/// ⭐ A-F351 — THE SWEPT DEPOSITS WHOSE RELEASE THE CHAIN STILL OWES, kept by a coin lane beside its book: the id of every minted
/// deposit this custodian's own source showed swept for good, until the chain holds neither its id (the minted book) nor its
/// release key (the owed book). The lane's book drops the deposit at its sweep as before; this keeps the one fact the chain still
/// needs from it, across a restart, so the lane names it in its release ([`crate::node::Node::queue_deposit_swept`]) every poll
/// until the release is applied. A sibling file, never a field of the book: the book is postcard, and an older build would read it
/// unknown.
/// PRIVACY: deposit ids are public (every `PegIn` carries its own); the file says only which of them this custodian saw swept.
/// CACHE-ONLY: decides which releases THIS custodian signs; the chain moves only by the `Class::ReleaseConfirm` a block carries.
/// ⭐ (Codex REVIEW f5211088a56bdf4f) A FILE THAT DID NOT READ IS NEVER WRITTEN OVER: a vault of one custodian has no other
/// observer, so the ids in it are the only record of what the chain still owes. Only a missing file is a first run.
#[derive(Debug, Default)]
pub struct SweptDeposits {
    /// O1-INFINITY-REVIEWED: one 32-byte id per swept deposit whose release the chain has not applied (deposits in flight),
    /// dropped by `retain_owed` once the chain holds nothing of it
    ids: std::collections::BTreeSet<[u8; 32]>,
    /// the file beside the book has not read yet (a read error other than its absence, or damaged bytes not yet kept aside):
    /// every call reads it again first, and nothing is written over it until it has read
    unread: bool,
}

impl SweptDeposits {
    /// The swept deposits kept beside `book`: a missing file is a first run (none); a file that does not read leaves the set
    /// unread ([`Self::load`]), so nothing is written over it.
    #[must_use]
    pub fn open(book: &std::path::Path) -> Self {
        let mut s = Self::default();
        s.unread = !s.load(book);
        s
    }

    /// Read the file beside `book` into the set (its ids join any held here): `true` once it has read, or is absent.
    /// SAFE-FALLBACK: damaged bytes yield every whole id they still hold, each checked against the chain before a release names it
    /// (`Node::deposit_swept_release`), and are kept aside (`swept-damaged`) before the file is written again.
    fn load(&mut self, book: &std::path::Path) -> bool {
        let path = book.with_extension("swept");
        let bytes = match crate::keystore::read_key_file(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(e) => {
                eprintln!("[swept] ⛔ the swept deposits did not read ({e}): kept unread, nothing written over them; read again next poll");
                return false;
            }
        };
        if let Some(ids) = crate::chain_object::decode_exact::<std::collections::BTreeSet<[u8; 32]>>(&bytes) {
            self.ids.extend(ids);
            return true;
        }
        self.ids.extend(salvage_ids(&bytes));
        let kept = crate::keystore::write_key_file(&book.with_extension("swept-damaged"), &bytes).is_ok();
        eprintln!("[swept] ⛔ the swept deposits were damaged: {} whole id(s) kept, the bytes kept aside: {kept}", self.ids.len());
        kept
    }

    /// Whether the file has read (reading it again first while it has not): only then is it written.
    fn readable(&mut self, book: &std::path::Path) -> bool {
        if self.unread && self.load(book) {
            self.unread = false;
        }
        !self.unread
    }

    /// Deposit `d` was swept for good by this node's own source; written beside `book` at once, BEFORE the book drops the deposit
    /// (a crash between the two leaves both, and the next poll notes it again). `false` when not written (or the file has not
    /// read): the caller keeps the deposit in its book, so the next poll tries again.
    #[must_use]
    pub fn note(&mut self, book: &std::path::Path, d: [u8; 32]) -> bool {
        if !self.readable(book) {
            return false;
        }
        if !self.ids.insert(d) || self.write(book) {
            return true;
        }
        self.ids.remove(&d);
        false
    }

    /// Keep each swept deposit for which `owed` answers true (the chain still holds its id or key: the lane queued its release
    /// again); drop the rest, written beside `book` when one left (never while the file has not read).
    pub fn retain_owed(&mut self, book: &std::path::Path, mut owed: impl FnMut(&[u8; 32]) -> bool) {
        let readable = self.readable(book);
        let before = self.ids.len();
        self.ids.retain(|d| owed(d));
        if readable && self.ids.len() != before && !self.write(book) {
            eprintln!("[swept] ⛔ the swept deposits did not persist after a release was applied");
        }
    }

    fn write(&self, book: &std::path::Path) -> bool {
        let Ok(body) = postcard::to_allocvec(&self.ids) else { return false };
        crate::keystore::write_key_file(&book.with_extension("swept"), &body).is_ok()
    }
}

/// The whole ids damaged swept-deposit bytes still hold, read by postcard itself: the set's length, then as many 32-byte ids as
/// the bytes carry whole (a cut file keeps every id before the cut).
fn salvage_ids(bytes: &[u8]) -> std::collections::BTreeSet<[u8; 32]> {
    let mut ids = std::collections::BTreeSet::new();
    let Ok((n, mut rest)) = postcard::take_from_bytes::<u64>(bytes) else { return ids };
    for _ in 0..n {
        let Ok((id, next)) = postcard::take_from_bytes::<[u8; 32]>(rest) else { break };
        ids.insert(id);
        rest = next;
    }
    ids
}

/// One cash-out ticket this node built for its own wallet: the ticket key, the vault its envelopes were sealed to, the epoch its key
/// was encapsulated to, and the order it was kept in (the oldest is evicted first).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TicketHand {
    pub key: [u8; 32],
    pub vault: u32,
    pub epoch: u64,
    pub seq: u64,
}

/// ⭐ A-F343 part 2 — THE TICKET KEYS THIS NODE DREW FOR ITS OWN WALLET'S CASH-OUTS (`<book>.tickethands`, beside the lane's book):
/// the owner's net under custody (`epoch_release` module doc, "the owner reclaims with K"). A ticket opens at custody only from
/// its epoch's release, during the hour after the epoch; a one-bond seat offline that hour, every custodian offline that hour, or
/// a faulty dealer's epoch leaves it unopened for good. This node keeps K until the burn is redeemed and its release paid, and
/// hands it to the paying vault's custodians once that hour has closed (`btc_payout::PayoutLane::hand_ticket_keys`).
/// Kept in a sibling file, never a field of the book: the book is postcard, and an older build would read it unknown.
/// PRIVACY: sealed at rest through the keystore. The node drew K and knows the destination already; K leaves it only sealed to
/// the custodians who were meant to read it at the epoch's release.
/// CACHE-ONLY: this node's own keys for its own wallet's tickets; it moves no chain state.
#[derive(Debug, Default)]
pub struct TicketHands {
    /// O1-INFINITY-REVIEWED: at most `TICKET_HANDS_MAX` keys in all and `TICKET_HANDS_PER_RELEASE` per release; dropped once paid
    hands: BTreeMap<[u8; 32], Vec<TicketHand>>,
    /// ⭐ A-F348 — the ladder pieces of each kept release that is a unit close's (none for a cash-out's), in a sibling file so an
    /// older build reads the keys as before. A close's own key stays an owed release for good; its pieces say when it is paid.
    /// O1-INFINITY-REVIEWED: at most one entry per kept release, dropped with it
    pieces: BTreeMap<[u8; 32], u32>,
}

/// The most ticket keys one release keeps: each `/peg_out_ticket` call draws a fresh ticket, and the wallet binds its burn to one.
pub const TICKET_HANDS_PER_RELEASE: usize = 4;
/// The most ticket keys a node keeps in all (its own wallet's cash-outs not yet paid, and tickets it built but never burned).
pub const TICKET_HANDS_MAX: usize = 256;

impl TicketHands {
    /// The keys kept beside `book`.
    /// SAFE-FALLBACK: a missing or unreadable file reads as no keys; a ticket custody opens at its epoch's release needs none.
    #[must_use]
    pub fn open(book: &std::path::Path) -> Self {
        let hands = crate::keystore::read_key_file(&book.with_extension("tickethands"))
            .ok()
            .and_then(|b| crate::chain_object::decode_exact::<BTreeMap<[u8; 32], Vec<TicketHand>>>(&b))
            .unwrap_or_default();
        // SAFE-FALLBACK: a missing pieces file reads as no unit close (every kept key a cash-out's, as before A-F348)
        let mut pieces = crate::keystore::read_key_file(&book.with_extension("tickethandpieces"))
            .ok()
            .and_then(|b| crate::chain_object::decode_exact::<BTreeMap<[u8; 32], u32>>(&b))
            .unwrap_or_default();
        pieces.retain(|nf, _| hands.contains_key(nf));
        Self { hands, pieces }
    }

    /// Every kept key, by release.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 32], &Vec<TicketHand>)> {
        self.hands.iter()
    }

    /// ⭐ A-F348 — the ladder pieces kept release `nf` opens into: a unit close's count, 0 for a cash-out's.
    #[must_use]
    pub fn pieces(&self, nf: &[u8; 32]) -> u32 {
        self.pieces.get(nf).copied().unwrap_or(0)
    }

    /// Keep `key` for release `nf` (sealed to `vault`'s custodians under `epoch`'s key; `pieces` the ladder pieces of a unit close's
    /// ticket, 0 for a cash-out's) and write beside `book` at once. Over a bound, the oldest key of a release `pending` (given its
    /// pieces) does not show owed goes first; with every kept release owed, the new key is not kept. `false` when it is not kept
    /// or not written.
    #[must_use]
    pub fn keep(&mut self, book: &std::path::Path, nf: [u8; 32], key: [u8; 32], vault: u32, epoch: u64, pieces: u32, pending: impl Fn(&[u8; 32], u32) -> bool) -> bool {
        let seq = self.hands.values().flatten().map(|h| h.seq + 1).max().unwrap_or(0);
        let total = self.hands.values().map(Vec::len).sum::<usize>();
        let mine = self.hands.get(&nf).map_or(0, Vec::len);
        if mine >= TICKET_HANDS_PER_RELEASE {
            if let Some(list) = self.hands.get_mut(&nf) {
                list.remove(0);
            }
        } else if total >= TICKET_HANDS_MAX {
            let oldest = self
                .hands
                .iter()
                .filter(|(n, _)| !pending(n, self.pieces(n)))
                .flat_map(|(n, l)| l.iter().map(move |h| (h.seq, *n)))
                .min();
            let Some((old_seq, old_nf)) = oldest else { return false };
            if let Some(list) = self.hands.get_mut(&old_nf) {
                list.retain(|h| h.seq != old_seq);
                if list.is_empty() {
                    self.hands.remove(&old_nf);
                    self.pieces.remove(&old_nf);
                }
            }
        }
        self.hands.entry(nf).or_default().push(TicketHand { key, vault, epoch, seq });
        if pieces > 0 {
            self.pieces.insert(nf, pieces);
        } else {
            self.pieces.remove(&nf);
        }
        self.write(book)
    }

    /// Drop every release `done` (given its pieces) shows paid, and write beside `book` when one left.
    pub fn retain_unpaid(&mut self, book: &std::path::Path, done: impl Fn(&[u8; 32], u32) -> bool) {
        let before = self.hands.len();
        let pieces = &self.pieces;
        self.hands.retain(|nf, _| !done(nf, pieces.get(nf).copied().unwrap_or(0)));
        let hands = &self.hands;
        self.pieces.retain(|nf, _| hands.contains_key(nf));
        if self.hands.len() != before && !self.write(book) {
            eprintln!("[btc-payout] ⛔ the kept ticket keys did not persist after a cash-out was paid");
        }
    }

    /// The pieces first, then the keys: a process that ends between the two leaves a pieces entry with no key (dropped at open),
    /// never a close's key read as a cash-out's (A-F348).
    fn write(&self, book: &std::path::Path) -> bool {
        let (Ok(pieces), Ok(body)) = (postcard::to_allocvec(&self.pieces), postcard::to_allocvec(&self.hands)) else { return false };
        crate::keystore::write_key_file(&book.with_extension("tickethandpieces"), &pieces).is_ok()
            && crate::keystore::write_key_file(&book.with_extension("tickethands"), &body).is_ok()
    }
}

/// ⭐ A-F339 v2 — the start tick of this node's vault's newest key row (0 before any): a leg booked now is paid by it or a later one
/// (`PayerRows::note_floor`).
/// CACHE-ONLY: a read of this node's own chain state, noted beside its own book.
#[must_use]
pub fn newest_row(node: &crate::node::Node) -> u64 {
    node.peg().vault_keys(node.vault_here()).iter().map(|k| k.since_tick).max().unwrap_or(0)
}

/// ⭐ A-F339 — THE ROWS A RELEASED LEG MAY HAVE BEEN PAID FROM (the SOL and ZEC lanes keep theirs beside the book, `<book>.payers`):
/// each live row's coin key and view seed as this node last saw them, and, for a row the chain has since retired (its key leaves
/// the record, `PegLedger::vault_key_retire`), the height this node first saw it gone. The others may retire a row while this node's
/// own source lags behind a payment it signed; that row is then searched still, while the book owes a leg burned BEFORE that height
/// (no leg burned later can be paid from a row the chain already held empty), and dropped once none is owed. Kept in a sibling
/// file, never a field of the book or of the settlement record: both are postcard, and an older build's would read unknown.
/// ⭐ A-F339 v2: a row this node never saw live (it paid before this node held its seed, and every member that knew it is gone) is
/// learned from the archive its booked hand-over carries into a row this node searches ([`row_archive`]), kept from the height it
/// was learned at under the same rule ([`Self::adopt`]). The walk that learns rows reaches back no further than the row that was
/// newest when this node booked the leg ([`Self::walk_floor`]): no older row was ever asked to pay it.
/// CACHE-ONLY: this node's own note of where to search for its own book's payments; it moves no chain state.
/// ⭐ A-F339 v3 (Codex REVIEW of ccb10fcee: "bounded peak state during a long recovery") — the most rows a lane's walk keeps
/// beside the live ones: its TRAIL ([`PayerRows::trail`]). A lane walks back one row at a time, the newest unread first, passes a
/// row on once it is read and searched ([`PayerRows::pass_on`]), and learns no row while the trail holds this many (the walk
/// waits at that hand-over until one is passed on). So a long recovery reads more rows in turn and never keeps more at once,
/// whatever the vault's history; beside them, only the rows the chain retires meanwhile. Twice `VAULT_KEYS_ALIVE_MAX`, so the rows
/// waiting for their givers to be learned (the rows alive at once) leave the walk room to go on.
/// ⭐ THE ROWS THE CHAIN RETIRES MEANWHILE (Codex's review of a4b02ff22: retirement against consumption) are kept by `refresh`
/// while a leg burned before they were seen gone is owed, and passed on only once searched: none a leg it owes may have been paid
/// from is dropped unless a walk can learn it again. The chain bounds how fast they come: `PegLedger::check_vault_key_retire`
/// retires a row no sooner than a rotation window after it was replaced, and a vault holds at most `VAULT_KEYS_ALIVE_MAX` rows, so
/// it retires at most `VAULT_KEYS_ALIVE_MAX - 1` of them a window.
/// ⭐ A-F339 v4 (Codex's review of baddbc515: "a constant peak across arbitrary outages") — in a lane whose custodians read a row
/// that paid out empty only once a move of the vault NAMED it (the SOL lane: its hand-over into a live row, or a payout's notice,
/// carries the row's archive under the paying row's view seed: `sol_payout::archived_notice`), every retired row a leg may need is
/// learnable again from the live rows. There `refresh(.., named: true)` gives a floorless leg floor 0 (Codex's review of 21eddd54b)
/// and keeps at most this many retired rows, the oldest retired after the burn, letting the newest go (a walk from the live rows
/// reaches them first), whatever this node's own source can read meanwhile. A row this node's own reading found paid out and
/// unnamed when the chain retired it (custodians of an older version signed the retire) is pinned (`PayerRows::pin`) and kept
/// beside them. A lane that names nothing yet (the ZEC lane, `named: false`) keeps every one: they grow only while this node's own
/// source cannot search, by at most `VAULT_KEYS_ALIVE_MAX - 1` a window, and drain at the lane's search rate once it can.
pub const PAYER_TRAIL_MAX: usize = 2 * crate::peg::VAULT_KEYS_ALIVE_MAX;

/// ⭐ A-F339 v4 (Codex's review of 591d0ae1c: "a bound on concurrent retained pins") — the most retired rows a record keeps PINNED
/// ([`PayerRows::pin`]), the oldest, within [`PAYER_TRAIL_MAX`]: one reading's worth (a vault holds at most `VAULT_KEYS_ALIVE_MAX`
/// rows, one of them current, so one reading finds at most this many replaced rows paid out and unnamed). Where every custodian
/// names before it retires, a retired row pinned is one named while this node was not reading (a walk learns it again, and
/// `sol_payout::walk_archives` unpins it): letting it go loses nothing. A pin beyond this many is one more retired unnamed by
/// custodians of an older version: see the rollout note in docs/PAYER-TRAIL-CONSTANT-DEEP-AUDIT-20261214.md.
pub const PAYER_PINS_MAX: usize = crate::peg::VAULT_KEYS_ALIVE_MAX - 1;

#[derive(Debug, Default, Clone)]
pub struct PayerRows {
    /// row start tick → (coin key, view seed, the height this node first saw the row retired, or learned it from an archive)
    /// O1-FOOTPRINT-REVIEWED: the vault's live rows (at most `VAULT_KEYS_ALIVE_MAX`), and a trail of retired or learned rows a leg the
    /// book still owes may have been paid from (A-F339 v3: a lane passes each on once read and searched, and learns none while the
    /// trail holds [`PAYER_TRAIL_MAX`]; A-F339 v4: in a lane that names every retired row the rows the chain retires meanwhile are
    /// capped at it too, beside the pinned ones (`pins`); otherwise they are kept while this node's own source cannot search them,
    /// at most `VAULT_KEYS_ALIVE_MAX - 1` a rotation window: see [`PAYER_TRAIL_MAX`])
    rows: BTreeMap<u64, ([u8; 32], [u8; 32], Option<u64>)>,
    /// ⭐ A-F339 v2 — owed leg → the start tick of the vault's newest row when this node booked it
    /// O1-FOOTPRINT-REVIEWED: one entry a leg the book owes, pruned with the book at every refresh
    floors: BTreeMap<[u8; 32], u64>,
    /// ⭐ A-F339 v4 (Codex's review of 21eddd54b) — the start ticks of kept rows this node's OWN reading found paid out (or carrying
    /// another row's name) and named by no move, when the chain retired them anyway ([`Self::pin`]): no walk can learn such a row
    /// again, so neither the cap nor a lane's slide lets it go; it leaves as `refresh` lets any row go, once no leg owed needs it,
    /// or once a walk learns it again (`sol_payout::walk_archives`)
    /// O1-FOOTPRINT-REVIEWED: the replaced rows (at most `VAULT_KEYS_ALIVE_MAX - 1`) and at most [`PAYER_PINS_MAX`] retired ones,
    /// pruned at every refresh (Codex's review of 591d0ae1c)
    pins: std::collections::BTreeSet<u64>,
    /// ⭐ A-F339 v4 (Codex's review of 21eddd54b: the floorless case) — RAM only, set by every `refresh` of a lane that names every
    /// retired row: the lowest burn height of a leg owed with floor 0 (booked with none). A row that retired after it may have retired
    /// on the word of custodians of a version that names nothing (and was this leg's payer): it is HELD ([`Self::held`]), never passed
    /// on, only capped (the newest first) while such a leg is owed.
    /// O1-FOOTPRINT-REVIEWED: one height
    floorless_from: Option<u64>,
    /// ⭐ A-F339 v4 — RAM only: the start ticks of kept rows learned from an archive ([`Self::adopt`]): a walk learns each again, so it
    /// is passed on in any era, and the cap lets the rows this node saw retire go before it.
    /// O1-FOOTPRINT-REVIEWED: at most one entry a kept row, pruned to them at every refresh
    learned: std::collections::BTreeSet<u64>,
    /// ⭐ A-F339 v4 (Codex's review of 7eda99504) — RAM only: the lane's last `refresh` capped the trail (`named`), so an adoption
    /// caps it before it writes too ([`Self::cap`])
    /// O1-FOOTPRINT-REVIEWED: one flag
    capped: bool,
}

/// ⭐ A-F339 v4 — two records are the same when what is written beside the book is (the RAM-only `floorless_from` and `learned` aside)
impl PartialEq for PayerRows {
    fn eq(&self, other: &Self) -> bool {
        (&self.rows, &self.floors, &self.pins) == (&other.rows, &other.floors, &other.pins)
    }
}

impl Eq for PayerRows {}

impl PayerRows {
    /// The rows kept beside `book`.
    /// SAFE-FALLBACK: a missing or unreadable file reads as no row kept; a retired row is then not searched, and its legs stay owed (held).
    #[must_use]
    pub fn open(book: &std::path::Path) -> Self {
        // ⭐ A-F339 v4: the rows and floors, then the pins when there are any (a record with none is the bytes a version before wrote)
        type KeptRows = BTreeMap<u64, ([u8; 32], [u8; 32], Option<u64>)>;
        let bytes = crate::keystore::read_key_file(&book.with_extension("payers")).ok().unwrap_or_default();
        let kept = crate::chain_object::decode_exact::<(KeptRows, BTreeMap<[u8; 32], u64>)>(&bytes).map(|(rows, floors)| (rows, floors, Default::default()));
        let (rows, floors, pins) = kept.or_else(|| crate::chain_object::decode_exact(&bytes)).unwrap_or_default();
        Self { rows, floors, pins, ..Self::default() }
    }

    /// ⭐ A-F339 v4 (Codex's review of 21eddd54b) — PIN the kept row that started at `since` (`unnamed`), or unpin it: this node's own
    /// latest reading found it paid out (or carrying another row's name) and named by no move. A v4 custodian signs no retire of such
    /// a row (`sol_payout::replaced_empty`); should the chain retire it all the same (custodians of a version before A-F339 v4
    /// signing), no walk could learn it again, so a pinned row is never capped or passed on ([`Self::pass_on`]). A later reading
    /// that finds it named unpins it, and so does a walk that learns it again (a retire this node did not see the naming of). Only
    /// a row that may hold a payment a leg owed needs is pinned ([`Self::pinnable`]), and `refresh` keeps at most
    /// [`PAYER_PINS_MAX`] retired ones pinned.
    pub fn pin(&mut self, book: &std::path::Path, since: u64, unnamed: bool) {
        let changed = if unnamed { self.pinnable(since) && self.pins.insert(since) } else { self.pins.remove(&since) };
        if changed {
            self.write(book);
        }
    }

    /// ⭐ A-F339 v4 (Codex's review of 591d0ae1c) — whether the row that started at `since` may be pinned: it is kept, and it started
    /// at the walk's floor or later (an older row was replaced before any leg owed was booked, so it paid none: [`Self::walk_floor`]).
    /// CACHE-ONLY: decides only what this node's own record keeps.
    fn pinnable(&self, since: u64) -> bool {
        self.rows.contains_key(&since) && since >= self.walk_floor()
    }

    /// This pass's live rows `(start tick, coin key, view seed)` at chain height `tip`, and `owed`, every leg the book still owes with
    /// its burn height: every row to search, newest first, the live ones and the retired or learned ones still kept. The file beside
    /// `book` is written when what it keeps changed (a write that fails keeps the rows in memory, and says so).
    /// O1-INFINITY-REVIEWED: the vault's live rows, the retired or learned rows a leg the book still owes may have been paid from, and
    /// one floor a leg the book owes
    pub fn refresh(&mut self, book: &std::path::Path, live: &[(u64, [u8; 32], [u8; 32])], tip: u64, owed: &[([u8; 32], u64)], named: bool) -> Vec<(u64, [u8; 32], [u8; 32])> {
        let (rows, floors, pins) = (self.rows.clone(), self.floors.clone(), self.pins.clone());
        let owed_from = owed.iter().map(|(_, h)| *h).min();
        for (since, key, seed) in live {
            self.rows.insert(*since, (*key, *seed, None));
        }
        for (since, (_, _, gone)) in &mut self.rows {
            if gone.is_none() && !live.iter().any(|(s, _, _)| s == since) {
                *gone = Some(tip);
            }
        }
        self.rows.retain(|_, (_, _, gone)| gone.is_none_or(|g| owed_from.is_some_and(|h| h < g)));
        self.floors.retain(|nf, _| owed.iter().any(|(o, _)| o == nf));
        // ⭐ A-F339 v4 (Codex's review of 21eddd54b: the floorless case): in a lane whose custodians retire a row that paid out only
        // once a move of the vault names it (`named`: `sol_payout::names_row`), a leg with no floor (booked by a version before
        // A-F339 v2, or its floor lost with this file) walks back to the start: floor 0, every archive read, one row at a time
        if named {
            for (nf, _) in owed {
                self.floors.entry(*nf).or_insert(0);
            }
        }
        // ⭐ A-F339 v4: its FLOORLESS ERA: rows retired after such a leg's burn are held (`Self::held`), never passed on
        self.floorless_from = owed.iter().filter(|(nf, _)| named && self.floors.get(nf) == Some(&0)).map(|(_, h)| *h).min();
        // ⭐ A-F339 v4: there, a walk learns any retired row a leg may need again from the live rows, so the trail keeps at most
        // PAYER_TRAIL_MAX, the oldest retired after the burn, and the newest go first (a walk from the live rows reaches them first):
        // the rows this node saw retire before the ones it learned from an archive (the walk's own finds), a pinned row (`Self::pin`:
        // this node's own reading contradicts the retire) never
        let pinnable: Vec<u64> = self.pins.iter().copied().filter(|since| self.pinnable(*since)).collect();
        self.pins = pinnable.into_iter().collect();
        // ⭐ A-F339 v4 (Codex's review of 591d0ae1c): at most PAYER_PINS_MAX retired rows pinned, the oldest (the newer ones fall
        // under the cap as any row: where every custodian names before it retires, a walk learns them again)
        let retired_pins: Vec<u64> = self.pins.iter().copied().filter(|since| self.rows.get(since).is_some_and(|(_, _, gone)| gone.is_some())).collect();
        for since in retired_pins.into_iter().skip(PAYER_PINS_MAX) {
            self.pins.remove(&since);
        }
        self.learned.retain(|since| self.rows.contains_key(since));
        self.capped = named;
        if named {
            self.cap();
        }
        if self.rows != rows || self.floors != floors || self.pins != pins {
            self.write(book);
        }
        self.rows.iter().rev().map(|(since, (key, seed, _))| (*since, *key, *seed)).collect()
    }

    /// ⭐ A-F339 v2 — note, once, the start tick `newest` of the vault's newest row when this node books leg `nf`: whatever row pays
    /// the leg is that one or a later one.
    pub fn note_floor(&mut self, book: &std::path::Path, nf: [u8; 32], newest: u64) {
        if !self.floors.contains_key(&nf) {
            self.floors.insert(nf, newest);
            self.write(book);
        }
    }

    /// ⭐ A-F339 v2 — HOW FAR BACK THE WALK REACHES: the oldest floor of any leg the book owes (`u64::MAX`, no walk, when none has
    /// one; `refresh` keeps the floors of owed legs only). A row that started before it was replaced before any owed leg was booked,
    /// so it never paid one. It never falls: a leg booked later notes a floor no older (the newest row only grows), so what one walk
    /// passed over is never needed by a later one. A leg with no floor (booked by an older version, or noted in a file since lost) is,
    /// in a lane that names every retired row, given floor 0 by `refresh` (A-F339 v4: every archive read back to the start); in
    /// another it is walked for by no row: it is searched under the live rows and the retired ones this node saw.
    #[must_use]
    pub fn walk_floor(&self) -> u64 {
        self.floors.values().min().copied().unwrap_or(u64::MAX)
    }

    /// ⭐ A-F339 v2 — keep the row a booked hand-over's archive named (`start tick`, coin key, view seed), learned at chain height
    /// `tip`: searched while the book owes a leg burned before `tip`, under the rule of a retired one. A row already kept (by its start
    /// tick or its key) is never replaced. `true` when it was added.
    pub fn adopt(&mut self, book: &std::path::Path, since: u64, key: [u8; 32], seed: [u8; 32], tip: u64) -> bool {
        if self.holds(since, &key) {
            return false;
        }
        self.rows.insert(since, (key, seed, Some(tip)));
        self.learned.insert(since); // ⭐ A-F339 v4: a walk learns it again (`Self::held`)
        if self.capped {
            self.cap(); // ⭐ A-F339 v4 (Codex's review of 7eda99504): what is written is capped too, not only the next refresh
        }
        self.write(book);
        true
    }

    /// ⭐ A-F339 v4 — THE CAP of a lane that names every retired row (Codex's review of baddbc515): the trail keeps at most
    /// [`PAYER_TRAIL_MAX`] rows, letting the newest go first (a walk from the live rows reaches them first): the rows this node saw
    /// retire before the ones it learned from an archive (the walk's own finds), a pinned row ([`Self::pin`]) never. `refresh` and
    /// `adopt` both cap before they write (Codex's review of 7eda99504: a row a walk learns past the rows held for a floorless era,
    /// which fill no slot against it, is never written beside more than the bound).
    /// CACHE-ONLY: decides only what this node's own record keeps.
    /// O1-INFINITY-REVIEWED: the trail's rows: at most PAYER_TRAIL_MAX, plus the rows one refresh marks retired or one adoption
    fn cap(&mut self) {
        let trail: Vec<u64> = self.rows.iter().filter(|(_, (_, _, gone))| gone.is_some()).map(|(since, _)| *since).collect();
        let over = trail.len().saturating_sub(PAYER_TRAIL_MAX);
        let (learned, seen): (Vec<u64>, Vec<u64>) = trail.iter().rev().copied().partition(|since| self.learned.contains(since));
        let gone: Vec<u64> = seen.into_iter().chain(learned).filter(|since| !self.pins.contains(since)).take(over).collect();
        for since in gone {
            self.rows.remove(&since);
        }
    }

    /// ⭐ A-F339 v3 — whether a row is kept by its start tick or its key (live, retired or learned).
    #[must_use]
    pub fn holds(&self, since: u64, key: &[u8; 32]) -> bool {
        self.rows.contains_key(&since) || self.rows.values().any(|(k, ..)| k == key)
    }

    /// ⭐ A-F339 v3 — the rows kept that are no longer live (retired, or learned from an archive), as (start tick, key): the TRAIL.
    #[must_use]
    pub fn trail(&self) -> Vec<(u64, [u8; 32])> {
        self.rows.iter().filter(|(_, (_, _, gone))| gone.is_some()).map(|(since, (key, ..))| (*since, *key)).collect()
    }

    /// ⭐ A-F339 v3 — whether every leg in `owed` has a floor (`note_floor`): the walk can then learn any row passed on again from the
    /// live rows, its successor's booked hand-over naming it in an archive. A leg booked by a version before A-F339 v2 has none: in a
    /// lane that names every retired row `refresh` gives it floor 0 (A-F339 v4); in another, while such a leg is owed no row is
    /// passed on (its rows are kept as `refresh` keeps them, while it is owed).
    #[must_use]
    pub fn walks_back<'a>(&self, mut owed: impl Iterator<Item = &'a [u8; 32]>) -> bool {
        owed.all(|nf| self.floors.contains_key(nf))
    }

    /// ⭐ A-F339 v3 — whether the trail holds [`PAYER_TRAIL_MAX`] rows: a walk learns no row more until one is passed on.
    #[must_use]
    pub fn trail_full(&self) -> bool {
        // ⭐ A-F339 v4: a row held for a floorless era fills no slot (the walk is never stalled behind rows no lane passes on; the cap
        // lets them go before the walk's finds); a pinned row does (Codex's review of 591d0ae1c: the cap never lets it go, so a walk
        // learning past it would have its finds capped and learned again, a loop)
        self.trail().iter().filter(|(since, _)| self.pins.contains(since) || !self.held(*since)).count() >= PAYER_TRAIL_MAX
    }

    /// ⭐ A-F339 v4 (Codex's review of 21eddd54b) — whether the kept row `since` is HELD: pinned ([`Self::pin`]), or retired in a
    /// floorless era (after the burn of a leg owed with floor 0: `floorless_from`) and not learned from an archive. A row of a
    /// floorless era may have retired unnamed on the word of custodians of a version that names nothing, and been that leg's payer:
    /// no walk could learn it again. No lane passes a held row on ([`Self::pass_on`]); it fills no slot against the walk
    /// ([`Self::trail_full`]) and holds no lap open (a lane's lap ends once only held rows are left).
    #[must_use]
    pub fn held(&self, since: u64) -> bool {
        let floorless = || !self.learned.contains(&since) && self.rows.get(&since).is_some_and(|(_, _, gone)| gone.zip(self.floorless_from).is_some_and(|(g, h)| h < g));
        self.pins.contains(&since) || floorless()
    }

    /// ⭐ A-F339 v3 — PASS A ROW ON: drop the trail row that started at `since` (a live row is never dropped here). Its lane calls this
    /// once every leg it has not found has searched the row and the row's own hand-overs are read (its givers kept): an older row
    /// that paid is reached through them, and the row itself is learned again from its successor on the next lap. ⭐ A-F339 v4: a
    /// held row ([`Self::held`]) is never passed on: no walk may learn it again. `true` when the row was passed on.
    pub fn pass_on(&mut self, book: &std::path::Path, since: u64) -> bool {
        let gone = self.rows.get(&since).is_some_and(|(_, _, gone)| gone.is_some()) && !self.held(since);
        if gone {
            self.rows.remove(&since);
            self.write(book);
        }
        gone
    }

    fn write(&self, book: &std::path::Path) {
        // ⭐ A-F339 v4: with no pin, the bytes a version before wrote
        let bytes = if self.pins.is_empty() { postcard::to_allocvec(&(&self.rows, &self.floors)) } else { postcard::to_allocvec(&(&self.rows, &self.floors, &self.pins)) };
        let written = bytes.ok().is_some_and(|b| crate::keystore::write_key_file(&book.with_extension("payers"), &b).is_ok());
        if !written {
            eprintln!("[payer-rows] ⛔ the payer rows were not written: a retired or learned row is searched only until this node restarts");
        }
    }
}

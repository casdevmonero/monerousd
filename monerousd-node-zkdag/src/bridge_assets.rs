// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! ⭐ THE ONE TABLE OF BRIDGE COINS (user 2026-11-10: the bridge widens from Bitcoin and Monero to more coins, and
//! "if the btc and xmr bridge get stronger and more secure, so do those as well automatically").
//!
//! WHAT WAS WRONG. Which coins the bridge holds was written down in many places, each as a two-way choice: `peg::ASSETS`,
//! `BRIDGE_LEDGERS`, `COIN_LEDGERS`, `defi_batch::pair_y_tag` (`if pair == 0 { Bitcoin } else { Monero }`),
//! `peg_pool::coin_denoms`, the price route's ticker lookup, the wallet's `match asset { "BTC" => 1e8, "XMR" => 1e12 }`
//! and the app's own list. A third coin added at one of them and not the others is a coin the chain half knows: the class
//! this project has met four times as "fixed one of N" (§9.5).
//!
//! THE SHAPE. One row per coin, here. A row states the facts every door needs and nothing a door decides: the ticker and
//! name people read, how many atoms make one coin, what an observer of the coin's own chain can see, and the ledgers and
//! pool pair the chain already gives it. Every reader asks this table. A coin is offered by adding its row once its vault,
//! watcher and payout lane exist on real nodes; a row never stands for a coin the bridge cannot yet hold (testnet equals
//! production: nothing is listed that does not work).
//!
//! WHAT A ROW DOES NOT CARRY: a price (the chain's price mark, `price_mark_tx`), a balance or a count (DIGITAL CASH: the
//! reserve's amounts are committed, never served), or any key (custody keys are each custodian's own, `btc_payout`,
//! `xmr_custody`).
//!
//! BORROWED: THORChain's chain and pool registry (one entry per external asset, every module reads the same entry).
//! ROOT-LAYER: constants only; this module moves no value and admits no outside bytes (it is not a door, §9.6).
//! Cons, quantified: none at rest and none on the wire (a `&'static` table of two rows today, 0 bytes in any block).

/// What an observer of the coin's OWN chain can see of a deposit or a payout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainView {
    /// Amounts, addresses and times are all visible (Bitcoin).
    Public,
    /// Amounts and owners are hidden by the coin's own chain (Monero).
    Shielded,
}

impl ChainView {
    /// The word the wallet and the apps show for it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            ChainView::Public => "public",
            ChainView::Shielded => "shielded",
        }
    }
}

/// ⭐ WHAT AUTO-OPSEC DOES WITH A DEPOSIT OF THIS COIN. Auto-OPSEC is the wallet's ONE privacy setting, on by default
/// (user 2026-10-28), and it is on by default for every coin this table will ever hold (user 2026-11-12, verbatim: "make
/// sure auto opsec is on by default for the new native assets as well (eth, sol, zec etc)"). What the setting does for a
/// deposit depends on what the coin's own chain shows, so every row names its defence here. There is no arm for
/// "nothing": a coin cannot enter the table without one, and every flow that acts on a deposit matches on this field,
/// never on a ticker (MEASURED 2026-11-12, lane goods: the swap's entry-mix branch read `from == "BTC"`, so a new public
/// coin added through this table would have minted with no deposit defence at all). A coin whose chain needs a defence
/// not listed adds its arm, and each `match` on it stops compiling until that flow implements it. The payout side is the
/// shared lane's for every row (standard rungs, each in its own batch among other people's, to fresh addresses), and a
/// row is added only when `swap_linkability` holds for it (spec `docs/BRIDGE-MORE-COINS-SPEC-20261110.md` §4).
/// AI RESISTANT: (b) ordinary code; the claim it protects is measured by the linkability census, not declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositOpsec {
    /// The coin's own chain shows the deposit (amount, address, time): it is co-signed into the entry mix before it
    /// mints, so what leaves the mix cannot be told from anyone else's (Bitcoin: the wallet's `coin_swap_mix_start`).
    EntryMix,
    /// The coin's own chain hides amounts and owners, and the deposit goes to a one-time address of the vault: there is
    /// nothing on that chain for a mix to hide (Monero).
    OwnChainShielded,
    /// An ACCOUNT chain (Ethereum, Solana): a sender is public and there is no CoinJoin to join, so the defence is the cash-out
    /// ladder's own shape on the way in (B3-MIX, BORROWED: `peg_pool`'s rungs, §BR-1): the wallet cuts a swap of the held coin into the
    /// coin's standard rungs (`BridgeCoin::coin_denoms`), sends each from the person's own key to its own ONE-TIME deposit address
    /// (`eth_vault::deposit_address`, `frost_sol::deposit_account`), and each rung is minted as a hidden note and swapped as a sealed
    /// order in a SAT batch among everyone's rungs. No amount and no single deposit ties the person's coin to what they receive; that
    /// the sender of the rungs used the bridge is visible, as it is for any deposit on a public chain.
    PublicOneTime,
}

/// ⭐ HOW A COIN'S OWN ADDRESSES ARE RECOGNISED (audit `docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md` E3/E5): every door that asks
/// "which coin is this deposit?" asks the table, never a two-way choice. MEASURED why: `peg::bridge_ledger_of` and
/// `deposit_unit_matches` read "a Monero address is Monero's, any other address is the native (Bitcoin) one", and
/// `defi_batch::pair_y_tag` read "pair 0 is Bitcoin, any other pair is Monero" — a third coin added at the table would have had its
/// `0x…` deposits minted as Bitcoin and its pool read as Monero's. The kinds are tried in the table's order, most specific first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    /// A Monero address (`bridge::is_monero_address`).
    Monero,
    /// An Ethereum address (`0x` and forty hex digits, EIP-55 or one case; `eth_vault::parse_address`).
    Ethereum,
    /// A Solana account (Base58 of exactly thirty-two bytes, `sol::parse_address`). Tried after Monero's kind, so a Monero address
    /// (Base58 of far more bytes) is never read as one, and a Bitcoin Base58 address decodes to twenty-five bytes, never thirty-two
    /// (the same decode as `sol::parse_address`).
    Solana,
    /// ⭐ B5-ROW: a Zcash unified address (ZIP 316: Bech32m `u1…` / `utest1…` / `uregtest1…`, F4Jumble'd) that carries an ORCHARD
    /// receiver (`zcash_address`'s own decoder: encoding only, no curve). The vault's deposits are diversified Orchard addresses of one
    /// FROST key (`frost_zec`, zec-light's vault mode), so no other Zcash address is the vault's.
    Zcash,
    /// The native reserve's address: what no more specific kind claims (today's rule for Bitcoin, unchanged; a row with a
    /// kind of its own — an Ethereum `0x…`, a Solana key — claims its addresses first).
    NativeRest,
}

impl AddressKind {
    /// ⭐ B4-LANE: whether a vault's key for this coin is GENERATED by its members together (a FROST key, recorded on the chain:
    /// `PegLedger::vault_coin_keys`) rather than derived from the key row (Bitcoin's leaf, Monero's announced wallet, Ether's
    /// CREATE2 vault). The key-generation lane (`frost_lane`) runs for every coin whose kind says so.
    #[must_use]
    pub fn key_is_generated(self) -> bool {
        match self {
            AddressKind::Monero | AddressKind::NativeRest | AddressKind::Ethereum => false,
            // B4: the Solana vault is a FROST key its members generate (`frost_lane`), recorded on the chain
            AddressKind::Solana => true,
            // B5: the Zcash vault's Orchard spend authority is a FROST key over RedPallas its members generate (`frost_zec`)
            AddressKind::Zcash => true,
        }
    }

    /// ⭐ A-F334: whether a REPLACED vault key's coins of this kind are reported by the coin's lane in the node's per-coin report
    /// (`Node::set_replaced_coin_view`, keyed by the row's `coin_ledger`) before that key may retire. Bitcoin and Monero have their
    /// own readers (the leaf view, the whole-reserve reading); every other kind, and so every row added to the table, reports.
    #[must_use]
    pub fn reports_replaced_key(self) -> bool {
        !matches!(self, AddressKind::NativeRest | AddressKind::Monero)
    }

    /// The wallet's name for a deposit address of this kind (`/reserve_address`'s `address_kind`).
    #[must_use]
    pub fn deposit_label(self) -> &'static str {
        match self {
            AddressKind::NativeRest => "btc-taproot",
            AddressKind::Monero => "xmr-integrated",
            AddressKind::Ethereum => "eth-one-time",
            AddressKind::Solana => "sol-one-time",
            AddressKind::Zcash => "zec-orchard",
        }
    }

    /// Whether `addr` is this kind's (the native kind is decided by the table: what no other row claims).
    #[must_use]
    pub fn claims(self, addr: &str) -> bool {
        match self {
            AddressKind::Monero => crate::bridge::is_monero_address(addr),
            AddressKind::Ethereum => crate::eth_vault::parse_address(addr.trim()).is_some(),
            AddressKind::Solana => bs58::decode(addr.trim()).into_vec().is_ok_and(|b| b.len() == 32),
            AddressKind::Zcash => zcash_address::ZcashAddress::try_from_encoded(addr.trim())
                .is_ok_and(|a| a.can_receive_as(zcash_protocol::PoolType::ORCHARD)),
            AddressKind::NativeRest => false,
        }
    }
}

/// One coin the bridge holds on its own chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeCoin {
    /// The ticker people read ("BTC").
    pub ticker: &'static str,
    /// The coin's name ("Bitcoin").
    pub name: &'static str,
    /// Atoms per coin, as a power of ten: Bitcoin 8 (satoshis), Monero 12 (piconero).
    pub decimals: u32,
    /// What its own chain shows an observer.
    pub view: ChainView,
    /// Its stablecoin ledger (`peg::NATIVE_PEG_ASSET_ID`, `peg::XMR_PEG_ASSET_ID`): the reserve MoneroUSD is minted
    /// against, valued by the coin's price mark. This is also the id its price mark carries.
    /// `None` for a coin the bridge holds as a coin ledger only (Ether): no USDm is minted against it, so a USDm mint or a USDm
    /// cash-out naming its address is refused, and holding it costs no collateral.
    pub psm_ledger: Option<u32>,
    /// Its coin ledger (`peg::COIN_LEDGERS`): one atom on the chain per atom in custody, no price read.
    pub coin_ledger: u32,
    /// Its SAT pool's pair (`defi_batch::PAIRS`); `None` for a coin with no pool.
    pub pair: Option<u8>,
    /// What auto-OPSEC (on by default) does with a deposit of it ([`DepositOpsec`]).
    pub deposit_opsec: DepositOpsec,
    /// How its own addresses are recognised ([`AddressKind`]).
    pub address_kind: AddressKind,
    /// Its coin note's cash-out kind (`cashout_ticket`'s request slot: the kind alone rides the request, the address is in the
    /// ticket).
    pub coin_kind: &'static str,
    /// ⭐ USDM-ANY-COIN: its USDm cash-out kind — the request slot a USDm burn owed in this coin seals (`cashout_ticket::
    /// request_slot`); custody prices and releases it on `psm_ledger`. Only a row with a USDm ledger seals it.
    pub usdm_kind: &'static str,
    /// Its coin note's cash-out rungs in its own atoms: powers of ten from a few dollars, so every piece of one rung pays the
    /// same amount and joins the same crowd on its chain (`peg_pool::coin_denoms` reads them here and nowhere else).
    pub coin_denoms: [u64; 6],
    /// ⭐ USDM-ANY-COIN: the smallest reserve cost (`Class::ReserveCost`) its USDm ledger's custody may book for one foreign-chain
    /// move of the vault's own coins, in the coin's atoms (`PegLedger::reserve_cost_floor` reads it here and nowhere else), so a
    /// coin's whole USDm rule is its row.
    pub reserve_cost_floor: u64,
    /// ⭐ USDM-ANY-COIN: the price-mark id its dollars are read under (`peg::price_mark_id` maps its USDm ledger here): Bitcoin and
    /// Monero their ledger ids, as their marks always were; a coin the relays priced before it held USDm (Ether, SOL, Zcash) its
    /// [`PRICED_ONLY`] id, so its mark history carries over and one mark prices its coin note and its USDm ledger alike.
    pub price_mark: u32,
}

/// ⭐ THE TABLE, in ledger order. Bitcoin and Monero are the coins whose vault, watcher and payout lane run on real nodes
/// today (`btc_payout`, `xmr_custody`, `xmr_payout`).
pub const COINS: &[BridgeCoin] = &[
    BridgeCoin {
        ticker: "BTC",
        name: "Bitcoin",
        decimals: 8,
        view: ChainView::Public,
        psm_ledger: Some(crate::peg::NATIVE_PEG_ASSET_ID),
        coin_ledger: crate::peg::COIN_BTC_ASSET_ID,
        pair: Some(0),
        deposit_opsec: DepositOpsec::EntryMix,
        address_kind: AddressKind::NativeRest,
        coin_kind: crate::cashout_ticket::KIND_COIN_BTC,
        usdm_kind: crate::cashout_ticket::KIND_BTC,
        coin_denoms: crate::peg_pool::COIN_BTC_DENOMS,
        reserve_cost_floor: 100_000,
        price_mark: crate::peg::NATIVE_PEG_ASSET_ID,
    },
    BridgeCoin {
        ticker: "XMR",
        name: "Monero",
        decimals: 12,
        view: ChainView::Shielded,
        psm_ledger: Some(crate::peg::XMR_PEG_ASSET_ID),
        coin_ledger: crate::peg::COIN_XMR_ASSET_ID,
        pair: Some(1),
        deposit_opsec: DepositOpsec::OwnChainShielded,
        address_kind: AddressKind::Monero,
        coin_kind: crate::cashout_ticket::KIND_COIN_XMR,
        usdm_kind: crate::cashout_ticket::KIND_XMR,
        coin_denoms: crate::peg_pool::COIN_XMR_DENOMS,
        reserve_cost_floor: 10_000_000_000,
        price_mark: crate::peg::XMR_PEG_ASSET_ID,
    },
    // ⭐ B3 (audit docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md, B3-ROW): Ether, from the Solstice upgrade. A coin ledger in gwei
    // (one atom per 10^9 wei, `eth_vault::WEI_PER_ATOM`; holding it as a coin costs no collateral) and, since USDM-ANY-COIN, a USDm
    // ledger of its own (7) minting at 150 % — its vault the CREATE2
    // contract of the key row's signer set (`eth_vault::key_vault`), its watcher `eth_watch`, its payout lane `eth_payout`.
    BridgeCoin {
        ticker: "ETH",
        name: "Ether",
        decimals: 9,
        view: ChainView::Public,
        // ⭐ USDM-ANY-COIN (owner 2026-12-13: "allow ether, sol and zcash to be swapped to usdm directly"): its own USDm ledger in
        // gwei at 150 %, priced by the ETH mark
        psm_ledger: Some(crate::peg::ETH_PEG_ASSET_ID),
        coin_ledger: crate::peg::COIN_ETH_ASSET_ID,
        // B3-POOL: SAT/ETH, opened empty beside the launch's pools; providers fill it from Earn
        pair: Some(2),
        deposit_opsec: DepositOpsec::PublicOneTime,
        address_kind: AddressKind::Ethereum,
        coin_kind: crate::cashout_ticket::KIND_COIN_ETH,
        usdm_kind: crate::cashout_ticket::KIND_ETH,
        // 0.001 ether (about $3 at $3,000) up to 100 ether, in gwei
        coin_denoms: [1_000_000, 10_000_000, 100_000_000, 1_000_000_000, 10_000_000_000, 100_000_000_000],
        // 0.0001 ether
        reserve_cost_floor: 100_000,
        price_mark: crate::peg::ETH_PRICE_ASSET_ID,
    },
    // ⭐ B4-ROW (audit docs/BRIDGE-ETH-WIRING-DEEP-AUDIT-20261128.md B4): SOL, from the Solstice upgrade. A coin ledger in lamports and,
    // since USDM-ANY-COIN, a USDm ledger of its own (8) at 150 % — its vault the FROST key its key row's members generated (`frost_lane`, recorded by the key statement), each deposit
    // a one-time account re-randomized by its tag (`frost_sol::deposit_account`), its watcher `sol_watch`, its payout lane `sol_payout`.
    BridgeCoin {
        ticker: "SOL",
        name: "Solana",
        decimals: 9,
        view: ChainView::Public,
        // ⭐ USDM-ANY-COIN: its own USDm ledger in lamports at 150 %, priced by the SOL mark
        psm_ledger: Some(crate::peg::SOL_PEG_ASSET_ID),
        coin_ledger: crate::peg::COIN_SOL_ASSET_ID,
        pair: Some(3),
        deposit_opsec: DepositOpsec::PublicOneTime,
        address_kind: AddressKind::Solana,
        coin_kind: crate::cashout_ticket::KIND_COIN_SOL,
        usdm_kind: crate::cashout_ticket::KIND_SOL,
        // 0.01 SOL up to 1,000 SOL, in lamports
        coin_denoms: [10_000_000, 100_000_000, 1_000_000_000, 10_000_000_000, 100_000_000_000, 1_000_000_000_000],
        // 0.001 SOL
        reserve_cost_floor: 1_000_000,
        price_mark: crate::peg::SOL_PRICE_ASSET_ID,
    },
    // ⭐ B5-ROW (docs/ZCASH-HOLD-AND-BRIDGE-DEEP-AUDIT-20261128.md "B5, decided"): ZEC, from the Solstice upgrade. A coin ledger in
    // zatoshis (holding it as a coin costs no collateral) and, since USDM-ANY-COIN, a USDm ledger of its own (9) at 150 % — its vault an Orchard address whose
    // spend authority is the FROST key its members generated (`frost_zec`), each deposit a diversified Orchard address of that key
    // (zec-light `vault_address`), its watcher the custodians' own zebrad scanned by zec-light's vault mode, its payout a PCZT the
    // custodians sign. Zcash's shielded pool hides the deposit's amount and sender, as Monero's chain does.
    BridgeCoin {
        ticker: "ZEC",
        name: "Zcash",
        decimals: 8,
        view: ChainView::Shielded,
        // ⭐ USDM-ANY-COIN: its own USDm ledger in zatoshis at 150 %, priced by the ZEC mark
        psm_ledger: Some(crate::peg::ZEC_PEG_ASSET_ID),
        coin_ledger: crate::peg::COIN_ZEC_ASSET_ID,
        pair: Some(4),
        deposit_opsec: DepositOpsec::OwnChainShielded,
        address_kind: AddressKind::Zcash,
        coin_kind: crate::cashout_ticket::KIND_COIN_ZEC,
        usdm_kind: crate::cashout_ticket::KIND_ZEC,
        // 0.01 ZEC up to 1,000 ZEC, in zatoshis
        coin_denoms: [1_000_000, 10_000_000, 100_000_000, 1_000_000_000, 10_000_000_000, 100_000_000_000],
        // 0.0001 ZEC
        reserve_cost_floor: 10_000,
        price_mark: crate::peg::ZEC_PRICE_ASSET_ID,
    },
];

/// ⭐ THE COIN A DEPOSIT ADDRESS BELONGS TO: the first row whose kind claims it, else the native row (what no kind claims — today's
/// Bitcoin rule, unchanged). The ONE answer `peg::bridge_ledger_of` and `peg::deposit_unit_matches` read.
#[must_use]
pub fn by_address(addr: &str) -> &'static BridgeCoin {
    COINS.iter().find(|c| c.address_kind.claims(addr)).or_else(|| COINS.iter().find(|c| c.address_kind == AddressKind::NativeRest)).unwrap_or(&COINS[0])
}

/// ⭐ P1 — A COIN THE RELAYS PRICE BEFORE THE BRIDGE HOLDS IT: its ticker, name, the atoms its mark counts in, and its price-mark id.
/// A coin moves from here to [`COINS`] the day its vault, watcher and payout lane exist (its mark id then names its ledger's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PricedCoin {
    pub ticker: &'static str,
    pub name: &'static str,
    /// Atoms per coin as a power of ten — the unit its mark counts: Ether in gwei (9, the bridge's ledger atom, spec §3.6), Zcash in zatoshi (8).
    pub decimals: u32,
    pub price_asset: u32,
}

/// The coins priced by a mark of their own id rather than their ledger's (spec §5): Ether and Zcash by the onion relays' two networks;
/// SOL, which only Haveno's relays price, by Haveno and the exchanges reached through Tor (PRICE-SOURCES, 2026-12-02). USDM-ANY-COIN:
/// each also has a USDm ledger now (7, 8, 9), whose row's `price_mark` is this id, so the one mark prices its USDm mints, its
/// cash-outs and its coin notes alike (`peg::price_mark_id`).
pub const PRICED_ONLY: &[PricedCoin] = &[
    // Ether's mark: the dollar figure its holder sees, the price its vault's coin bound reads (`PegLedger::coin_reference_price`), and
    // (USDM-ANY-COIN) the price its USDm ledger mints and pays at
    PricedCoin { ticker: "ETH", name: "Ether", decimals: 9, price_asset: crate::peg::ETH_PRICE_ASSET_ID },
    PricedCoin { ticker: "ZEC", name: "Zcash", decimals: 8, price_asset: crate::peg::ZEC_PRICE_ASSET_ID },
    // ⭐ PRICE-SOURCES: SOL in lamports (9), the dollar figure its holder sees and the price its vault's coin bound reads, as Ether's.
    // Before this row `coin_reference_price(COIN_SOL_ASSET_ID)` was `None`, so a SOL vault's coin bound had no price to stand on.
    PricedCoin { ticker: "SOL", name: "Solana", decimals: 9, price_asset: crate::peg::SOL_PRICE_ASSET_ID },
];

// ONE ROW (Codex REVIEW of 0e4cb43a3: lists kept by hand): a price-only coin that is also a row of the coin table states the same
// coin. Its mark counts USDm atoms per coin atom (`price_relay::quote` divides by THIS decimals), while its cash-out is paid in
// the row's atoms (`release_sats_for_burn`, the lanes): two decimals that differed would pay a USDm cash-out a power of ten off.
// Evaluated at compile time: a table where they disagree does not build.
const _: () = priced_rows_agree();

const fn same_text(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn priced_rows_agree() {
    let mut i = 0;
    while i < PRICED_ONLY.len() {
        let p = &PRICED_ONLY[i];
        let mut j = 0;
        while j < COINS.len() {
            let c = &COINS[j];
            // the same coin by EITHER key (its ticker, or the mark id every reader selects by; Codex REVIEW of 62ba0f40b): then both
            // keys, its name and its atoms must agree. A price-only row sharing neither is another coin and is left alone.
            if same_text(c.ticker, p.ticker) || c.price_mark == p.price_asset {
                assert!(same_text(c.ticker, p.ticker), "a coin row's mark is a price-only row of another ticker");
                assert!(c.price_mark == p.price_asset, "a coin row is not priced by its price-only mark");
                assert!(c.decimals == p.decimals, "a price-only coin and its row count different atoms");
                assert!(same_text(c.name, p.name), "a price-only coin and its row name different coins");
            }
            j += 1;
        }
        i += 1;
    }
}

/// The ticker, name and atoms-per-coin power of whatever a price-mark id prices: a bridged coin's ledger, or a priced-only coin.
/// The ONE label every route that shows a mark reads.
#[must_use]
pub fn priced_label(asset_id: u32) -> Option<(&'static str, &'static str, u32)> {
    by_psm_ledger(asset_id).map(|c| (c.ticker, c.name, c.decimals)).or_else(|| PRICED_ONLY.iter().find(|p| p.price_asset == asset_id).map(|p| (p.ticker, p.name, p.decimals)))
}

/// A mark in millionths of a dollar per coin for a coin of `decimals` (the same exact integer rule as [`BridgeCoin::micro_dollars_per_coin`]).
#[must_use]
pub fn micro_dollars(decimals: u32, mark: u128) -> Option<u128> {
    let per_dollar = u128::from(crate::peg_pool::USDM_ATOMIC_PER_DOLLAR);
    mark.checked_mul(10u128.pow(decimals))?.checked_mul(1_000_000)?.checked_div(crate::liquidation::PRICE_SCALE.checked_mul(per_dollar)?)
}

/// The coin with this ticker (exact, upper case).
#[must_use]
pub fn by_ticker(ticker: &str) -> Option<&'static BridgeCoin> {
    COINS.iter().find(|c| c.ticker == ticker)
}

/// `/reserve_address`'s answer for a coin of the table (`ticker`, its kind's `label`): the address and, for the native kind, the vault
/// it was cut under (`Ok`), or why there is none (`Err`). ONE shape for every coin, so a coin added to the table is served with no
/// new branch (Codex REVIEW of 0e4cb43a3).
#[must_use]
pub fn reserve_answer(ticker: &str, label: &str, got: Result<(String, Option<u32>), &str>, threshold: impl std::fmt::Display, validators: usize, group_hex: &str) -> String {
    match got {
        Ok((addr, vault)) => format!(
            "{{\"status\":\"OK\",\"reserve_ready\":true,\"asset\":\"{ticker}\",\"deposit_address\":\"{addr}\",\"address_kind\":\"{label}\",\"threshold\":{threshold},\"validators\":{validators},\"group_commit\":\"{group_hex}\"{}}}",
            vault.map(|v| format!(",\"vault\":{v}")).unwrap_or_default()
        ),
        Err(reason) => format!("{{\"status\":\"OK\",\"reserve_ready\":false,\"asset\":\"{ticker}\",\"reason\":\"{reason}\",\"threshold\":{threshold},\"validators\":{validators}}}"),
    }
}

/// The coin whose stablecoin ledger (and price mark) carries this id.
#[must_use]
pub fn by_psm_ledger(asset_id: u32) -> Option<&'static BridgeCoin> {
    COINS.iter().find(|c| c.psm_ledger == Some(asset_id))
}

/// The coin whose coin ledger carries this id.
#[must_use]
pub fn by_coin_ledger(asset_id: u32) -> Option<&'static BridgeCoin> {
    COINS.iter().find(|c| c.coin_ledger == asset_id)
}

/// The coin a SAT pool's pair trades.
#[must_use]
pub fn by_pair(pair: u8) -> Option<&'static BridgeCoin> {
    COINS.iter().find(|c| c.pair == Some(pair))
}

impl BridgeCoin {
    /// Atoms in one coin.
    #[must_use]
    pub const fn atoms_per_coin(&self) -> u128 {
        10u128.pow(self.decimals)
    }

    /// ⭐ A PRICE MARK IN MILLIONTHS OF A DOLLAR PER COIN, exact integer arithmetic. A mark is MoneroUSD atoms per coin atom
    /// times `liquidation::PRICE_SCALE`; one coin is `10^decimals` atoms and one dollar is `USDM_ATOMIC_PER_DOLLAR`
    /// MoneroUSD atoms, so dollars per coin = `mark × 10^decimals / (PRICE_SCALE × USDM_ATOMIC_PER_DOLLAR)`. Returned in
    /// millionths so no float is formed on the node; `None` only if the product leaves `u128` (a mark above 3.4e26, which
    /// no door admits).
    #[must_use]
    pub fn micro_dollars_per_coin(&self, mark: u128) -> Option<u128> {
        let per_dollar = u128::from(crate::peg_pool::USDM_ATOMIC_PER_DOLLAR);
        mark.checked_mul(self.atoms_per_coin())?.checked_mul(1_000_000)?.checked_div(crate::liquidation::PRICE_SCALE.checked_mul(per_dollar)?)
    }
}

/// Millionths of a dollar as a decimal string with six places ("74282.306163"): the wire form of a price a page shows.
#[must_use]
pub fn micro_to_decimal(micro: u128) -> String {
    format!("{}.{:06}", micro / 1_000_000, micro % 1_000_000)
}

#[cfg(test)]
mod bridge_assets_tests {
    use super::*;

    /// The table and the constants the doors were written against say the same thing, in the same order: a row added or
    /// moved without its ledgers is refused here, before any node disagrees with another.
    #[test]
    fn the_table_matches_every_ledger_the_doors_already_use() {
        // ⭐ USDM-ANY-COIN: the coins with a USDm ledger, then the reserved slots, are exactly the bridge ledgers, in order — the
        // whole of what adding a USDm coin takes is its row (and a reserved id becoming its `psm_ledger`)
        // (a row that takes a reserved id is one of the USDm rows; only the reserved ids NO row took stay empty slots)
        let priced: Vec<&BridgeCoin> = COINS.iter().filter(|c| c.psm_ledger.is_some()).collect();
        let empty: Vec<u32> = crate::peg::RESERVED_PEG_ASSET_IDS.into_iter().filter(|id| crate::peg::is_unassigned_slot(*id)).collect();
        let slots: Vec<u32> = priced.iter().filter_map(|c| c.psm_ledger).chain(empty.iter().copied()).collect();
        assert_eq!(slots, crate::peg::BRIDGE_LEDGERS.to_vec(), "⛔ the USDm rows and the empty reserved ids are not the cover's slots");
        for (i, c) in priced.iter().enumerate() {
            assert_eq!(crate::peg::BRIDGE_LEDGERS[i], c.psm_ledger.unwrap(), "{}: the cover's slot {i} is its ledger", c.ticker);
            assert_eq!(crate::peg::price_mark_id(crate::peg::BRIDGE_LEDGERS[i]), c.price_mark, "{}: its ledger reads its row's mark", c.ticker);
            assert!(crate::peg::PegLedger::reserve_cost_floor(crate::peg::BRIDGE_LEDGERS[i]).is_some(), "{}: its ledger books a reserve cost", c.ticker);
        }
        for id in empty {
            assert_eq!(crate::peg::price_mark_id(id), id, "an empty slot is priced by nothing but itself");
            assert_eq!(crate::peg::PegLedger::reserve_cost_floor(id), None, "an empty slot backs nothing, so books no cost");
        }
        // every coin has its coin ledger, in order
        assert_eq!(COINS.len(), crate::peg::COIN_LEDGERS.len());
        for (i, c) in COINS.iter().enumerate() {
            assert_eq!(c.coin_ledger, crate::peg::COIN_LEDGERS[i]);
            assert!(crate::peg::CUSTODY_LEDGER_KINDS.contains(&c.coin_ledger), "{}: a vault keeps its coin ledger", c.ticker);
            assert!(c.coin_ledger < 256, "{}: a vault ledger id keeps the kind in eight bits", c.ticker);
            assert_eq!(crate::cashout_ticket::coin_ledger_of(c.coin_kind), Some(c.coin_ledger), "{}: its cash-out kind names its ledger", c.ticker);
            assert_eq!(crate::peg_pool::coin_denoms(c.coin_ledger), &c.coin_denoms[..], "{}: its rungs are its row's", c.ticker);
            assert!(c.coin_denoms.windows(2).all(|w| w[1] == w[0] * 10), "{}: rungs are powers of ten", c.ticker);
        }
        // the pools: pair p trades the coin whose row names p, every pair has a row
        let pooled: Vec<&BridgeCoin> = COINS.iter().filter(|c| c.pair.is_some()).collect();
        assert_eq!(usize::from(crate::defi_batch::PAIRS), pooled.len());
        for c in pooled {
            let p = c.pair.unwrap();
            assert_eq!(by_pair(p).map(|x| x.ticker), Some(c.ticker));
            assert_eq!(crate::defi_batch::pair_y_tag(p), usdm_decider::whir_rec_block::wrapped_asset_tag_u32(c.coin_ledger));
        }
        assert_eq!(by_psm_ledger(crate::price_relay::XMR_ASSET_ID).map(|c| c.ticker), Some("XMR"));
        // USDM-ANY-COIN (owner 2026-12-13): Ether mints USDm on its own ledger and keeps its coin ledger, both priced by the relays' mark
        let eth = by_ticker("ETH").expect("the Solstice table holds Ether");
        assert_eq!(
            (eth.psm_ledger, eth.coin_ledger, eth.address_kind, eth.price_mark),
            (Some(crate::peg::ETH_PEG_ASSET_ID), crate::peg::COIN_ETH_ASSET_ID, AddressKind::Ethereum, crate::peg::ETH_PRICE_ASSET_ID)
        );
        assert!(PRICED_ONLY.iter().any(|p| p.ticker == "ETH"), "Ether keeps its relay mark");
        assert_eq!(by_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").ticker, "ETH", "a 0x address is Ether's, never Bitcoin's");
        assert_eq!(by_address("tb1qexampleexampleexampleexampleexample0").ticker, "BTC");
    }

    /// No two rows share a ticker, a ledger or a pair, and no ledger id is both a stablecoin ledger and a coin ledger.
    #[test]
    fn no_two_coins_share_a_name_a_ledger_or_a_pool() {
        let mut ids = std::collections::BTreeSet::new();
        let mut names = std::collections::BTreeSet::new();
        let mut pairs = std::collections::BTreeSet::new();
        for c in COINS {
            assert!(names.insert(c.ticker), "{} twice", c.ticker);
            assert!(c.psm_ledger.is_none_or(|l| ids.insert(l)) && ids.insert(c.coin_ledger), "{} reuses a ledger id", c.ticker);
            assert!(c.pair.is_none_or(|p| pairs.insert(p)), "{} reuses a pool pair", c.ticker);
        }
    }

    /// The dollar figure of a mark, against numbers real nodes stood on (2026-11-10, both nodes, relays nobody typed):
    /// Bitcoin's mark 74,282,306,163 is $74,282.306163 a coin and Monero's 56,079 is $560.79 a coin. A wrong decimal count
    /// is off by a factor of ten thousand, and a wallet that showed it would quote a deposit at the wrong amount.
    #[test]
    fn a_mark_reads_as_the_dollars_real_nodes_stood_on() {
        let btc = by_ticker("BTC").unwrap();
        let xmr = by_ticker("XMR").unwrap();
        assert_eq!(btc.micro_dollars_per_coin(74_282_306_163).map(micro_to_decimal).as_deref(), Some("74282.306163"));
        assert_eq!(xmr.micro_dollars_per_coin(56_079).map(micro_to_decimal).as_deref(), Some("560.790000"));
        assert_eq!(btc.micro_dollars_per_coin(u128::MAX), None, "an overflowing mark has no dollar figure, never a wrapped one");
        assert_eq!(micro_to_decimal(1), "0.000001");
        // (ZEC has a row since B5-ROW: the coin with no row is one the table never named)
        assert!(by_ticker("btc").is_none() && by_ticker("DOGE").is_none(), "a coin with no vault has no row (tickers are exact)");
    }

    /// ⛔ AUTO-OPSEC ON EVERY COIN (user 2026-11-12) — a coin whose own chain SHOWS its deposits is never given the defence
    /// of a chain that hides them: every public-chain row is mixed before it mints. (A row with no defence cannot be
    /// written at all: [`DepositOpsec`] has no such arm.)
    #[test]
    fn every_public_chain_coin_is_mixed_before_it_mints() {
        for c in COINS {
            match (c.view, c.deposit_opsec) {
                (ChainView::Public, DepositOpsec::EntryMix) | (ChainView::Shielded, DepositOpsec::OwnChainShielded | DepositOpsec::EntryMix) => {}
                (ChainView::Public, DepositOpsec::OwnChainShielded) => {
                    panic!("⛔ {} shows its deposits on its own chain and was given the defence of a shielded chain: auto-OPSEC would do nothing for it", c.ticker)
                }
                // an account chain's defence (B3-MIX): standard rungs from the person's own key to one-time addresses; the wallet's pin
                // `every_public_coins_deposit_is_mixed_first_while_auto_opsec_is_on` holds the swap path to the rungs
                (ChainView::Public, DepositOpsec::PublicOneTime) => {}
                (ChainView::Shielded, DepositOpsec::PublicOneTime) => {
                    panic!("⛔ {} hides its deposits on its own chain and was given an account chain's defence", c.ticker)
                }
            }
        }
        assert_eq!(by_ticker("BTC").map(|c| c.deposit_opsec), Some(DepositOpsec::EntryMix), "CALIBRATION: Bitcoin is the public chain the entry mix exists for");
    }
}

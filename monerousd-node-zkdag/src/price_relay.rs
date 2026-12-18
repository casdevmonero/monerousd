// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ §21 / §21.1 — THE ONION PRICE RELAYS (docs/BRIDGE-USDM-PRIVACY-SPEC-20261024.md §21, §21.1).
//!
//! A validator quotes BTC and XMR with no human input: it asks onion price relays — the onion services Bisq's and Haveno's
//! own clients have read prices from for years (borrowed whole: their pricenode network, their response shapes) — over its
//! onion transport, and quotes the median only when ≥ 3 answers agree within 2 % AND at least two networks are among them. The
//! node is onion-only by cardinal; these are `.onion` services, so no clearnet exit is ever opened.
//!
//! THE RELAYS, read from each project's source on 2026-10-30 (never invented): Bisq's `PriceFeedNodeAddressProvider.java`
//! (operators @alexej996, @runbtc) and Haveno's `ProvidersRepository.java` (operators Haveno, Cake, Agorise), and on 2026-11-04 the
//! Haveno fork's list (boldsuck) and the mempool.space onions Bisq 2's own config reads (Bitcoin only) — the floor `list_is_diverse`
//! enforces on every release.
//!
//! ⛔ NO RELAY CAN HALT TRADING (user 2026-11-04: "trading must never be halted"). MEASURED 2026-11-04 over Tor: 3 of the 5 first relays answer, and one is the only live Bisq relay,
//! so a third network now carries Bitcoin. No loss of relays stops anything but a NEW mark: the sealed batch and the order book read no mark, a deposit is quoted at the standing mark and every door
//! values at the 7-day TWAP (`PegLedger::reference_price`), and no door reads a mark's age (`price_mark_tx`, the cardinal). A validator asks again each minute with a fresh draw while the chain holds no mark for the epoch.
//! Monero's price still rests on Bisq and Haveno, the only onion sources of it found: if either network were gone for good, no new XMR mark would form and the standing one would stay.
//!
//! THE COLLUSION DEFENSE (§21.1): two independent networks must agree; each validator samples by its own secret and the
//! epoch (a relay cannot aim a lie); outliers (> 2 %) and stale answers (> 2 epochs) are dropped; and a false mark must still
//! win > 2/3 of bond and then pass the TWAP / 30-day low / band every door reads (§19.6).
//!
//! ⭐ PRICE-SOURCES (lane o1, 2026-12-02; user that day: "if anything this will make our prices more reliable and secure", approving
//! "Validators also read exchange prices over HTTPS through Tor exits, as more independent networks"): beside the onion relays every
//! validator asks the exchanges of [`EXCHANGES`] for their own public dollar tickers, over HTTPS THROUGH TOR (the same SOCKS port, a
//! Tor exit, never this machine's address). Why: the onion list is two volunteer networks (and mempool.space, Bitcoin only), so SOL,
//! priced by Haveno alone, could never form a mark, and Monero rested on two networks. Each exchange is its OWN network for the
//! two-network rule; the rule, the 2 % agreement, the three answers, the >2/3 bonded tally and every door's 7-day average are
//! unchanged, so more independent sources make a false price harder to pass, never easier.
//! MEASURED 2026-12-02 through this machine's Tor (one request each): Kraken, Coinbase, Bitfinex and Gemini answered in 1.3-2.1 s with
//! dollar prices agreeing within 0.5 %; KuCoin, Binance and Bitstamp refused a Tor exit. Kraken and Bitfinex price all five coins;
//! Coinbase and Gemini every coin but Monero.
//! What protects it (AI RESISTANT): (b) code and economics — a lying exchange is one network: alone it is an outlier and dropped; a
//! lie must carry ≥ 3 agreeing answers across ≥ 2 networks on more than two thirds of the bonded validators, each asking at its own
//! moment. (c) the exchange's TLS certificate keeps a Tor exit from editing an answer in flight.
//! CLASSICAL-CRYPTO-EXEMPT: TLS to an exchange verifies the certificate an outside company puts on its own data (pillar 2's one
//! exception); nothing of the chain rests on it beyond one network's vote in the agreement rule.
//!
//! DIGITAL-CASH-PRIVACY-REVIEWED: public market prices only; the request carries no user data and travels over Tor (an onion
//! service, or an exchange's public ticker through a Tor exit).

use serde_json::Value;

/// The Monero peg's asset id (`peg::XMR_PEG_ASSET_ID`, the XMR row's `psm_ledger`).
pub const XMR_ASSET_ID: u32 = crate::peg::XMR_PEG_ASSET_ID;
/// An answer is fresh for two price epochs: 20 minutes, a TIME, never a count of blocks turned into one (finding A-F60's class:
/// this read `2 × PRICE_EPOCH_BLOCKS × 500`, true only at 500 ms blocks).
pub const FRESH_MS: u64 = 2 * crate::price_quote::PRICE_EPOCH_MS;
/// Answers more than this far from the median (basis points) are outliers.
pub const AGREE_BPS: u64 = 200;
/// The fewest agreeing answers a quote needs.
pub const MIN_AGREEING: usize = 3;
/// How many relays a validator asks per epoch.
pub const SAMPLE: usize = 6;

/// The relay network an answer came from (each has its own response shape).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Bisq,
    Haveno,
    /// mempool.space's own price API (Bitcoin only).
    Mempool,
    /// PRICE-SOURCES: an exchange's own public ticker, over HTTPS through a Tor exit ([`EXCHANGES`]); each exchange is its own network.
    Kraken,
    Coinbase,
    Bitfinex,
    Gemini,
}

/// Every network, in one list: the two-network rule counts the distinct members of this list among the agreeing answers.
pub const NETWORKS: [Network; 7] =
    [Network::Bisq, Network::Haveno, Network::Mempool, Network::Kraken, Network::Coinbase, Network::Bitfinex, Network::Gemini];

/// ⭐ PRICE-SOURCES — one exchange's public dollar ticker: the whole URL a validator asks (HTTPS, through Tor), and the network
/// whose shape the body is read in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    pub url: &'static str,
    pub network: Network,
}

/// The exchanges every validator asks each price epoch, beside its sampled onion relays (each read from the exchange's own public
/// API documentation shape and MEASURED answering through Tor on 2026-12-02). One request each: all five coins where listed.
/// Bounded: four requests a validator a 10-minute epoch (and one a minute only while the chain holds no mark for the epoch), each
/// body read to at most [`MAX_RESPONSE`]; constant in the bonded set, the users and the height.
pub const EXCHANGES: &[Exchange] = &[
    Exchange { url: "https://api.kraken.com/0/public/Ticker?pair=XBTUSD,XMRUSD,ETHUSD,ZECUSD,SOLUSD", network: Network::Kraken },
    Exchange { url: "https://api.coinbase.com/v2/exchange-rates?currency=USD", network: Network::Coinbase },
    Exchange { url: "https://api-pub.bitfinex.com/v2/tickers?symbols=tBTCUSD,tXMRUSD,tETHUSD,tZECUSD,tSOLUSD", network: Network::Bitfinex },
    Exchange { url: "https://api.gemini.com/v1/pricefeed", network: Network::Gemini },
];

/// The port an exchange's ticker is asked on: HTTPS ([`EXCHANGES`] are all `https://` with no port named).
pub const EXCHANGE_PORT: u16 = 443;

/// The host of an exchange URL: what follows `https://` up to the first `/`. `None` for any other scheme or an empty host.
#[must_use]
pub fn exchange_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split('/').next().unwrap_or("");
    (!host.is_empty() && !host.contains(':') && !host.contains('@')).then_some(host)
}

/// ⭐ A-F256 — WHAT THE NODE'S OWN TOR ROUTE OPENS (lane eco, 2026-12-07). The node's embedded Tor serves one loopback SOCKS port
/// (`arti_transport::serve_loopback_onion_socks`, read by every chain watcher and by [`fetch_exchange`] through
/// `btc_watch::agent`). It opens exactly two kinds of stream: a `.onion` service (every peer, relay, explorer and daemon), and an
/// exchange of [`EXCHANGES`] on [`EXCHANGE_PORT`] through a Tor exit (PRICE-SOURCES, the user's word of 2026-12-02). Everything
/// else (any other clearnet name, an exchange on another port, an address form) is refused, so the port still never reaches a
/// host a validator was not told to ask, and the exchange list stays the ONE source of what it may reach.
/// MEASURED why (2026-12-07): the port admitted `.onion` alone, so `fetch_exchange` was refused with SOCKS code 2 on every default
/// node — "0 of 4 exchanges answered" on all 67 price samples of four rigs that day — and SOL, priced on the onions by Haveno
/// alone (one network), never formed a mark: no SOL holding showed dollars and no SOL swap could quote.
/// Bounded: a constant list of four hosts; one string comparison each. Hides: the request carries no user data and leaves through
/// a Tor exit, never this machine's address. What protects it (AI RESISTANT): (b) code — a name is admitted only if it equals a
/// host of the compiled list; a lookalike (`api.kraken.com.evil.example`, a suffix, a port) is refused.
#[must_use]
pub fn tor_route_admits(host: &str, port: u16) -> bool {
    if host.ends_with(".onion") {
        return true;
    }
    port == EXCHANGE_PORT && EXCHANGES.iter().any(|ex| exchange_host(ex.url) == Some(host))
}

/// One compiled relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    pub onion: &'static str,
    pub operator: &'static str,
    pub network: Network,
}

/// The relays this release reads (§21.1), each from its project's own source.
pub const RELAYS: &[Relay] = &[
    Relay { onion: "ro7nv73awqs3ga2qtqeqawrjpbxwarsazznszvr6whv7tes5ehffopid.onion", operator: "@alexej996", network: Network::Bisq },
    Relay { onion: "runbtcpn7gmbj5rgqeyfyvepqokrijem6rbw7o5wgqbguimuoxrmcdyd.onion", operator: "@runbtc", network: Network::Bisq },
    Relay { onion: "elaxlgigphpicy5q7pi5wkz2ko2vgjbq4576vic7febmx4xcxvk6deqd.onion", operator: "Haveno", network: Network::Haveno },
    Relay { onion: "lrrgpezvdrbpoqvkavzobmj7dr2otxc5x6wgktrw337bk6mxsvfp5yid.onion", operator: "Cake", network: Network::Haveno },
    Relay { onion: "agorise7ae5g7lkqp7r7qddsyzskft7cqhgguwkadbqamtsrap5onead.onion", operator: "Agorise", network: Network::Haveno },
    Relay { onion: "2c6y3sqmknakl3fkuwh4tjhxb2q5isr53dnfcqs33vt3y7elujc6tyad.onion", operator: "boldsuck", network: Network::Haveno },
    Relay { onion: "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion", operator: "mempool.space", network: Network::Mempool },
    Relay { onion: "mempool4t6mypeemozyterviq3i5de4kpoua65r3qkn5i3kknu5l2cad.onion", operator: "emzy", network: Network::Mempool },
];

/// The path an onion network serves its prices at (an exchange's whole URL is its [`Exchange::url`]).
#[must_use]
pub fn path(network: Network) -> &'static str {
    match network {
        Network::Bisq | Network::Haveno => "/getAllMarketPrices",
        Network::Mempool => "/api/v1/prices",
        Network::Kraken | Network::Coinbase | Network::Bitfinex | Network::Gemini => "",
    }
}

/// ⭐ THE BUILD CHECK: ≥ 5 relays from ≥ 4 operators across ≥ 2 networks.
#[must_use]
pub fn list_is_diverse(list: &[Relay]) -> bool {
    let mut ops: Vec<&str> = list.iter().map(|r| r.operator).collect();
    ops.sort_unstable();
    ops.dedup();
    let networks = [Network::Bisq, Network::Haveno].iter().filter(|n| list.iter().any(|r| r.network == **n)).count();
    list.len() >= 5 && ops.len() >= 4 && networks >= 2
}

/// One relay's answer as the recipient validator reads it: dollars per BTC and per XMR, and when the relay priced them.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Answer {
    pub network: Network,
    pub usd_per_btc: f64,
    pub usd_per_xmr: f64,
    /// ⭐ P1 (lane livediag 2026-11-28, `docs/BRIDGE-MORE-COINS-SPEC-20261110.md` §5): dollars per ETH and per ZEC where the relay
    /// prices them (Bisq in BTC, Haveno against XMR; measured on the relays 2026-11-10), NaN where it does not — a coin a relay does
    /// not price never voids that relay's answer for the coins it does.
    pub usd_per_eth: f64,
    pub usd_per_zec: f64,
    /// PRICE-SOURCES (2026-12-02): dollars per SOL where the source prices it (Haveno against XMR, the exchanges in dollars), NaN
    /// where it does not. The two-network rule is the same for SOL as for every coin.
    pub usd_per_sol: f64,
    pub timestamp_ms: u64,
}

fn positive(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64).filter(|p| p.is_finite() && *p > 0.0)
}

/// ⭐ Parse an ONION relay's body in its network's own convention. `None` for anything malformed or missing a price, and for an
/// exchange's network: an exchange body carries no time of its own, so it is read by [`parse_exchange`] with the moment it was fetched.
#[must_use]
pub fn parse(network: Network, body: &[u8]) -> Option<Answer> {
    let v: Value = serde_json::from_slice(body).ok()?;
    // mempool.space: dollars per Bitcoin and a time in seconds; it prices nothing else, so its Monero figure is NaN and `quote` never reads it
    if network == Network::Mempool {
        let usd_per_btc = positive(v.get("USD"))?;
        let ts = v.get("time")?.as_u64()?;
        return Some(Answer {
            network,
            usd_per_btc,
            usd_per_xmr: f64::NAN,
            usd_per_eth: f64::NAN,
            usd_per_zec: f64::NAN,
            usd_per_sol: f64::NAN,
            timestamp_ms: ts.saturating_mul(1000),
        });
    }
    let data = v.get("data")?.as_array()?;
    let (usd_per_btc, usd_per_xmr, usd_per_eth, usd_per_zec, usd_per_sol, timestamp_ms) = match network {
        Network::Mempool => return None, // answered above
        Network::Kraken | Network::Coinbase | Network::Bitfinex | Network::Gemini => return None, // `parse_exchange`
        // Bisq: a fiat entry is fiat per BTC; a crypto entry is BTC per coin
        Network::Bisq => {
            let entry = |code: &str| data.iter().find(|e| e.get("currencyCode").and_then(Value::as_str) == Some(code));
            let (usd, xmr) = (entry("USD")?, entry("XMR")?);
            let usd_per_btc = positive(usd.get("price"))?;
            let btc_per_xmr = positive(xmr.get("price"))?;
            let ts = usd.get("timestampSec")?.as_u64()?.min(xmr.get("timestampSec")?.as_u64()?);
            // a crypto entry is BTC per coin: dollars per coin = dollars per BTC x BTC per coin (NaN when the relay lists none)
            let in_usd = |code: &str| entry(code).and_then(|e| positive(e.get("price"))).map_or(f64::NAN, |btc_per| usd_per_btc * btc_per);
            (usd_per_btc, usd_per_btc * btc_per_xmr, in_usd("ETH"), in_usd("ZEC"), in_usd("SOL"), ts.saturating_mul(1000))
        }
        // Haveno: counter per base, inverted to XMR as the base when it is not
        Network::Haveno => {
            let (mut usd_per_xmr, mut btc_per_xmr, mut ts) = (None, None, u64::MAX);
            let (mut eth_per_xmr, mut zec_per_xmr, mut sol_per_xmr) = (None, None, None);
            for e in data {
                let (Some(base), Some(counter), Some(price)) = (
                    e.get("baseCurrencyCode").and_then(Value::as_str),
                    e.get("counterCurrencyCode").and_then(Value::as_str),
                    positive(e.get("price")),
                ) else {
                    continue;
                };
                let (counter, price) = if base.eq_ignore_ascii_case("XMR") { (counter, price) } else { (base, 1.0 / price) };
                let at = e.get("timestampMs").and_then(|t| t.as_u64().or_else(|| t.as_f64().map(|f| f as u64)));
                match counter {
                    "USD" => usd_per_xmr = Some(price),
                    "BTC" => btc_per_xmr = Some(price),
                    "ETH" => eth_per_xmr = Some(price),
                    "ZEC" => zec_per_xmr = Some(price),
                    "SOL" => sol_per_xmr = Some(price),
                    _ => continue,
                }
                ts = ts.min(at?);
            }
            let (usd_per_xmr, btc_per_xmr) = (usd_per_xmr?, btc_per_xmr?);
            // a market quoted as coin per XMR: dollars per coin = dollars per XMR / coins per XMR (NaN when the relay lists none)
            let per = |c: Option<f64>| c.map_or(f64::NAN, |coin_per_xmr| usd_per_xmr / coin_per_xmr);
            (usd_per_xmr / btc_per_xmr, usd_per_xmr, per(eth_per_xmr), per(zec_per_xmr), per(sol_per_xmr), ts)
        }
    };
    (usd_per_btc.is_finite() && usd_per_xmr.is_finite())
        .then_some(Answer { network, usd_per_btc, usd_per_xmr, usd_per_eth, usd_per_zec, usd_per_sol, timestamp_ms })
}

/// ⭐ PRICE-SOURCES — an EXCHANGE's ticker body read in that exchange's own shape, stamped with `fetched_ms` (the moment this node
/// read it: an exchange ticker is the live book, and its body carries no time). Each coin the exchange does not list is NaN, never a
/// guess; `None` for a body that is not the exchange's shape or prices nothing.
/// - Kraken `/0/public/Ticker`: `{"error":[],"result":{"XXBTZUSD":{"c":["<last>",…],…},…}}` (Kraken's own pair names).
/// - Coinbase `/v2/exchange-rates?currency=USD`: `{"data":{"currency":"USD","rates":{"BTC":"<coins per dollar>",…}}}`, inverted.
/// - Bitfinex `/v2/tickers`: `[["tBTCUSD",bid,bid_size,ask,ask_size,change,change_rel,LAST,…],…]`.
/// - Gemini `/v1/pricefeed`: `[{"pair":"BTCUSD","price":"<last>",…},…]`.
#[must_use]
pub fn parse_exchange(network: Network, body: &[u8], fetched_ms: u64) -> Option<Answer> {
    let v: Value = serde_json::from_slice(body).ok()?;
    // a decimal string or a JSON number, positive and finite
    let num = |x: Option<&Value>| -> f64 {
        x.and_then(|x| x.as_f64().or_else(|| x.as_str().and_then(|s| s.parse::<f64>().ok()))).filter(|p| p.is_finite() && *p > 0.0).unwrap_or(f64::NAN)
    };
    let [btc, xmr, eth, zec, sol]: [f64; 5] = match network {
        Network::Kraken => {
            if !v.get("error")?.as_array()?.is_empty() {
                return None;
            }
            let result = v.get("result")?.as_object()?;
            let last = |names: &[&str]| names.iter().find_map(|n| result.get(*n)).map_or(f64::NAN, |t| num(t.get("c").and_then(|c| c.get(0))));
            [
                last(&["XXBTZUSD", "XBTUSD"]),
                last(&["XXMRZUSD", "XMRUSD"]),
                last(&["XETHZUSD", "ETHUSD"]),
                last(&["XZECZUSD", "ZECUSD"]),
                last(&["SOLUSD"]),
            ]
        }
        Network::Coinbase => {
            let data = v.get("data")?;
            if data.get("currency")?.as_str()? != "USD" {
                return None;
            }
            let rates = data.get("rates")?;
            // coins per dollar, so dollars per coin is its inverse
            let inv = |t: &str| {
                let r = num(rates.get(t));
                if r.is_finite() { 1.0 / r } else { f64::NAN }
            };
            [inv("BTC"), inv("XMR"), inv("ETH"), inv("ZEC"), inv("SOL")]
        }
        Network::Bitfinex => {
            let rows = v.as_array()?;
            let last = |sym: &str| rows.iter().find(|r| r.get(0).and_then(Value::as_str) == Some(sym)).map_or(f64::NAN, |r| num(r.get(7)));
            [last("tBTCUSD"), last("tXMRUSD"), last("tETHUSD"), last("tZECUSD"), last("tSOLUSD")]
        }
        Network::Gemini => {
            let rows = v.as_array()?;
            let last = |pair: &str| rows.iter().find(|r| r.get("pair").and_then(Value::as_str) == Some(pair)).map_or(f64::NAN, |r| num(r.get("price")));
            [last("BTCUSD"), last("XMRUSD"), last("ETHUSD"), last("ZECUSD"), last("SOLUSD")]
        }
        Network::Bisq | Network::Haveno | Network::Mempool => return None, // onion relays: `parse`
    };
    [btc, xmr, eth, zec, sol].iter().any(|p| p.is_finite()).then_some(Answer {
        network,
        usd_per_btc: btc,
        usd_per_xmr: xmr,
        usd_per_eth: eth,
        usd_per_zec: zec,
        usd_per_sol: sol,
        timestamp_ms: fetched_ms,
    })
}

/// The lower median of a non-empty slice.
fn median(sorted: &[f64]) -> f64 {
    sorted[(sorted.len() - 1) / 2]
}

/// ⭐ THE QUOTE for `asset_id` (BTC = 0, XMR = 1) in the mark's units — USDm-atomic per external atomic unit × 10⁶ — from the
/// answers a validator gathered: fresh answers only; those within 2 % of the median agree; a quote only from ≥ 3 agreeing
/// answers that span at least TWO networks; then the median of the agreeing answers. `None` otherwise (the validator quotes
/// nothing until an ask answers). A network that does not price the asset gives no answer for it.
#[must_use]
pub fn quote(asset_id: u32, answers: &[Answer], now_ms: u64) -> Option<u128> {
    // P1: a priced-only coin's mark is dollars per coin in the mark's units: USDm atoms per coin atom x PRICE_SCALE
    // = usd x 10^8 / 10^decimals x 10^6 (Ether in gwei: usd x 10^5; Zcash in zatoshi: usd x 10^6), by the same agreement rule
    if let Some(p) = crate::bridge_assets::PRICED_ONLY.iter().find(|p| p.price_asset == asset_id) {
        let q = quote_usd(p.ticker, answers, now_ms)? * 1e14 / 10f64.powi(p.decimals as i32);
        let q = q.round();
        return (q >= 1.0 && q < u128::MAX as f64).then(|| q as u128);
    }
    let scale = match asset_id {
        crate::peg::NATIVE_PEG_ASSET_ID => 1_000_000.0,
        XMR_ASSET_ID => 100.0,
        _ => return None,
    };
    let q = agree(answers.iter().filter(|a| now_ms.saturating_sub(a.timestamp_ms) <= FRESH_MS).map(|a| (a.network, if asset_id == XMR_ASSET_ID { a.usd_per_xmr } else { a.usd_per_btc } * scale)))?.round();
    (q >= 1.0 && q < u128::MAX as f64).then(|| q as u128)
}

/// ⭐ THE ONE AGREEMENT RULE every quote reads: finite values only; those within [`AGREE_BPS`] of the median agree; an answer only
/// from at least [`MIN_AGREEING`] agreeing values spanning at least TWO relay networks; then the median of the agreeing ones.
fn agree(values: impl Iterator<Item = (Network, f64)>) -> Option<f64> {
    let fresh: Vec<(Network, f64)> = values.filter(|(_, v)| v.is_finite()).collect();
    if fresh.len() < MIN_AGREEING {
        return None;
    }
    let mut all: Vec<f64> = fresh.iter().map(|x| x.1).collect();
    all.sort_by(f64::total_cmp);
    let m = median(&all);
    let agreeing: Vec<(Network, f64)> =
        fresh.into_iter().filter(|(_, v)| (v - m).abs() * 10_000.0 <= m * AGREE_BPS as f64).collect();
    let networks = NETWORKS.iter().filter(|n| agreeing.iter().any(|(x, _)| x == *n)).count();
    if agreeing.len() < MIN_AGREEING || networks < 2 {
        return None;
    }
    let mut vals: Vec<f64> = agreeing.iter().map(|x| x.1).collect();
    vals.sort_by(f64::total_cmp);
    Some(median(&vals))
}

/// ⭐ P1 — DOLLARS PER COIN for a coin priced beside the two bridge coins ("ETH", "ZEC", and from PRICE-SOURCES "SOL"; spec §5), by the
/// SAME agreement rule as [`quote`] (fresh, ≥ 3 agreeing within 2 %, ≥ 2 networks). `None` for a coin no two networks price, or no
/// agreement.
/// It decides nothing on its own: the chain's mark for such a coin is the bonded set's attested median of these, as for BTC and XMR.
#[must_use]
pub fn quote_usd(ticker: &str, answers: &[Answer], now_ms: u64) -> Option<f64> {
    let pick = |a: &Answer| match ticker {
        "BTC" => a.usd_per_btc,
        "XMR" => a.usd_per_xmr,
        "ETH" => a.usd_per_eth,
        "ZEC" => a.usd_per_zec,
        "SOL" => a.usd_per_sol,
        _ => f64::NAN,
    };
    agree(answers.iter().filter(|a| now_ms.saturating_sub(a.timestamp_ms) <= FRESH_MS).map(|a| (a.network, pick(a))))
}

/// ⭐ The `k` relays (indices into [`RELAYS`]) this validator asks in `epoch`: the k lowest `H(secret ‖ epoch ‖ i)` — distinct,
/// deterministic for one validator and epoch, unpredictable to a relay.
#[must_use]
pub fn sample(secret: &[u8; 32], epoch: u64, k: usize) -> Vec<usize> {
    let mut scored: Vec<([u8; 32], usize)> = (0..RELAYS.len())
        .map(|i| {
            let mut h = blake3::Hasher::new_keyed(secret);
            h.update(b"MUSD/price-relay/sample/v1");
            h.update(&epoch.to_le_bytes());
            h.update(&(i as u64).to_le_bytes());
            (*h.finalize().as_bytes(), i)
        })
        .collect();
    scored.sort_unstable();
    scored.into_iter().take(k.min(RELAYS.len())).map(|(_, i)| i).collect()
}

/// The most response bytes read from one relay. Both networks' full price list is tens of KB; a relay sending more is
/// cut off and its answer dropped — what bounds the work a hostile relay can cause (charter §9.6 q5).
pub const MAX_RESPONSE: usize = 256 * 1024;

/// A relay's body read to its end — `None` past [`MAX_RESPONSE`] (the bound on a hostile relay's work).
#[must_use]
pub fn read_bounded(r: impl std::io::Read) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut body = Vec::new();
    r.take(MAX_RESPONSE as u64 + 1).read_to_end(&mut body).ok()?;
    (body.len() <= MAX_RESPONSE).then_some(body)
}

/// ⭐ §21 runtime — ASK ONE RELAY over the node's own Tor: the bridge watcher's onion-only agent (`btc_watch::agent`, the
/// SOCKS the node's Tor supervisor keeps up), `GET http://<onion>/getAllMarketPrices`, the body read bounded and parsed in
/// the relay's network's convention. `None` with no Tor route (never a direct path) or on any failure — the validator then
/// quotes from the relays that did answer, or not at all. Blocking: the runtime calls it off its tick thread.
/// DIGITAL-CASH-PRIVACY-REVIEWED: public market prices only; the request carries no user data and ends at an onion service.
#[must_use]
pub fn fetch(relay: &Relay) -> Option<Answer> {
    let agent = crate::btc_watch::agent()?;
    let resp = agent.get(&format!("http://{}{}", relay.onion, path(relay.network))).call().ok()?;
    parse(relay.network, &read_bounded(resp.into_reader())?)
}

/// ⭐ PRICE-SOURCES runtime — ASK ONE EXCHANGE over the node's own Tor: the same onion-only agent ([`crate::btc_watch::agent`], the
/// SOCKS port the node's Tor keeps; `None` with no Tor route, never a direct path), HTTPS to the exchange's public ticker through a Tor
/// exit, the body read bounded and parsed in the exchange's shape, stamped with this moment. `None` on any failure (an exchange that
/// refuses a Tor exit, a timeout, a body past the bound): the validator quotes from the sources that did answer, or not at all.
/// Blocking: the runtime calls it off its tick thread.
/// DIGITAL-CASH-PRIVACY-REVIEWED: public market prices only; the request carries no user data and leaves through a Tor exit.
/// CLASSICAL-CRYPTO-EXEMPT: the exchange's TLS certificate (an outside company's signature on its own data, pillar 2's one exception).
#[must_use]
pub fn fetch_exchange(ex: &Exchange) -> Option<Answer> {
    let agent = crate::btc_watch::agent()?;
    let resp = agent.get(ex.url).set("Accept", "application/json").call().ok()?;
    let body = read_bounded(resp.into_reader())?;
    let now_ms = u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_millis()).ok()?;
    parse_exchange(ex.network, &body, now_ms)
}

/// One text answer from a Bitcoin explorer onion (`Network::Mempool`), retried while a fresh Tor builds its first circuits
/// (eight tries, five seconds apart), read bounded. `None` on every failure.
fn explorer_text(socks: &str, onion: &str, path: &str) -> Option<String> {
    for attempt in 0..8u32 {
        // A SOCKS username per attempt: Tor's IsolateSOCKSAuth (on by default) gives each its own circuit, so a retry never
        // rides the rendezvous circuit that just timed out (measured 2026-11-12: one explorer of two timed out three times in
        // a row on one circuit while the other answered in 5 s, and the next probe the reverse).
        let Ok(proxy) = ureq::Proxy::new(format!("socks5://anchor{attempt}:x@{socks}")) else { return None };
        let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(45)).proxy(proxy).build();
        if let Ok(resp) = agent.get(&format!("http://{onion}{path}")).call() {
            if let Some(body) = read_bounded(resp.into_reader()) {
                if let Ok(s) = String::from_utf8(body) {
                    return Some(s.trim().to_string());
                }
            }
        }
        crate::process_ctx::nap(std::time::Duration::from_secs(3));
    }
    None
}

/// ⭐ A Bitcoin explorer's tip height (`GET /api/blocks/tip/height`), over the Tor SOCKS port `socks` (a fresh circuit per attempt) — read by
/// `usdmd-node launch-anchor` (params::LaunchAnchor) from EVERY `Network::Mempool` relay, which must agree.
/// DIGITAL-CASH-PRIVACY-REVIEWED: public Bitcoin chain data; the request carries nothing about anyone.
#[must_use]
pub fn explorer_tip_height(socks: &str, onion: &str) -> Option<u64> {
    explorer_text(socks, onion, "/api/blocks/tip/height")?.parse().ok()
}

/// ⭐ The hash of the Bitcoin block at `height` (`GET /api/block-height/<height>`), in the byte order explorers display it.
/// `None` unless the answer is exactly 64 hex digits.
/// DIGITAL-CASH-PRIVACY-REVIEWED: public Bitcoin chain data; the request carries nothing about anyone.
#[must_use]
pub fn explorer_block_hash(socks: &str, onion: &str, height: u64) -> Option<[u8; 32]> {
    let path = format!("/api/block-height/{height}");
    let text = explorer_text(socks, onion, &path)?;
    if text.len() != 64 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The sampling secret of the validator signing with `sk`: a one-way derivation, so the relays it asks say nothing of the key.
#[must_use]
pub fn sampler_secret(sk: &[u8]) -> [u8; 32] {
    blake3::derive_key("MUSD/price-relay/sampler/v1", sk)
}

/// What a simulated relay SERVES: the body relay `i` of [`RELAYS`] returns at `now_ms`, in its own network's shape (Bisq: USD
/// per BTC and BTC per XMR, seconds; Haveno: USD per XMR and XMR per BTC, milliseconds) — the bytes `parse` reads in
/// production, so the simulator's validators go through the same reader.
#[cfg(test)]
#[must_use]
pub fn sim_body(i: usize, usd_per_btc: f64, usd_per_xmr: f64, now_ms: u64) -> Vec<u8> {
    let btc_per_xmr = usd_per_xmr / usd_per_btc;
    match RELAYS[i % RELAYS.len()].network {
        Network::Mempool => format!(r#"{{"time":{},"USD":{usd_per_btc}}}"#, now_ms / 1000),
        Network::Bisq => format!(
            r#"{{"data":[{{"currencyCode":"USD","price":{usd_per_btc},"timestampSec":{},"provider":"sim"}},{{"currencyCode":"XMR","price":{btc_per_xmr},"timestampSec":{},"provider":"sim"}}],"bitcoinFeesTs":0}}"#,
            now_ms / 1000,
            now_ms / 1000
        ),
        Network::Haveno => format!(
            r#"{{"data":[{{"baseCurrencyCode":"XMR","counterCurrencyCode":"USD","price":{usd_per_xmr},"timestampMs":{now_ms}}},{{"baseCurrencyCode":"BTC","counterCurrencyCode":"XMR","price":{},"timestampMs":{now_ms}}}]}}"#,
            1.0 / btc_per_xmr
        ),
        // [`RELAYS`] holds onion relays only; an exchange is asked by URL (`EXCHANGES`) and never served from here
        Network::Kraken | Network::Coinbase | Network::Bitfinex | Network::Gemini => String::new(),
    }
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW_MS: u64 = 1_730_250_000_000;

    /// The bytes a Bisq pricenode SENDS (the relay's side of the crossing), shaped as Bisq's own client parses them.
    fn bisq(usd_per_btc: f64, btc_per_xmr: f64, ts_sec: u64) -> Vec<u8> {
        format!(
            r#"{{"data":[{{"currencyCode":"USD","price":{usd_per_btc},"timestampSec":{ts_sec},"provider":"x"}},{{"currencyCode":"XMR","price":{btc_per_xmr},"timestampSec":{ts_sec},"provider":"y"}}],"bitcoinFeesTs":0}}"#
        )
        .into_bytes()
    }

    /// The bytes a Haveno price node SENDS, shaped as Haveno's own client parses them (an entry whose base is not XMR is
    /// inverted by the reader).
    fn haveno(usd_per_xmr: f64, btc_per_xmr: f64, ts_ms: u64) -> Vec<u8> {
        format!(
            r#"{{"data":[{{"baseCurrencyCode":"XMR","counterCurrencyCode":"USD","price":{usd_per_xmr},"timestampMs":{ts_ms}}},{{"baseCurrencyCode":"BTC","counterCurrencyCode":"XMR","price":{},"timestampMs":{ts_ms}}}]}}"#,
            1.0 / btc_per_xmr
        )
        .into_bytes()
    }

    /// Five honest relays' answers as the RECIPIENT validator reads them from the wire.
    fn honest() -> Vec<Answer> {
        vec![
            parse(Network::Bisq, &bisq(68_000.0, 0.0025, NOW_MS / 1000)).unwrap(),
            parse(Network::Bisq, &bisq(68_100.0, 0.0025, NOW_MS / 1000)).unwrap(),
            parse(Network::Haveno, &haveno(170.0, 0.0025, NOW_MS)).unwrap(),
            parse(Network::Haveno, &haveno(170.2, 0.0025, NOW_MS)).unwrap(),
            parse(Network::Haveno, &haveno(169.9, 0.0025, NOW_MS)).unwrap(),
        ]
    }

    /// ⭐ §21.1 — THE COMPILED RELAYS SPAN ≥ 5 RELAYS, ≥ 4 OPERATORS, ≥ 2 NETWORKS (the build check), and a list from one
    /// network, or from too few operators, is refused.
    #[test]
    fn br21_the_compiled_relays_span_five_relays_four_operators_and_two_networks() {
        assert!(list_is_diverse(RELAYS), "the release's own relay list fails its diversity check");
        let bisq_only: Vec<Relay> = RELAYS.iter().filter(|r| r.network == Network::Bisq).cloned().collect();
        assert!(!list_is_diverse(&bisq_only), "one network is not diverse");
        let mut one_operator: Vec<Relay> = RELAYS.to_vec();
        for r in &mut one_operator {
            r.operator = "same";
        }
        assert!(!list_is_diverse(&one_operator), "one operator is not diverse");
        assert!(RELAYS.iter().all(|r| r.onion.ends_with(".onion") && r.onion.len() == 62), "every relay is a v3 onion");
    }

    /// ⭐ §21.1 — EACH NETWORK'S WIRE BYTES PARSE, on the recipient validator, to $/BTC and $/XMR in that network's own
    /// convention: Bisq quotes fiat per BTC and BTC per coin; Haveno quotes counter per base, inverted when the base is not
    /// XMR. Malformed bodies parse to nothing.
    #[test]
    fn br21_each_networks_answer_parses_to_usd_per_btc_and_usd_per_xmr() {
        let b = parse(Network::Bisq, &bisq(68_000.0, 0.0025, 1_730_250_000)).unwrap();
        assert!((b.usd_per_btc - 68_000.0).abs() < 1e-6);
        assert!((b.usd_per_xmr - 170.0).abs() < 1e-6, "Bisq's XMR entry is BTC per XMR");
        assert_eq!(b.timestamp_ms, 1_730_250_000_000);
        let h = parse(Network::Haveno, &haveno(170.0, 0.0025, 1_730_250_000_000)).unwrap();
        assert!((h.usd_per_xmr - 170.0).abs() < 1e-6);
        assert!((h.usd_per_btc - 68_000.0).abs() < 1e-3, "Haveno's inverted BTC entry is undone");
        assert!(parse(Network::Bisq, b"not json").is_none());
        assert!(parse(Network::Haveno, br#"{"data":[]}"#).is_none());
        assert!(parse(Network::Bisq, &bisq(-1.0, 0.0025, 1)).is_none(), "a non-positive price is refused");
    }

    /// ⭐ §21.1 — MARK UNITS: USDm-atomic per external atomic unit × 10⁶ — BTC = $/BTC × 10⁶, XMR = $/XMR × 100.
    #[test]
    fn br21_quotes_are_in_the_marks_units() {
        let q = quote(crate::peg::NATIVE_PEG_ASSET_ID, &honest(), NOW_MS).unwrap();
        assert!((67_900_000_000..=68_100_000_000).contains(&q), "BTC mark {q}");
        let x = quote(XMR_ASSET_ID, &honest(), NOW_MS).unwrap();
        assert!((16_980..=17_020).contains(&x), "XMR mark {x}");
    }

    /// ⭐ §21.1 TAMPER — THE ADVERSARY IS ONE LYING RELAY: its answer at 2× is more than 2 % from the median, is dropped, and
    /// the quote stays at the honest relays' figure.
    #[test]
    fn br21_a_relay_lying_alone_is_dropped_as_an_outlier() {
        let mut a = honest();
        a[0] = parse(Network::Bisq, &bisq(136_000.0, 0.0025, NOW_MS / 1000)).unwrap();
        let q = quote(crate::peg::NATIVE_PEG_ASSET_ID, &a, NOW_MS).expect("four honest answers across both networks quote");
        assert!((67_900_000_000..=68_100_000_000).contains(&q), "⛔ the lie moved the quote to {q}");
    }

    /// ⭐ §21.1 TAMPER — THE ADVERSARY IS EVERY RELAY OF ONE NETWORK, colluding on a price 30 % high while the other network's
    /// relays are honest. The two networks never agree, so the lie is never quoted. CONTROL: three agreeing answers from ONE
    /// network are not enough, and fewer than three answers never quote.
    #[test]
    fn br21_relays_colluding_inside_one_network_produce_no_quote() {
        let mut a = honest();
        a[0] = parse(Network::Bisq, &bisq(88_400.0, 0.0025, NOW_MS / 1000)).unwrap();
        a[1] = parse(Network::Bisq, &bisq(88_400.0, 0.0025, NOW_MS / 1000)).unwrap();
        let q = quote(crate::peg::NATIVE_PEG_ASSET_ID, &a, NOW_MS);
        assert!(q.is_none_or(|q| q < 69_000_000_000), "⛔ a one-network lie was quoted: {q:?}");
        let haveno_only: Vec<Answer> = honest().into_iter().filter(|x| x.network == Network::Haveno).collect();
        assert_eq!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &haveno_only, NOW_MS), None, "one network alone never quotes");
        assert_eq!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &honest()[..2], NOW_MS), None, "fewer than three answers never quote");
    }

    /// ⭐ LOSING A WHOLE NETWORK DOES NOT STOP BITCOIN'S QUOTE, AND A THIRD NETWORK ALONE NEVER QUOTES: with every Bisq relay gone, Haveno and mempool.space agree on BTC; the mempool answers count
    /// for nothing on Monero, whose quote then stops; and two networks must still agree, so mempool.space and Haveno lying apart produce no quote.
    #[test]
    fn losing_a_whole_network_keeps_the_bitcoin_quote_and_one_network_still_never_quotes() {
        let mempool = |usd: f64| parse(Network::Mempool, format!(r#"{{"time":{},"USD":{usd}}}"#, NOW_MS / 1000).as_bytes()).unwrap();
        let no_bisq = vec![parse(Network::Haveno, &haveno(170.0, 0.0025, NOW_MS)).unwrap(), parse(Network::Haveno, &haveno(170.2, 0.0025, NOW_MS)).unwrap(), mempool(68_000.0)];
        let q = quote(crate::peg::NATIVE_PEG_ASSET_ID, &no_bisq, NOW_MS).expect("⛔ the loss of one network stopped Bitcoin's quote");
        assert!((67_900_000_000..=68_100_000_000).contains(&q), "BTC mark {q}");
        assert_eq!(quote(XMR_ASSET_ID, &no_bisq, NOW_MS), None, "a Bitcoin-only network never counts toward Monero's three");
        let only_mempool = vec![mempool(68_000.0), mempool(68_000.0), mempool(68_000.0)];
        assert_eq!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &only_mempool, NOW_MS), None, "⛔ one network alone quoted");
        let lying = vec![mempool(88_400.0), mempool(88_400.0), parse(Network::Haveno, &haveno(170.0, 0.0025, NOW_MS)).unwrap()];
        assert_eq!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &lying, NOW_MS), None, "⛔ one network's lie outvoted the other");
        assert!(parse(Network::Mempool, br#"{"USD":-1,"time":1}"#).is_none(), "a non-positive price is refused");
    }

    /// ⭐ §21.1 — A STALE ANSWER (older than two price epochs) is ignored; with too few fresh answers there is no quote.
    #[test]
    fn br21_a_stale_answer_is_ignored() {
        let stale_ms = NOW_MS - FRESH_MS - 1;
        let mut a = honest();
        a[2] = parse(Network::Haveno, &haveno(170.0, 0.0025, stale_ms)).unwrap();
        a[3] = parse(Network::Haveno, &haveno(170.0, 0.0025, stale_ms)).unwrap();
        a[4] = parse(Network::Haveno, &haveno(170.0, 0.0025, stale_ms)).unwrap();
        assert_eq!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &a, NOW_MS), None, "only Bisq is fresh: no quote");
    }

    /// ⭐ §21.1 — SAMPLING: k distinct relays, a function of the validator's secret and the epoch — the same pair draws the
    /// same set; another validator or another epoch draws independently, so a relay cannot aim a lie at a known asker.
    #[test]
    fn br21_sampling_is_per_validator_and_per_epoch() {
        let s = sample(&[1u8; 32], 7, 5);
        assert_eq!(s.len(), 5.min(RELAYS.len()));
        let mut d = s.clone();
        d.sort_unstable();
        d.dedup();
        assert_eq!(d.len(), s.len(), "distinct relays");
        assert_eq!(sample(&[1u8; 32], 7, 5), s, "deterministic for one validator and epoch");
        assert!((8..40).any(|e| sample(&[1u8; 32], e, 3) != sample(&[1u8; 32], 7, 3)), "epochs draw independently");
        assert!((0..32u8).any(|v| sample(&[v; 32], 7, 3) != sample(&[1u8; 32], 7, 3)), "validators draw independently");
    }

    /// ⭐ §21 runtime — A RELAY'S BODY IS READ WHOLE OR REFUSED: exactly the bound is read, one byte past it is refused (a
    /// hostile relay cannot make a validator buffer more); and what each simulated relay serves is read by the production
    /// parser into the same prices.
    /// TWO-PARTY-REVIEWED: the relay's side is `sim_body` (the bytes each network's pricenode serves) and the validator's is
    /// `read_bounded` + `parse` + `quote`; the quote's crossing into a chain mark is pinned in `chain_action_carriage_tests`.
    #[test]
    fn br21_a_relay_body_is_read_whole_or_refused_and_the_simulated_relays_speak_each_networks_shape() {
        let exact = vec![b' '; MAX_RESPONSE];
        assert_eq!(read_bounded(&exact[..]).map(|b| b.len()), Some(MAX_RESPONSE));
        let over = vec![b' '; MAX_RESPONSE + 1];
        assert!(read_bounded(&over[..]).is_none(), "one byte past the bound is refused");
        for i in 0..RELAYS.len() {
            let a = parse(RELAYS[i].network, &read_bounded(&sim_body(i, 60_000.0, 150.0, NOW_MS)[..]).expect("small")).expect("parses");
            assert!((a.usd_per_btc - 60_000.0).abs() < 1e-6, "relay {i}: {a:?}");
            assert!(RELAYS[i].network == Network::Mempool || (a.usd_per_xmr - 150.0).abs() < 1e-6, "relay {i}: {a:?}");
        }
        let answers: Vec<Answer> = (0..RELAYS.len()).filter_map(|i| parse(RELAYS[i].network, &sim_body(i, 60_000.0, 150.0, NOW_MS))).collect();
        assert_eq!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &answers, NOW_MS), Some(60_000_000_000));
        assert_eq!(quote(XMR_ASSET_ID, &answers, NOW_MS), Some(15_000));
        assert_ne!(sampler_secret(&[1u8; 32]), sampler_secret(&[2u8; 32]));
    }

    /// ⭐ P1 (lane livediag 2026-11-28): Ether and Zcash are priced from the same relays by the same rule. A Bisq body lists ETH and ZEC
    /// in BTC; a Haveno body lists them as coins per XMR; both turn into the same dollars per coin. A coin only one network prices
    /// (SOL) and a set of answers from one network alone give no quote; BTC and XMR quote exactly as before.
    /// TWO-PARTY-REVIEWED: the relays are the other side; this pins how their own published bodies are read.
    #[test]
    fn ether_and_zcash_are_priced_by_the_relays_under_the_same_two_network_rule() {
        let t = NOW_MS / 1000;
        let bisq = format!(r#"{{"data":[{{"currencyCode":"USD","price":60000,"timestampSec":{t}}},{{"currencyCode":"XMR","price":0.0025,"timestampSec":{t}}},{{"currencyCode":"ETH","price":0.05,"timestampSec":{t}}},{{"currencyCode":"ZEC","price":0.0005,"timestampSec":{t}}}]}}"#);
        let ms = NOW_MS;
        let haveno = format!(r#"{{"data":[{{"baseCurrencyCode":"XMR","counterCurrencyCode":"USD","price":150,"timestampMs":{ms}}},{{"baseCurrencyCode":"XMR","counterCurrencyCode":"BTC","price":0.0025,"timestampMs":{ms}}},{{"baseCurrencyCode":"XMR","counterCurrencyCode":"ETH","price":0.05,"timestampMs":{ms}}},{{"baseCurrencyCode":"XMR","counterCurrencyCode":"ZEC","price":5.0,"timestampMs":{ms}}}]}}"#);
        let b = parse(Network::Bisq, bisq.as_bytes()).expect("a Bisq body with ETH and ZEC reads");
        let h = parse(Network::Haveno, haveno.as_bytes()).expect("a Haveno body with ETH/XMR and ZEC/XMR reads");
        assert!((b.usd_per_eth - 3000.0).abs() < 1e-6 && (b.usd_per_zec - 30.0).abs() < 1e-6, "Bisq: dollars per BTC x BTC per coin");
        assert!((h.usd_per_eth - 3000.0).abs() < 1e-6 && (h.usd_per_zec - 30.0).abs() < 1e-6, "Haveno: dollars per XMR / coins per XMR");
        let answers = [b, b, h];
        assert_eq!(quote_usd("ETH", &answers, NOW_MS).map(|v| v.round()), Some(3000.0), "three agreeing answers over two networks");
        assert_eq!(quote_usd("ZEC", &answers, NOW_MS).map(|v| v.round()), Some(30.0));
        // the chain mark's units (P1b): USDm atoms per coin atom x PRICE_SCALE — Ether counted in gwei, Zcash in zatoshi
        assert_eq!(quote(crate::peg::ETH_PRICE_ASSET_ID, &answers, NOW_MS), Some(300_000_000), "$3,000 per ETH = 3e3 x 1e8 / 1e9 x 1e6");
        assert_eq!(quote(crate::peg::ZEC_PRICE_ASSET_ID, &answers, NOW_MS), Some(30_000_000), "$30 per ZEC = 30 x 1e8 / 1e8 x 1e6");
        assert_eq!(crate::bridge_assets::micro_dollars(9, 300_000_000), Some(3_000_000_000), "and back: $3,000.000000 per ETH");
        assert_eq!(quote_usd("SOL", &answers, NOW_MS), None, "⛔ a coin no two networks price is never quoted");
        assert_eq!(quote_usd("ETH", &[b, b, b], NOW_MS), None, "⛔ one network alone never makes a quote");
        assert_eq!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &answers, NOW_MS), Some(60_000_000_000), "BTC's quote is unchanged");
        assert_eq!(quote(XMR_ASSET_ID, &answers, NOW_MS), Some(15_000), "XMR's quote is unchanged");
        // a relay that lists no ETH still answers for the coins it does price
        let plain = format!(r#"{{"data":[{{"currencyCode":"USD","price":60000,"timestampSec":{t}}},{{"currencyCode":"XMR","price":0.0025,"timestampSec":{t}}}]}}"#);
        let p = parse(Network::Bisq, plain.as_bytes()).expect("a body with no ETH still reads");
        assert!(p.usd_per_eth.is_nan() && p.usd_per_btc > 0.0);
    }

    /// The four bodies the exchanges SENT through this machine's Tor on 2026-12-02 (saved whole, never edited): the bytes a
    /// validator reads, so each reader is pinned on the exchange's real shape.
    fn measured(network: Network) -> Answer {
        let body: &[u8] = match network {
            Network::Kraken => include_bytes!("../tests/fixtures/price-exchanges-20261202/kraken.json"),
            Network::Coinbase => include_bytes!("../tests/fixtures/price-exchanges-20261202/coinbase.json"),
            Network::Bitfinex => include_bytes!("../tests/fixtures/price-exchanges-20261202/bitfinex.json"),
            Network::Gemini => include_bytes!("../tests/fixtures/price-exchanges-20261202/gemini.json"),
            _ => b"",
        };
        parse_exchange(network, body, NOW_MS).unwrap_or_else(|| panic!("{network:?}'s measured body does not read"))
    }

    /// ⭐ PRICE-SOURCES — EACH EXCHANGE'S MEASURED BODY READS TO DOLLARS PER COIN in its own shape (Kraken's pair names and last trade,
    /// Coinbase's coins-per-dollar inverted, Bitfinex's last-price column, Gemini's pair feed), each within 1 % of the others; a coin
    /// an exchange does not list is NaN (Coinbase and Gemini: Monero), never a number; a body of another shape, an error body and an
    /// onion relay's body read as nothing. TWO-PARTY-REVIEWED: the exchanges are the other side; their own bytes are the fixture.
    #[test]
    fn price_sources_each_exchanges_measured_body_reads_to_dollars_per_coin() {
        let all = [Network::Kraken, Network::Coinbase, Network::Bitfinex, Network::Gemini].map(measured);
        for (pick, name, lo, hi) in [
            ((|a: &Answer| a.usd_per_btc) as fn(&Answer) -> f64, "BTC", 59_000.0, 61_000.0),
            (|a: &Answer| a.usd_per_eth, "ETH", 1_640.0, 1_690.0),
            (|a: &Answer| a.usd_per_zec, "ZEC", 780.0, 810.0),
            (|a: &Answer| a.usd_per_sol, "SOL", 71.0, 74.0),
        ] {
            for a in &all {
                assert!((lo..hi).contains(&pick(a)), "{:?} read {name} as {}", a.network, pick(a));
            }
        }
        assert!((390.0..405.0).contains(&all[0].usd_per_xmr) && (390.0..405.0).contains(&all[2].usd_per_xmr), "Kraken and Bitfinex list XMR");
        assert!(all[1].usd_per_xmr.is_nan() && all[3].usd_per_xmr.is_nan(), "⛔ Coinbase and Gemini list no XMR: NaN, never a number");
        assert!(all.iter().all(|a| a.timestamp_ms == NOW_MS), "an exchange answer is stamped when it was read");
        assert!(parse_exchange(Network::Kraken, br#"{"error":["EGeneral:Too many requests"],"result":{}}"#, NOW_MS).is_none(), "an error body reads as nothing");
        assert!(parse_exchange(Network::Coinbase, br#"{"data":{"currency":"EUR","rates":{"BTC":"0.00002"}}}"#, NOW_MS).is_none(), "⛔ rates against another currency are never dollars");
        assert!(parse_exchange(Network::Gemini, include_bytes!("../tests/fixtures/price-exchanges-20261202/kraken.json"), NOW_MS).is_none(), "another exchange's shape reads as nothing");
        assert!(parse_exchange(Network::Bitfinex, br#"[["tBTCUSD",1,1,1,1,0,0,-5]]"#, NOW_MS).is_none(), "a non-positive price is refused");
        assert!(parse(Network::Kraken, include_bytes!("../tests/fixtures/price-exchanges-20261202/kraken.json")).is_none(), "an exchange body is never read without its fetch time");
        assert!(EXCHANGES.iter().all(|e| e.url.starts_with("https://")), "every exchange is asked over TLS (through Tor)");
    }

    /// ⭐ PRICE-SOURCES — SOL IS PRICED, by the same rule. MEASURED before (2026-12-01, live /price_marks and run 27's rig): no SOL mark,
    /// because only Haveno priced it. Now Haveno and the exchanges agree, so SOL quotes in the mark's units (lamports: $72.35 = 7,235,000);
    /// one exchange alone (three answers of one network) never quotes; one exchange lying alone is dropped; and with EVERY onion relay
    /// gone the exchanges still quote Bitcoin and SOL (losing a whole kind of source stops nothing).
    #[test]
    fn price_sources_sol_is_quoted_by_two_networks_and_one_exchange_never_decides() {
        let ms = NOW_MS;
        let haveno = format!(r#"{{"data":[{{"baseCurrencyCode":"XMR","counterCurrencyCode":"USD","price":397.5,"timestampMs":{ms}}},{{"baseCurrencyCode":"XMR","counterCurrencyCode":"BTC","price":0.006646,"timestampMs":{ms}}},{{"baseCurrencyCode":"XMR","counterCurrencyCode":"SOL","price":5.494,"timestampMs":{ms}}}]}}"#);
        let h = parse(Network::Haveno, haveno.as_bytes()).expect("a Haveno body with SOL/XMR reads");
        assert!((h.usd_per_sol - 72.35).abs() < 0.01, "Haveno: dollars per XMR / SOL per XMR, read {}", h.usd_per_sol);
        let (k, g) = (measured(Network::Kraken), measured(Network::Gemini));
        let q = quote(crate::peg::SOL_PRICE_ASSET_ID, &[h, k, g], NOW_MS).expect("Haveno and two exchanges agree on SOL");
        assert!((7_230_000..=7_240_000).contains(&q), "SOL mark {q}: dollars x 1e8 / 1e9 lamports x 1e6");
        assert!(crate::bridge_assets::micro_dollars(9, q).is_some_and(|m| (72_300_000..=72_400_000).contains(&m)), "and back: $72.3x per SOL");
        assert_eq!(quote(crate::peg::SOL_PRICE_ASSET_ID, &[k, k, k], NOW_MS), None, "⛔ one exchange alone never makes a quote");
        let mut liar = measured(Network::Bitfinex);
        liar.usd_per_sol *= 3.0;
        let q2 = quote(crate::peg::SOL_PRICE_ASSET_ID, &[h, k, g, liar], NOW_MS).expect("three honest answers over two networks");
        assert!((7_230_000..=7_240_000).contains(&q2), "⛔ one lying exchange moved SOL to {q2}");
        let exchanges_only = [Network::Kraken, Network::Coinbase, Network::Bitfinex, Network::Gemini].map(measured);
        assert!(quote(crate::peg::NATIVE_PEG_ASSET_ID, &exchanges_only, NOW_MS).is_some(), "⛔ with every onion relay gone Bitcoin stopped");
        assert!(quote(crate::peg::SOL_PRICE_ASSET_ID, &exchanges_only, NOW_MS).is_some(), "⛔ with every onion relay gone SOL stopped");
        assert!(quote(XMR_ASSET_ID, &exchanges_only, NOW_MS).is_none(), "Monero: only two exchanges list it, fewer than three answers");
        let old: Vec<Answer> =
            [Network::Kraken, Network::Coinbase, Network::Bitfinex].map(measured).iter().map(|a| Answer { timestamp_ms: NOW_MS - FRESH_MS - 1, ..*a }).collect();
        assert_eq!(quote(crate::peg::SOL_PRICE_ASSET_ID, &old, NOW_MS), None, "an exchange answer read more than two epochs ago is stale");
        assert!(crate::bridge_assets::PRICED_ONLY.iter().any(|p| p.ticker == "SOL" && p.price_asset == crate::peg::SOL_PRICE_ASSET_ID), "SOL has its price-only mark");
    }

    /// ⭐ A-F256 — the node's own Tor route opens every exchange the price relay asks, on HTTPS, and nothing else that is clearnet.
    /// MEASURED red before (2026-12-07): the route admitted `.onion` names alone, so `api.kraken.com:443` was refused (SOCKS code 2)
    /// on every default node and no SOL mark ever formed.
    /// TWO-PARTY-REVIEWED: an admission rule over a host name, one side by nature; its two sides (the node's SOCKS port and the
    /// exchange behind a Tor exit) meet in the real-node check ui-live-sol-holding, where the SOL mark forms only if they did.
    #[test]
    fn af256_the_nodes_tor_route_opens_every_exchange_it_asks_and_no_other_clearnet_host() {
        let hosts: Vec<&str> = EXCHANGES.iter().map(|ex| exchange_host(ex.url).expect("every exchange URL is https://<host>/…")).collect();
        assert_eq!(hosts, ["api.kraken.com", "api.coinbase.com", "api-pub.bitfinex.com", "api.gemini.com"], "the four exchanges, read from the one list");
        for h in &hosts {
            assert!(tor_route_admits(h, EXCHANGE_PORT), "⛔ the price relay asks {h} on 443 and the node's own Tor route refuses it");
            assert!(!tor_route_admits(h, 80), "an exchange on another port is not what the relay asks: {h}:80");
        }
        assert!(tor_route_admits("tztsbu27stm4ktl2rjyfa25z6l4gi3gzuecfyag72fxgx74mtpjmhkad.onion", 9735), "every onion service stays open");
        for bad in ["api.kraken.com.evil.example", "evil-api.kraken.com", "kraken.com", "api.binance.com", "127.0.0.1", "example.com", "", "onion"] {
            assert!(!tor_route_admits(bad, EXCHANGE_PORT), "⛔ the node's Tor route opened a host the relay never asks: {bad:?}");
        }
        assert_eq!(exchange_host("http://api.kraken.com/x"), None, "only HTTPS");
        assert_eq!(exchange_host("https://user@api.kraken.com/x"), None, "no credentials form");
        assert_eq!(exchange_host("https://api.kraken.com:8443/x"), None, "no port form");
    }
}

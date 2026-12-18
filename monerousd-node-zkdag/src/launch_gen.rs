//! ⭐ THE LAUNCH BYTES, MADE BY THE NODE ITSELF (`usdmd-node launch-gen …`; lane eco, 2026-12-06).
//!
//! The user that day: "Couldnt we just start with one bond at launch which is the founding bond and the bridge is instantly active?
//! That was the original design." The generator stood outside the repository (`~/.usdmd-genesis-local/launch-gen`, its own crate over
//! a worktree that no longer builds, its binary gone), so no rig could make the day-one launch and every rig ran with none (A-F111).
//! It is now this module, shipped in the node: the rig makes its own one-seat launch with the very binary it tests
//! (`scratchpad/net/rig_launch.py`), and the launch command (`launch.py`) can run the same code.
//!
//!   usdmd-node launch-gen --to <wallet address> --operators <file: "<operator address> <identity key path>" per line> --out <dir>
//!                         --btc-usd X --xmr-usd Y [--amount <whole SAT>]
//!
//! With no `--amount` the set-aside takes what the bound leaves after the public donation and the founding bond. Writes
//! `sat_set_aside.bin` and `defi_launch.bin`, after re-verifying both with the node's own boot checks (`proves_the_bound`, the
//! launch `verdict`, `founding_seats_verdict`), so what it writes is what every node accepts. Nothing here is a long-lived secret:
//! the set-aside note is sealed to the given address and every other value is drawn fresh from the OS and forgotten.
//! SOUND: it makes bytes and proves them; nothing here is a door — every node verifies the result at boot as it verifies any launch.
//! SCALE: once per network, before genesis; cost = one set-aside proof, one split per launch pool, one bond proof per founding seat.
//! cons: none on any axis — two files written ONCE per network before its genesis (~650 KB in all, measured: the 12-02 launch's
//! defi_launch.bin 649,213 B), f(roster size, fixed), never f(height, records or traffic). A year: nothing (it runs once, keeps nothing).
use crate::defi_launch::{founding_seat_statement, founding_seat_weight, DefiLaunch, FoundingSeat, LaunchPool, FOUNDING_BOND_TOTAL_SAT, LAUNCH_DONATION_SAT};
use crate::sat_set_aside::SatSetAsideTx;
use crate::spend_frontier::{leaf_to_cm_bytes as b32, Digest4};
use p3_field::{integers::QuotientMap, PrimeField64};
use usdm_decider::br15_audit as ba;
use usdm_decider::hiding_decider::Fa4;
use usdm_decider::poseidon2_compress::lanes_of;
use usdm_decider::whir_rec_block as wr;

struct Draw(blake3::OutputReader);

impl Draw {
    fn os() -> Result<Draw, String> {
        let mut seed = [0u8; 64];
        getrandom::getrandom(&mut seed).map_err(|e| format!("the OS gave no randomness: {e}"))?;
        Ok(Draw(blake3::Hasher::new_derive_key("launch-gen/v1").update(&seed).finalize_xof()))
    }
    fn u(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        u64::from_le_bytes(b) & 0x3fff_ffff
    }
    fn digest(&mut self) -> Digest4 {
        let v: Vec<u64> = (0..6).map(|_| self.u()).collect();
        lanes_of(&v)
    }
    fn word(&mut self) -> [u64; 4] {
        let mut b = [0u8; 32];
        self.0.fill(&mut b);
        let l: [u64; 4] = core::array::from_fn(|k| u64::from_le_bytes(b[8 * k..8 * k + 8].try_into().unwrap_or([0; 8])));
        ba::fadd(&[l[0], l[1], l[2], l[3] >> 2], &[0; 4])
    }
    fn owner(&mut self) -> wr::NoteOwner {
        wr::NoteOwner { ask: self.digest(), nk: self.digest(), seed: self.digest() }
    }
}

/// One founding operator: its address and its validator identity file's bytes (as `keystore::read_key_file` returns them).
pub struct Operator {
    pub address: String,
    pub key_file: Vec<u8>,
}

/// Each pool's launch price, $1 per SAT at the coin's dollar price: coin atoms per SAT atom.
fn at_one_dollar(coin_atoms: u128, usd: f64) -> Result<(u64, u64), String> {
    if !(usd.is_finite() && usd > 0.0) {
        return Err(format!("a coin price must be positive, got {usd}"));
    }
    let cents = (usd * 100.0).round() as u128;
    if cents == 0 {
        return Err(format!("a coin price under a cent: {usd}"));
    }
    let atoms = u64::try_from(coin_atoms * 100 / cents).map_err(|_| "the price does not fit".to_string())?;
    Ok((atoms, crate::satoshi::BASE_UNITS_PER_SAT))
}

/// ⭐ THE LAUNCH: `(sat_set_aside.bin, defi_launch.bin)` for a developer wallet `to`, the founding `operators` (one or more),
/// the two coin prices and an optional set-aside `amount` in whole SAT. Every error is returned, never a panic; the bytes are
/// verified by the node's own boot checks before they are returned.
pub fn make_launch(to: &str, operators: &[Operator], btc_usd: f64, xmr_usd: f64, amount_sat: Option<u64>) -> Result<(Vec<u8>, Vec<u8>), String> {
    if operators.is_empty() {
        return Err("a launch needs at least one founding operator".into());
    }
    let prices = [at_one_dollar(100_000_000, btc_usd)?, at_one_dollar(1_000_000_000_000, xmr_usd)?];
    struct Op {
        addr: crate::address::ParsedAddress,
        pk: Vec<u8>,
        sk: Vec<u8>,
        ek: Vec<u8>,
    }
    let mut ops = Vec::with_capacity(operators.len());
    for (which, o) in operators.iter().enumerate() {
        let (pk, sk, _) = crate::validator::parse_vote_key_file(&o.key_file).ok_or(format!("operator {which}'s identity does not parse"))?;
        let ek = crate::validator::custody_kem_from_vote_sk(&sk).0;
        let addr = crate::address::parse_address_full(&o.address).ok_or(format!("operator {which}'s address does not parse"))?;
        ops.push(Op { addr, pk, sk, ek });
    }
    // The roster in the chain's own bonded order (by validator id), so no handover opens the moment the chain starts.
    ops.sort_by_key(|o| crate::pqauth::pubkey_id(&o.pk));
    let eks: Vec<Vec<u8>> = ops.iter().map(|o| o.ek.clone()).collect();
    let unit = crate::satoshi::BASE_UNITS_PER_SAT;
    let max = crate::satoshi::SAT_SET_ASIDE_MAX;
    let position = LAUNCH_DONATION_SAT * unit;
    let founding_total = FOUNDING_BOND_TOTAL_SAT * unit;
    let room = max.checked_sub(position + founding_total).ok_or("the donation and the founding bond exceed the set-aside bound")?;
    let amount = match amount_sat {
        Some(a) => a.checked_mul(unit).ok_or("--amount overflows")?,
        None => room,
    };
    if amount > room {
        return Err(format!("the set-aside, the public donation and the founding bond must fit under the {} bound", max / unit));
    }
    let tag = crate::satoshi::asset_tag();
    let addr = crate::address::parse_address_full(to).ok_or("the developer address does not parse")?;
    let spk = addr.spk.ok_or("the developer address names no spend key (a v4 address does)")?;
    let (locator, salt, hint) = match (addr.locator, addr.loc_salt, addr.loc_hint) {
        (Some(l), Some(s), Some(h)) => (l, s, h),
        _ => return Err("the developer address carries no locator".into()),
    };
    let mut draw = Draw::os()?;
    // The set-aside: the public input splits into the owner's note and an unrecorded remainder.
    let (note, out0_opening) = crate::faucet::seal_asset_note(&addr.mlkem, &spk, amount, tag, None).ok_or("the set-aside note does not seal")?;
    let input_owner = draw.owner();
    let remainder_owner = draw.owner();
    let sa_blind = draw.digest();
    let w = wr::AssetSpendValidityWitness {
        value_in: max,
        owner: input_owner,
        value_out: max,
        fee: 0,
        lc_blind: sa_blind,
        out0_value: amount,
        out0_opening,
        out1_value: max - amount,
        out1_opening: remainder_owner.opening(),
        asset: tag,
        epoch: 0,
    };
    let (carrier, cms, nf, _) = wr::prove_asset_spend_validity_carrier_bytes(&w).ok_or("the set-aside does not prove")?;
    let sa = SatSetAsideTx {
        note: note.to_vec(),
        owner_clue: crate::oli::tag_clue_bytes_v2(&locator, &salt, &hint),
        out1_cm: b32(cms[1]),
        nullifier: b32(nf),
        input_opening: b32(input_owner.opening()),
        lc_blind: b32(sa_blind),
        carrier,
        tag_epoch: 0,
        input_nf: b32(input_owner.nullifier(&wr::asset_note_cm(max, tag, input_owner.opening()))),
    };
    if !sa.proves_the_bound() {
        return Err("the set-aside does not prove its own bound".into());
    }
    // The launch: the remainder splits, pool by pool, into each public position nobody holds and a rest never created.
    let (seats, t) = (eks.len(), (eks.len() - 1) / 3);
    let pool_atoms = crate::defi_launch::LAUNCH_POOL_SAT * unit;
    let mut value = max - amount;
    let mut rest_owner = remainder_owner;
    let mut pool_parts = Vec::new();
    for price in prices {
        let position_owner = draw.owner();
        let lc_blind = draw.digest();
        let next = draw.owner();
        let split_input_nf = b32(rest_owner.nullifier(&wr::asset_note_cm(value, tag, rest_owner.opening())));
        let after = value.checked_sub(pool_atoms).ok_or("the remainder does not cover a launch pool")?;
        let split_w = wr::AssetSpendValidityWitness {
            value_in: value,
            owner: rest_owner,
            value_out: value,
            fee: 0,
            lc_blind,
            out0_value: pool_atoms,
            out0_opening: position_owner.opening(),
            out1_value: after,
            out1_opening: next.opening(),
            asset: tag,
            epoch: 0,
        };
        let (split, split_cms, split_nf, _) = wr::prove_asset_spend_validity_carrier_bytes(&split_w).ok_or("a pool split does not prove")?;
        pool_parts.push((position_owner, lc_blind, split, split_cms, split_nf, price, split_input_nf));
        value = after;
        rest_owner = next;
    }
    // The founding seats: what the split left, spent seat by seat into a locked note under each operator's own key, by the bond carrier.
    let weight = founding_seat_weight(seats).ok_or("the founding bond does not divide over the roster")?;
    let (mut left, mut owner) = (value, rest_owner);
    let mut founding = Vec::with_capacity(seats);
    for o in &ops {
        let spk = o.addr.spk.ok_or("an operator address names no spend key (a v4 address does)")?;
        let (note, opening) = crate::faucet::seal_asset_note(&o.addr.mlkem, &spk, weight, tag, None).ok_or("a locked note does not seal")?;
        let next = draw.owner();
        let blind = draw.digest();
        let input_nf = b32(owner.nullifier(&wr::asset_note_cm(left, tag, owner.opening())));
        let after = left.checked_sub(weight).ok_or("the remainder does not cover a founding seat")?;
        let w = wr::AssetSpendValidityWitness {
            value_in: left,
            owner,
            value_out: left,
            fee: 0,
            lc_blind: blind,
            out0_value: weight,
            out0_opening: opening,
            out1_value: after,
            out1_opening: next.opening(),
            asset: tag,
            epoch: 0,
        };
        let (carrier, cms, nf, _) = wr::prove_asset_bond_validity_carrier_bytes(&w, weight).ok_or("a founding seat does not prove")?;
        let (secp33, ed32) = crate::bridge::bridge_custody_of_vote_sk(&o.sk);
        let vid = crate::pqauth::pubkey_id(&o.pk);
        let m = founding_seat_statement(&vid, weight, &b32(cms[0]), &b32(nf), &secp33, &ed32, &o.ek);
        let sig = crate::pqauth::ml_dsa_sign(&m, &o.sk).ok_or("an operator does not sign its seat")?;
        founding.push(FoundingSeat { pubkey: o.pk.clone(), secp33, ed32, locked_note: note.to_vec(), carrier, nullifier: b32(nf), lc_blind: b32(blind), rest_cm: b32(cms[1]), sig, tag_epoch: 0, input_nf });
        left = after;
        owner = next;
    }
    let mut pools = Vec::new();
    for (position_owner, lc_blind, split, split_cms, split_nf, price, split_input_nf) in pool_parts {
        let d = ba::PoolDealing {
            position: pool_atoms,
            sk: position_owner.opening(),
            tag,
            price,
            coeffs: (0..ba::POOL_LINES).map(|_| (0..t).map(|_| draw.word()).collect()).collect(),
            salts: (0..seats).map(|_| core::array::from_fn(|_| <Fa4 as QuotientMap<u64>>::from_int(draw.u()))).collect(),
        };
        if d.position_cm() != split_cms[0] {
            return Err("the dealing does not open the position".into());
        }
        let (r1cs, io, wit) = ba::pool_open_circuit(&d).ok_or("the position circuit does not form")?;
        let open_proof = usdm_decider::spartan_ccs::prove_committed(&r1cs, &io, &wit).ok_or("the position does not prove")?;
        let sealed = (0..seats).map(|s| crate::defi_custody::seal_pool_share(&eks[s], &d.shares(s), &d.salts[s])).collect::<Option<Vec<_>>>().ok_or("a pool share does not seal")?;
        pools.push(LaunchPool {
            share_commits: d.share_commits().iter().map(|c| core::array::from_fn(|k| c[k].as_canonical_u64())).collect(),
            sealed,
            open_proof,
            split,
            split_nf: b32(split_nf),
            split_lc_blind: b32(lc_blind),
            position_cm: b32(split_cms[0]),
            position: pool_atoms,
            rest_cm: b32(split_cms[1]),
            price,
            split_input_nf,
        });
    }
    let launch = DefiLaunch { eks, t: u32::try_from(t).map_err(|_| "the threshold does not fit")?, pools, founding };
    // The node's own boot checks, on the bytes as written.
    let bytes = launch.encode().ok_or("the launch does not encode")?;
    let back = DefiLaunch::decode(&bytes).ok_or("the launch does not decode")?;
    if !back.is_the_public_donation() {
        return Err("the launch is not the public donation".into());
    }
    back.verdict(&sa).map_err(|why| format!("the node's own check refuses this launch: {why}"))?;
    back.founding_seats_verdict().map_err(|why| format!("the node's own check refuses the founding seats: {why}"))?;
    Ok((sa.encode(), bytes))
}

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|x| x == name).and_then(|at| args.get(at + 1)).map(String::as_str)
}

/// `usdmd-node launch-gen …` (module note): reads the operators file and their identity files, makes the launch, writes both files
/// into `--out`. Returns the line to print.
pub fn run(args: &[String]) -> Result<String, String> {
    let need = |name: &str| arg(args, name).ok_or(format!("launch-gen: missing {name} (usage: launch-gen --to <address> --operators <file> --out <dir> --btc-usd X --xmr-usd Y [--amount SAT])"));
    let (to, ops_file, out) = (need("--to")?, need("--operators")?, need("--out")?);
    let btc: f64 = need("--btc-usd")?.parse().map_err(|_| "--btc-usd is not a number")?;
    let xmr: f64 = need("--xmr-usd")?.parse().map_err(|_| "--xmr-usd is not a number")?;
    let amount = match arg(args, "--amount") {
        Some(a) => Some(a.parse::<u64>().map_err(|_| "--amount is not a whole number of SAT")?),
        None => None,
    };
    // O1-INFINITY-REVIEWED: the launch's own operator roster, an input file read once before any chain exists; no chain state is read back from disk
    let text = std::fs::read_to_string(ops_file).map_err(|e| format!("--operators {ops_file}: {e}"))?;
    let mut operators = Vec::new();
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        let (a, k) = l.trim().split_once(' ').ok_or("an operators line is not \"<address> <key path>\"")?;
        // O1-INFINITY-REVIEWED: one founding operator's identity file, a launch input read once before genesis; never chain state
        let key_file = crate::keystore::read_key_file(std::path::Path::new(k.trim())).map_err(|e| format!("the identity {k}: {e}"))?;
        operators.push(Operator { address: a.to_string(), key_file });
    }
    let (sat, defi) = make_launch(to, &operators, btc, xmr, amount)?;
    let dir = std::path::Path::new(out);
    // LOCAL-STORAGE-REQUIRED: these ARE a new network's genesis files — what every node of it verifies at boot; they exist before any chain, proof or DA stream does, so nothing else can carry them
    // bound: two files, ~650 KB in all, written once per network before its genesis — never a term in height, blocks or notes
    std::fs::write(dir.join("sat_set_aside.bin"), &sat).map_err(|e| format!("write sat_set_aside.bin: {e}"))?;
    std::fs::write(dir.join("defi_launch.bin"), &defi).map_err(|e| format!("write defi_launch.bin: {e}"))?;
    let seats = operators.len();
    // `t` is the custody sharing's polynomial DEGREE, ⌊(n−1)/3⌋ (defi_launch decode requires exactly it): any t+1 shares open it, so
    // a lone founding custodian is degree 0 and its one share opens it — never "no signature needed".
    let t = (seats - 1) / 3;
    Ok(format!("launch-gen: {seats} custodian(s) bonded at genesis, sharing degree {t} (any {} share(s) open it); both files written and verified by the node's own checks", t + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_gen_refuses_a_missing_argument_an_empty_roster_and_a_bad_price() {
        let r = run(&["--to".into(), "x".into()]);
        assert!(r.as_ref().is_err_and(|e| e.contains("missing --operators")), "⛔ a launch-gen without --operators did not refuse: {r:?}");
        let e = make_launch("x", &[], 100_000.0, 200.0, None);
        assert!(e.as_ref().is_err_and(|e| e.contains("at least one founding operator")), "⛔ an empty roster made a launch: {:?}", e.map(|_| ()));
        assert!(at_one_dollar(100_000_000, 0.0).is_err() && at_one_dollar(100_000_000, f64::NAN).is_err(), "⛔ a zero or NaN price passed");
        assert_eq!(at_one_dollar(100_000_000, 100_000.0), Ok((1_000, crate::satoshi::BASE_UNITS_PER_SAT)), "$1 per SAT at BTC $100,000 is 1,000 sat a SAT");
    }

    #[test]
    fn a_rig_launch_folder_reads_only_when_both_files_hold_bytes() {
        let d = std::env::temp_dir().join("usdm-rig-launch-pin");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::create_dir_all(&d);
        assert_eq!(crate::params::rig_launch_from_dir(&d), None, "⛔ an empty folder read as a launch");
        let _ = std::fs::write(d.join("sat_set_aside.bin"), b"s");
        assert_eq!(crate::params::rig_launch_from_dir(&d), None, "⛔ a half-written launch read as a launch");
        let _ = std::fs::write(d.join("defi_launch.bin"), b"");
        assert_eq!(crate::params::rig_launch_from_dir(&d), None, "⛔ an empty defi_launch.bin read as a launch");
        let _ = std::fs::write(d.join("defi_launch.bin"), b"d");
        assert_eq!(crate::params::rig_launch_from_dir(&d), Some((b"s".to_vec(), b"d".to_vec())));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_launched_rigs_genesis_commits_to_its_files_and_an_unlaunched_rig_keeps_the_bare_prefix() {
        let bare = crate::params::network_genesis_prefix("rig");
        let mut a = bare.clone();
        crate::params::rig_launch_suffix(&mut a, Some(&(b"s".to_vec(), b"d".to_vec())));
        let mut b = bare.clone();
        crate::params::rig_launch_suffix(&mut b, Some(&(b"s".to_vec(), b"e".to_vec())));
        let mut c = bare.clone();
        crate::params::rig_launch_suffix(&mut c, None);
        assert_ne!(a, bare, "⛔ a launched rig shares the unlaunched rig's genesis");
        assert_ne!(a, b, "⛔ two different rig launches share one genesis");
        assert_eq!(c, bare, "⛔ an unlaunched rig's prefix changed");
        assert_ne!(crate::params::network_genesis_prefix("testnet"), a, "⛔ a rig launch reads as the testnet");
    }

    #[test]
    fn mainnet_never_takes_a_local_launch_and_a_test_network_may() {
        for net in ["mainnet", "main", "", "anything-else"] {
            assert!(!crate::params::local_launch_allowed(net), "⛔ network {net:?} (mainnet by its magic) may take a local launch");
        }
        for net in ["testnet", "test", "regtest", "rig"] {
            assert!(crate::params::local_launch_allowed(net), "network {net:?} should take a local launch");
        }
    }
}

// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! SHAKE128 / SHAKE256 (FIPS 202) for usdm-k5, on RustCrypto's `sha3` — the SHAKE the node already builds (its Cargo.lock holds
//! sha3 0.10.9), so the node can carry K5's rules (the issuance window) with no new crate in its build channel. The surface is the
//! one this crate's call sites use: absorb with [`Shake::update`], then read any number of bytes with [`Shake::squeeze`], each
//! squeeze continuing the same output stream. SHAKE's output is fixed by the standard, so the switch from tiny-keccak changed no
//! byte: `shake_pins::every_shake_derived_value_is_pinned_byte_for_byte` holds the fingerprints captured on the tiny-keccak build,
//! and the FIPS 202 empty-message vectors are pinned below.

use sha3::digest::{ExtendableOutput, Update, XofReader};

enum State {
    Absorb128(sha3::Shake128),
    Absorb256(sha3::Shake256),
    Read128(sha3::Shake128Reader),
    Read256(sha3::Shake256Reader),
    /// Only between two states inside `squeeze` (never observable).
    Moving,
}

/// An extendable-output SHAKE instance: absorb, then squeeze.
pub struct Shake(State);

impl Shake {
    pub fn v128() -> Self {
        Shake(State::Absorb128(sha3::Shake128::default()))
    }

    pub fn v256() -> Self {
        Shake(State::Absorb256(sha3::Shake256::default()))
    }

    /// Absorb `data`. Every caller in this crate absorbs everything before its first squeeze; data offered after a squeeze is
    /// not absorbed (FIPS 202 has no absorb after squeeze), so such a caller would read the stream of what it absorbed before.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            State::Absorb128(h) => h.update(data),
            State::Absorb256(h) => h.update(data),
            State::Read128(_) | State::Read256(_) | State::Moving => {}
        }
    }

    /// Fill `out` with the next bytes of the output stream (the first squeeze finalizes the absorb).
    pub fn squeeze(&mut self, out: &mut [u8]) {
        let state = core::mem::replace(&mut self.0, State::Moving);
        let mut reading = match state {
            State::Absorb128(h) => State::Read128(h.finalize_xof()),
            State::Absorb256(h) => State::Read256(h.finalize_xof()),
            other => other,
        };
        match &mut reading {
            State::Read128(r) => r.read(out),
            State::Read256(r) => r.read(out),
            State::Absorb128(_) | State::Absorb256(_) | State::Moving => {}
        }
        self.0 = reading;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_202_empty_message_vectors_and_a_split_squeeze_is_one_stream() {
        let mut a = Shake::v128();
        let mut o = [0u8; 16];
        a.squeeze(&mut o);
        assert_eq!(o, [0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3e]);
        let mut b = Shake::v256();
        b.squeeze(&mut o);
        assert_eq!(o, [0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24]);
        // two squeezes of 8 read the same 16 bytes as one squeeze of 16
        let (mut c, mut d) = (Shake::v256(), Shake::v256());
        c.update(b"k5");
        d.update(b"k5");
        let (mut whole, mut left, mut right) = ([0u8; 16], [0u8; 8], [0u8; 8]);
        c.squeeze(&mut whole);
        d.squeeze(&mut left);
        d.squeeze(&mut right);
        assert_eq!(whole[..8], left);
        assert_eq!(whole[8..], right);
    }
}

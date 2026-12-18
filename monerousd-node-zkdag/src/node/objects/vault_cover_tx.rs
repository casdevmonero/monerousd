// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! MonerousD Protocol — the half of `crate::vault_cover_tx` that moves the node: its apply at the fold (the shape of
//! `objects::vault_merge_tx`), so the object module itself never reaches up into the node.

use crate::chain_object::{unframe, Class};
use crate::vault_cover_tx::{decode, CoverApply};

/// APPLY a block-carried cover — the single production path from a block's bytes to the door (`Node::apply_vault_cover` →
/// `PegLedger::vault_cover`). FAIL-CLOSED on the item: a blob of another class or an out-of-bounds payload is `NotCover`; a stale,
/// repeated or lying cover is refused by the door and the block still grafts.
pub fn apply_chain_vault_cover(node: &mut crate::node::Node, blob: &[u8]) -> CoverApply {
    let Some((class, payload)) = unframe(blob) else { return CoverApply::NotCover };
    if class != Class::VaultCover {
        return CoverApply::NotCover;
    }
    let Some(cover) = decode(payload) else { return CoverApply::NotCover };
    match node.apply_vault_cover(&cover) {
        crate::peg::PegOutcome::ConfidentialMinted => {
            // DIGITAL-CASH-PRIVACY-REVIEWED: a vault index and a quarter — public chain structure; no amount, key or owner.
            eprintln!("[bridge-cover] vault {} proved its cover for quarter {}", cover.ride.vault, cover.period);
            CoverApply::Covered
        }
        other => {
            eprintln!("[bridge-cover] refused: {other:?}");
            CoverApply::Refused(other)
        }
    }
}

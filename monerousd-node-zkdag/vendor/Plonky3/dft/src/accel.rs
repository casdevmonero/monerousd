//! ⭐ SPEED G3 (MonerousD lane speed4, 2026-11-12, docs/SPEED-MAX-PROGRAM-20261112.md) — an optional ACCELERATOR for the
//! small-batch radix-2 DFT: the forward transform (`dft_batch`) and the low-degree extension (`coset_lde_batch`).
//!
//! This crate is `no_std` and generic over its field with no `'static` bound, so the accelerator is handed RAW words and
//! the field's type NAME, plus the field constants the transform needs (computed here, by the field's own arithmetic):
//! it acts only on a field it recognises and answers `None` for anything else; the CPU transform then runs as before.
//!
//! SAFE-FALLBACK: `None` (an unknown field, no GPU, a failed dispatch, a failed spot check) runs this crate's own CPU
//! transform — the very function the accelerator computes — so the alternate path produces the same values and costs
//! only time.
//! Protects it (AGENTS §2 AI RESISTANT): (b) ordinary code — a wrong evaluation changes the commitment, and every proof
//! is still checked in full by its prover's own verify and by every peer, so a faulty accelerator can cost a proof, never
//! pass a false one.
//! Scale: constant — nothing here grows with nodes, items or height.

use core::sync::atomic::{AtomicUsize, Ordering};

/// One transform, all values raw (4-byte field words) and row-major `height × width`.
pub struct DftJob<'a> {
    pub value_type: &'static str,
    pub values: &'a [u8],
    pub height: usize,
    pub width: usize,
    /// A generator of the subgroup of order `height` (the forward transform's root).
    pub root: &'a [u8],
    /// LDE only: the inverse of `root`, `1/height`, the coset shift, the output's root (order `height << added_bits`).
    pub inv_root: &'a [u8],
    pub inv_height: &'a [u8],
    pub shift: &'a [u8],
    pub out_root: &'a [u8],
    pub added_bits: usize,
}

/// The two accelerated transforms, each written INTO the caller's output buffer (⭐ A-F232, lane eco 2026-12-06: the
/// accelerator once took a copy of its input, returned a fresh byte vector and the caller copied that into field values —
/// five buffers of one coset alive at once, 1.0 GB of a 256 MB coset in the wallet's wrapper prove; now two, the input
/// and the output the caller keeps).
/// - `takes`: whether the accelerator will answer this job (its field, its size, its trust), asked BEFORE the output is
///   allocated, so a job it refuses costs nothing.
/// - `dft`: `out` arrives holding the INPUT (`height × width` raw words, a copy of `job.values`) and leaves holding the
///   transform; `true` = done.
/// - `lde`: `out` arrives holding the input in its first `height × width` words and ZEROS after (`(height << added_bits) ×
///   width` in all) and leaves holding the extension; `true` = done.
/// `false` from either lets the CPU transform run on the caller's untouched input (the caller drops `out`).
pub struct DftAccel {
    pub takes: fn(&DftJob<'_>) -> bool,
    pub dft: fn(&DftJob<'_>, &mut [u8]) -> bool,
    pub lde: fn(&DftJob<'_>, &mut [u8]) -> bool,
}

static ACCEL: AtomicUsize = AtomicUsize::new(0);

/// Install `accel` for every small-batch DFT in this process (`None` removes it).
pub fn set_dft_accel(accel: Option<&'static DftAccel>) {
    ACCEL.store(accel.map_or(0, |a| a as *const DftAccel as usize), Ordering::Release);
}

pub(crate) fn installed() -> Option<&'static DftAccel> {
    let p = ACCEL.load(Ordering::Acquire);
    if p == 0 {
        None
    } else {
        // SAFETY: the only non-zero value ever stored is the address of a `&'static DftAccel`.
        Some(unsafe { &*(p as *const DftAccel) })
    }
}

/// The forward transform of `mat` from the installed accelerator, or `None` (then the CPU transform runs).
pub(crate) fn try_dft<F: p3_field::TwoAdicField>(mat: &p3_matrix::dense::RowMajorMatrix<F>) -> Option<p3_matrix::dense::RowMajorMatrix<F>> {
    let a = installed()?;
    let (h, w) = (mat.values.len().checked_div(mat.width)?, mat.width);
    if core::mem::size_of::<F>() != 4 || w == 0 || h < 2 || !h.is_power_of_two() {
        return None;
    }
    let log_h = h.trailing_zeros() as usize;
    let root = [F::two_adic_generator(log_h)];
    let job = DftJob {
        value_type: core::any::type_name::<F>(),
        values: bytes_of(&mat.values),
        height: h,
        width: w,
        root: bytes_of(&root),
        inv_root: &[],
        inv_height: &[],
        shift: &[],
        out_root: &[],
        added_bits: 0,
    };
    if !(a.takes)(&job) {
        return None;
    }
    // the output starts as the input (the accelerator transforms it in place and spot-checks against `job.values`)
    let mut out = mat.values.clone();
    if !(a.dft)(&job, bytes_of_mut(&mut out)) {
        return None;
    }
    Some(p3_matrix::dense::RowMajorMatrix::new(out, w))
}

/// The low-degree extension of `mat` (evaluations on the subgroup of order `height` in, evaluations on `shift` times
/// the subgroup of order `height << added_bits` out) from the installed accelerator, or `None`.
pub(crate) fn try_lde<F: p3_field::TwoAdicField>(
    mat: &p3_matrix::dense::RowMajorMatrix<F>,
    added_bits: usize,
    shift: F,
) -> Option<p3_matrix::dense::RowMajorMatrix<F>> {
    let a = installed()?;
    let (h, w) = (mat.values.len().checked_div(mat.width)?, mat.width);
    if core::mem::size_of::<F>() != 4 || w == 0 || h < 2 || !h.is_power_of_two() {
        return None;
    }
    let log_h = h.trailing_zeros() as usize;
    let root = [F::two_adic_generator(log_h)];
    let inv_root = [root[0].inverse()];
    let inv_height = [F::from_usize(h).inverse()];
    let shift_v = [shift];
    let out_root = [F::two_adic_generator(log_h + added_bits)];
    let job = DftJob {
        value_type: core::any::type_name::<F>(),
        values: bytes_of(&mat.values),
        height: h,
        width: w,
        root: bytes_of(&root),
        inv_root: bytes_of(&inv_root),
        inv_height: bytes_of(&inv_height),
        shift: bytes_of(&shift_v),
        out_root: bytes_of(&out_root),
        added_bits,
    };
    if !(a.takes)(&job) {
        return None;
    }
    // the output starts as the input followed by zeros (the accelerator extends it in place)
    let mut out = alloc::vec![F::ZERO; (h << added_bits).checked_mul(w)?];
    out[..h * w].copy_from_slice(&mat.values);
    if !(a.lde)(&job, bytes_of_mut(&mut out)) {
        return None;
    }
    Some(p3_matrix::dense::RowMajorMatrix::new(out, w))
}

/// `values` as raw bytes.
pub(crate) fn bytes_of<T>(values: &[T]) -> &[u8] {
    // SAFETY: a slice of `T` is `len · size_of::<T>()` initialised bytes.
    unsafe { core::slice::from_raw_parts(values.as_ptr() as *const u8, core::mem::size_of_val(values)) }
}

/// `values` as raw bytes the accelerator writes. Only 4-byte field types reach it (checked by `try_dft`/`try_lde`), and the
/// accelerator acts only on the field type it recognises by name, writing that field's own canonical words.
fn bytes_of_mut<T>(values: &mut [T]) -> &mut [u8] {
    // SAFETY: a slice of `T` is `len · size_of::<T>()` initialised bytes, borrowed mutably for the call.
    unsafe { core::slice::from_raw_parts_mut(values.as_mut_ptr() as *mut u8, core::mem::size_of_val(values)) }
}


#[cfg(test)]
mod tests {
    //! ⭐ A-F232 PIN (lane eco, 2026-12-06) — THE ACCELERATOR'S BUFFER CONTRACT, from this crate's side: [`try_dft`] hands the
    //! accelerator an output that holds the INPUT, [`try_lde`] one that holds the input then ZEROS, each returns exactly what the
    //! accelerator wrote there, and a job `takes` refuses never reaches `dft`/`lde` (so a refused job allocates no output).
    //! No accelerator installed, a height that is not a power of two: `None`, the CPU transform's turn.
    //! TWO-PARTY-REVIEWED: the two parties are this crate and the accelerator it calls through `DftAccel`; both are here (a fake
    //! accelerator that records what it was handed). The GPU accelerator's own side is pinned in `usdm-decider` `gpu_grind`.
    use super::*;
    use p3_baby_bear::BabyBear;
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::dense::RowMajorMatrix;

    /// The fake takes only a matrix whose first value is this one (the accelerator is process-wide: every other test's
    /// transform is refused by it and runs on the CPU as before).
    const MAGIC: u32 = 0x0BAD_F00D;
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static INPUT_HELD: AtomicUsize = AtomicUsize::new(0);

    fn fake_takes(job: &DftJob<'_>) -> bool {
        job.values.get(..4) == Some(bytes_of(&[BabyBear::from_u32(MAGIC)]))
    }
    /// The fake "transform": swap the matrix's first two rows.
    fn fake_dft(job: &DftJob<'_>, out: &mut [u8]) -> bool {
        CALLS.fetch_add(1, Ordering::SeqCst);
        if out == job.values {
            INPUT_HELD.fetch_add(1, Ordering::SeqCst);
        }
        let n = job.width * 4;
        let (a, b) = out.split_at_mut(n);
        a.swap_with_slice(&mut b[..n]);
        true
    }
    /// The fake "extension": leaves what it was handed.
    fn fake_lde(job: &DftJob<'_>, out: &mut [u8]) -> bool {
        CALLS.fetch_add(1, Ordering::SeqCst);
        let n = job.values.len();
        if out.len() == n << job.added_bits && &out[..n] == job.values && out[n..].iter().all(|&b| b == 0) {
            INPUT_HELD.fetch_add(1, Ordering::SeqCst);
        }
        true
    }
    static FAKE: DftAccel = DftAccel { takes: fake_takes, dft: fake_dft, lde: fake_lde };

    #[test]
    fn af232_the_accelerator_writes_into_the_output_it_is_handed() {
        let w = 7;
        let mut vals: alloc::vec::Vec<BabyBear> = (0..2 * w as u32).map(|i| BabyBear::from_u32(1000 + i)).collect();
        vals[0] = BabyBear::from_u32(MAGIC);
        let m = RowMajorMatrix::new(vals.clone(), w);
        set_dft_accel(Some(&FAKE));
        let (c0, h0) = (CALLS.load(Ordering::SeqCst), INPUT_HELD.load(Ordering::SeqCst));
        let out = try_dft(&m).expect("the accelerator answers its job");
        let mut swapped = vals[w..].to_vec();
        swapped.extend_from_slice(&vals[..w]);
        assert_eq!(out.values, swapped, "⛔ try_dft did not return what the accelerator wrote");
        let ext = try_lde(&m, 1, BabyBear::ONE).expect("the accelerator answers its extension");
        let mut held = vals.clone();
        held.extend(core::iter::repeat_n(BabyBear::ZERO, 2 * w));
        assert_eq!(ext.values, held, "⛔ try_lde did not return what the accelerator wrote");
        assert_eq!(INPUT_HELD.load(Ordering::SeqCst) - h0, 2, "⛔ an output did not arrive holding the input (then zeros)");
        let other = RowMajorMatrix::new((0..2 * w as u32).map(|i| BabyBear::from_u32(5 + i)).collect::<alloc::vec::Vec<_>>(), w);
        assert!(try_dft(&other).is_none() && try_lde(&other, 1, BabyBear::ONE).is_none(), "a job the accelerator does not take");
        let ragged = RowMajorMatrix::new(vals[..w].iter().chain(&vals).copied().collect::<alloc::vec::Vec<_>>(), w); // 3 rows
        assert!(try_dft(&ragged).is_none(), "a height that is not a power of two");
        assert_eq!(CALLS.load(Ordering::SeqCst) - c0, 2, "⛔ a refused job reached the accelerator's transform");
        set_dft_accel(None);
        assert!(try_dft(&m).is_none(), "no accelerator installed: the CPU transform's turn");
    }
}

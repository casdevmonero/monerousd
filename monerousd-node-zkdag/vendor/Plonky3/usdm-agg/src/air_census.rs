//! TEST-ONLY — an AIR states what its constraints MEASURE (lane eco, 2026-12-06; charter §2 SOUND: "for every AIR gate `degree()`
//! is what the debug prover's census measures").
//!
//! Two declarations of a uni-stark AIR are read by the prover and never checked by it:
//! - `max_constraint_degree()` sizes the quotient. Stated BELOW the constraints' real degree, the quotient is split into too few
//!   chunks and the honest proof does not verify (or, with a lax verifier, a constraint is checked at too low a degree); stated
//!   above it, every proof pays for chunks it does not need. So the declaration must EQUAL what the symbolic builder measures.
//! - `main_next_row_columns()` names the columns whose NEXT row the constraints read. p3 (`air/src/air.rs`): "Omitting a column
//!   index when the AIR actually reads its next row will cause verification failures or, in the worst case, a soundness gap."
//!   So every next-row column the constraints read must be listed (listing more is only a cost).
//!
//! Both facts are measured here from the AIR's own `eval` on p3's `SymbolicAirBuilder`, never restated by hand.
use p3_air::{Air, AirLayout, BaseAir, BaseEntry, BaseLeaf, SymbolicAirBuilder, SymbolicExpr, SymbolicExpression};
use p3_koala_bear::KoalaBear as F;
use std::collections::BTreeSet;

/// Every main-trace column a constraint reads on the NEXT row (`offset: 1`).
fn next_row_reads(e: &SymbolicExpression<F>, out: &mut BTreeSet<usize>) {
    match e {
        SymbolicExpr::Leaf(BaseLeaf::Variable(v)) => {
            if matches!(v.entry, BaseEntry::Main { offset: 1 }) {
                out.insert(v.index);
            }
        }
        SymbolicExpr::Leaf(_) => {}
        SymbolicExpr::Add { x, y, .. } | SymbolicExpr::Sub { x, y, .. } | SymbolicExpr::Mul { x, y, .. } => {
            next_row_reads(x, out);
            next_row_reads(y, out);
        }
        SymbolicExpr::Neg { x, .. } => next_row_reads(x, out),
    }
}

/// The measured facts of `air`: (its constraints' maximum degree, the next-row columns they read, how many constraints).
pub(crate) fn measure<A>(air: &A) -> (usize, BTreeSet<usize>, usize)
where
    A: BaseAir<F> + Air<SymbolicAirBuilder<F>>,
{
    let degree = p3_air::get_max_constraint_degree::<F, A>(air, AirLayout::from_air(air));
    let constraints = p3_air::get_symbolic_constraints::<F, A>(air, AirLayout::from_air(air));
    let mut reads = BTreeSet::new();
    for c in &constraints {
        next_row_reads(c, &mut reads);
    }
    (degree, reads, constraints.len())
}

/// Asserts `air`'s two declarations against what its constraints measure; `name` labels the failure.
pub(crate) fn assert_declares_what_it_measures<A>(name: &str, air: &A)
where
    A: BaseAir<F> + Air<SymbolicAirBuilder<F>>,
{
    let (degree, reads, n) = measure(air);
    assert!(n > 0, "{name}: an AIR with no constraint checks nothing");
    assert_eq!(air.max_constraint_degree(), Some(degree), "{name}: the declared degree is not the measured {degree}");
    let listed: BTreeSet<usize> = air.main_next_row_columns().into_iter().collect();
    let missing: Vec<usize> = reads.difference(&listed).copied().collect();
    assert!(missing.is_empty(), "{name}: constraints read the next row of columns {missing:?} the AIR does not list (a soundness gap)");
    assert!(listed.iter().all(|&c| c < air.width()), "{name}: a listed next-row column is past the trace width {}", air.width());
}

/// The census's own negative controls: an AIR that UNDER-states its degree, and one that reads a next-row column it does not
/// list, are each caught (the assertion is seen red, so a green above means something).
#[cfg(test)]
mod controls {
    use super::*;
    use p3_air::{AirBuilder, WindowAccess};
    use p3_field::PrimeCharacteristicRing;

    /// x_next = x³ on every transition (degree 3 times the transition selector: measured 4); `declared` and `listed` are the
    /// declarations under test.
    struct Cube {
        declared: usize,
        listed: Vec<usize>,
    }
    impl BaseAir<F> for Cube {
        fn width(&self) -> usize {
            2
        }
        fn main_next_row_columns(&self) -> Vec<usize> {
            self.listed.clone()
        }
        fn max_constraint_degree(&self) -> Option<usize> {
            Some(self.declared)
        }
    }
    impl<AB: AirBuilder<F = F>> Air<AB> for Cube {
        fn eval(&self, builder: &mut AB) {
            let main = builder.main();
            let x: AB::Expr = main.current(0).expect("column 0").into();
            let x_next: AB::Expr = main.next(0).expect("column 0").into();
            let y: AB::Expr = main.current(1).expect("column 1").into();
            builder.when_transition().assert_eq(x_next, x.clone() * x.clone() * x);
            builder.assert_zero(y * AB::Expr::ONE);
        }
    }

    /// ⭐ V8-c's five batch AIRs (the batch verifier's lanes on the uni-stark, design §9.6): each one's declared degree is the
    /// measured degree, and every next-row column its constraints read is listed.
    #[test]
    fn every_batch_air_declares_what_its_constraints_measure() {
        assert_declares_what_it_measures("BitsLanesAir", &crate::batch_bits_air::BitsLanesAir);
        assert_declares_what_it_measures("MacLanesAir", &crate::batch_mac_air::MacLanesAir);
        assert_declares_what_it_measures("SumcheckLanesAir", &crate::batch_sumcheck_air::SumcheckLanesAir);
        assert_declares_what_it_measures("SpongeLanesAir", &crate::batch_sponge_air::SpongeLanesAir::default());
        assert_declares_what_it_measures("MerkleLanesAir", &crate::batch_merkle_air::MerkleLanesAir::default());
    }

    #[test]
    fn air_census_catches_an_understated_degree_and_an_unlisted_next_row_read() {
        let (degree, reads, _) = measure(&Cube { declared: 0, listed: vec![] });
        assert_eq!(reads, BTreeSet::from([0]), "the cube reads column 0's next row only");
        // green: the true declarations pass
        assert_declares_what_it_measures("cube", &Cube { declared: degree, listed: vec![0] });
        // red: an understated degree is caught
        let under = std::panic::catch_unwind(|| assert_declares_what_it_measures("cube", &Cube { declared: degree - 1, listed: vec![0] }));
        assert!(under.is_err(), "an understated degree must be refused");
        // red: a next-row read the AIR does not list is caught
        let unlisted = std::panic::catch_unwind(|| assert_declares_what_it_measures("cube", &Cube { declared: degree, listed: vec![1] }));
        assert!(unlisted.is_err(), "an unlisted next-row read must be refused");
    }
}

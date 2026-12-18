//! Coordinate wallet note detection. A failed poll must never release an
//! existing scan. A mandatory restore may overlap an older wallet's last
//! scan, so each live owner retains one count until it actually exits.
//! One process-local counter, independent of chain height. No wallet data.
use std::sync::atomic::{AtomicUsize, Ordering};

static RUNNING: AtomicUsize = AtomicUsize::new(0);

#[must_use]
pub(crate) struct DetectRun(&'static AtomicUsize);

impl DetectRun {
    pub(crate) fn busy() -> bool {
        RUNNING.load(Ordering::SeqCst) != 0
    }

    pub(crate) fn try_take() -> Option<Self> {
        Self::try_on(&RUNNING)
    }

    fn try_on(active: &'static AtomicUsize) -> Option<Self> {
        active
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        Some(Self(active))
    }

    // The synchronous first read and the one-shot CLI must run for the
    // selected wallet even when an earlier background pass is finishing.
    pub(crate) fn take() -> Self {
        Self::take_on(&RUNNING)
    }

    fn take_on(active: &'static AtomicUsize) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(active)
    }
}

impl Drop for DetectRun {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_balance_polls_do_not_admit_duplicate_scans() {
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        let first = DetectRun::try_on(&ACTIVE).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..125 {
                        assert!(DetectRun::try_on(&ACTIVE).is_none());
                    }
                });
            }
        });
        assert_eq!(ACTIVE.load(Ordering::SeqCst), 1);
        drop(first);
        assert!(DetectRun::try_on(&ACTIVE).is_some());
    }

    #[test]
    fn either_completion_order_keeps_background_polls_out_until_both_finish() {
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        for first_ends in [true, false] {
            let scan = DetectRun::try_on(&ACTIVE).unwrap();
            let restore = DetectRun::take_on(&ACTIVE);
            let (early, late) = if first_ends {
                (scan, restore)
            } else {
                (restore, scan)
            };
            drop(early);
            assert!(DetectRun::try_on(&ACTIVE).is_none());
            drop(late);
            assert_eq!(ACTIVE.load(Ordering::SeqCst), 0);
        }
    }
}

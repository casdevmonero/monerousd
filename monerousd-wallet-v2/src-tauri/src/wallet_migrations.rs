//! Schedule one wallet upgrade step after a completed scan. Only a prefix of
//! empty rows is cached. Restart, newly found notes and wallet changes all
//! require another read of the wallet's own migration files.
use std::sync::{atomic::{AtomicBool, Ordering}, Mutex};

pub(crate) enum Delivery {
    Background,
    Inline,
}

pub(crate) struct Migrations {
    // Scan generation and first row still owed in that generation.
    progress: Mutex<(u64, usize)>,
    running: AtomicBool,
}

impl Migrations {
    pub(crate) const fn new() -> Self {
        Self { progress: Mutex::new((0, 0)), running: AtomicBool::new(false) }
    }

    pub(crate) fn invalidate(&self) {
        let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        *p = (p.0.wrapping_add(1), 0);
    }

    /// The callback advances only past a known empty row. A pending read,
    /// refusal or attempt ends this pass. Never hold the lock over wallet I/O.
    pub(crate) fn run(&'static self, delivery: Delivery, rows: usize, empty: impl Fn(usize) -> bool + Send + 'static) {
        let (generation, start) = {
            let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            if p.1 >= rows || self.running.swap(true, Ordering::AcqRel) {
                return;
            }
            *p
        };
        struct Active(&'static AtomicBool);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let active = Active(&self.running);
        let pass = move || {
            let _active = active;
            for i in start..rows {
                let current = self.progress.lock().unwrap_or_else(|e| e.into_inner()).0;
                if current != generation || !empty(i) {
                    break;
                }
                let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
                if p.0 != generation {
                    break;
                }
                p.1 = i + 1;
            }
        };
        match delivery {
            Delivery::Inline => pass(),
            Delivery::Background => {
                if std::thread::Builder::new().spawn(pass).is_err() {
                    eprintln!("[migrate] worker unavailable, retrying after the next scan");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[test]
    fn inline_finishes_one_attempt_and_new_notes_reopen_empty_rows() {
        static Q: Migrations = Migrations::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let pass = |empty: usize| {
            let log = Arc::clone(&seen);
            Q.run(Delivery::Inline, 3, move |i| {
                log.lock().unwrap().push(i);
                i < empty
            });
        };
        pass(1);
        assert_eq!(*seen.lock().unwrap(), [0, 1]);
        pass(1);
        pass(3);
        pass(3);
        assert_eq!(*seen.lock().unwrap(), [0, 1, 1, 1, 2]);
        Q.invalidate();
        pass(0);
        assert_eq!(*seen.lock().unwrap(), [0, 1, 1, 1, 2, 0]);
    }

    #[test]
    fn a_reset_during_a_read_cannot_mark_the_new_wallet_done() {
        static Q: Migrations = Migrations::new();
        let (tx, rx) = mpsc::channel();
        Q.run(Delivery::Background, 2, move |i| {
            Q.run(Delivery::Inline, 2, |_| panic!("a second worker started"));
            Q.invalidate();
            tx.send(i).unwrap();
            true
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), 0);
        assert!(rx.recv_timeout(Duration::from_secs(3)).is_err());
        // The callback is dropped at the end of the pass.
        let until = std::time::Instant::now() + Duration::from_secs(3);
        while Q.running.load(Ordering::Acquire) && std::time::Instant::now() < until {
            std::thread::yield_now();
        }
        assert!(!Q.running.load(Ordering::Acquire));
        assert_eq!(*Q.progress.lock().unwrap(), (1, 0));
    }

    #[test]
    fn an_interrupted_attempt_releases_the_next_pass() {
        static Q: Migrations = Migrations::new();
        assert!(std::panic::catch_unwind(|| Q.run(Delivery::Inline, 1, |_| panic!("interrupted attempt"))).is_err());
        Q.run(Delivery::Inline, 1, |_| true);
        assert_eq!(Q.progress.lock().unwrap().1, 1);
    }
}

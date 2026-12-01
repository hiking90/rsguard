// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! The entry rule of [`Avc::sync_kernel_state`](crate::Avc): one thread
//! applies the status page at a time, nobody waits, and a change that a
//! turned-away caller saw is applied before the applying thread leaves.

use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{fence, AtomicBool, Ordering::SeqCst};

/// Lets one caller at a time run `apply`, without making the others
/// wait.
///
/// A caller that finds `apply` running raises `pending` and returns.
/// The running caller clears `pending` before it reads what to apply,
/// and checks it again after it stops running; if it is set, it starts
/// over. So whatever a turned-away caller saw before raising `pending`
/// is in what the running caller reads, or makes it read again.
///
/// Every access is a `SeqCst` atomic or fence. A turned-away caller
/// reads the page, fences (in `up_to_date`), stores `pending = true`,
/// then finds `busy` set. The running caller stores `pending = false`,
/// fences, then reads the page. If its store comes later in the
/// `SeqCst` order, its fence follows the other caller's, so its page
/// read is no older than the other caller's. If it comes earlier, the
/// other caller's `busy` check precedes the `busy = false` store, so
/// the `pending` load after that store sees `true`. A third caller that
/// enters in between and stores `pending = false` reads the page after
/// that store, which follows the turned-away caller's, as in the first
/// case. `std::sync::Mutex` is not used: a failed `try_lock` is a
/// `Relaxed` load, outside this argument, and a panic would poison it.
#[derive(Debug, Default)]
pub(crate) struct SyncGate {
    busy: AtomicBool,
    pending: AtomicBool,
}

impl SyncGate {
    /// Run `apply` unless `up_to_date` says there is nothing to apply or
    /// another caller is running it. `up_to_date` must read the page
    /// and then issue a `SeqCst` fence; `apply` must read the page
    /// itself rather than reuse what `up_to_date` read.
    ///
    /// A caller inside `apply` (an AVC callback re-entering `has_perm`)
    /// is turned away like any other. A panic in `apply` (an AVC
    /// callback) is caught until the loop is done, so what turned-away
    /// callers saw is still applied, and then resumed; with several, the
    /// first is resumed.
    pub(crate) fn run(&self, mut up_to_date: impl FnMut() -> bool, mut apply: impl FnMut()) {
        let mut panicked = None;
        loop {
            if up_to_date() {
                break;
            }
            self.pending.store(true, SeqCst);
            if self.busy.swap(true, SeqCst) {
                break;
            }
            self.pending.store(false, SeqCst);
            // Keeps `apply`'s first page load after the store above.
            fence(SeqCst);
            let ran = panic::catch_unwind(AssertUnwindSafe(&mut apply));
            self.busy.store(false, SeqCst);
            if let Err(payload) = ran {
                panicked.get_or_insert(payload);
            }
            if !self.pending.load(SeqCst) {
                break;
            }
        }
        if let Some(payload) = panicked {
            panic::resume_unwind(payload);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    use std::sync::mpsc;
    use std::thread;

    /// A stand-in for the status page sequence and the AVC's
    /// `applied_seqno`.
    #[derive(Default)]
    struct Page {
        seq: AtomicU32,
        applied: AtomicU32,
    }

    impl Page {
        fn up_to_date(&self) -> bool {
            let seq = self.seq.load(Relaxed);
            fence(SeqCst);
            self.applied.load(SeqCst) == seq
        }

        fn apply(&self) {
            let seq = self.seq.load(Relaxed);
            self.applied.store(seq, SeqCst);
        }
    }

    /// A change that a turned-away caller saw while `apply` ran is
    /// applied before the running caller returns, with no later call.
    #[test]
    fn change_seen_while_running_is_applied_on_leaving() {
        let gate = SyncGate::default();
        let page = Page::default();
        page.seq.store(2, Relaxed);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let mut runs = 0;
        thread::scope(|s| {
            let (gate, page) = (&gate, &page);
            s.spawn(move || {
                entered_rx.recv().expect("entered");
                // The kernel changes the page after the runner read it.
                page.seq.store(4, Relaxed);
                gate.run(|| page.up_to_date(), || unreachable!("busy"));
                go_tx.send(()).expect("go");
            });
            gate.run(
                || page.up_to_date(),
                || {
                    runs += 1;
                    page.apply();
                    if runs == 1 {
                        entered_tx.send(()).expect("enter");
                        go_rx.recv().expect("released");
                    }
                },
            );
        });
        assert_eq!(runs, 2, "the runner went round again");
        assert_eq!(page.applied.load(SeqCst), 4);
    }

    /// A caller inside `apply` on the same thread is turned away, and
    /// what it saw is applied when the outer call leaves.
    #[test]
    fn reentrant_caller_is_turned_away() {
        let gate = SyncGate::default();
        let page = Page::default();
        page.seq.store(2, Relaxed);
        let mut runs = 0;
        gate.run(
            || page.up_to_date(),
            || {
                runs += 1;
                page.apply();
                if runs == 1 {
                    page.seq.store(4, Relaxed);
                    gate.run(|| page.up_to_date(), || unreachable!("busy"));
                }
            },
        );
        assert_eq!(runs, 2);
        assert_eq!(page.applied.load(SeqCst), 4);
    }

    /// A panic in `apply` leaves the gate open for the next caller.
    #[test]
    fn panic_in_apply_releases_the_gate() {
        let gate = SyncGate::default();
        let page = Page::default();
        page.seq.store(2, Relaxed);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            gate.run(|| page.up_to_date(), || panic!("callback"));
        }));
        assert!(unwound.is_err());
        let mut ran = false;
        gate.run(
            || page.up_to_date(),
            || {
                ran = true;
                page.apply();
            },
        );
        assert!(ran, "entered after the panic");
    }

    /// A change a turned-away caller saw is applied even when `apply`
    /// panics, and the panic still reaches the caller.
    #[test]
    fn panic_in_apply_still_applies_what_others_saw() {
        let gate = SyncGate::default();
        let page = Page::default();
        page.seq.store(2, Relaxed);
        let mut runs = 0;
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            gate.run(
                || page.up_to_date(),
                || {
                    runs += 1;
                    page.apply();
                    if runs == 1 {
                        page.seq.store(4, Relaxed);
                        gate.run(|| page.up_to_date(), || unreachable!("busy"));
                        panic!("callback");
                    }
                },
            );
        }));
        assert!(unwound.is_err(), "the panic is resumed");
        assert_eq!(runs, 2);
        assert_eq!(page.applied.load(SeqCst), 4);
    }

    /// Nothing runs when the page holds nothing new.
    #[test]
    fn up_to_date_skips_apply() {
        let gate = SyncGate::default();
        let page = Page::default();
        gate.run(|| page.up_to_date(), || unreachable!("nothing to apply"));
    }
}

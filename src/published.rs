// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! A process-wide value that changes rarely and is read on every access
//! check, read through a per-thread copy.
//!
//! A `RwLock` read lock still writes the lock word, so threads reading
//! the same lock contend on one cache line. Here a writer installs a
//! new `Arc` snapshot and bumps a generation counter. A reader keeps the
//! snapshot it last saw in a thread-local and only loads the counter;
//! it takes the lock again only after the counter has moved.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::LocalKey;

use crate::poison;

/// A thread's copy of a [`Published`] value: the generation it was read
/// at, and the snapshot.
pub(crate) type LocalCopy<T> = RefCell<Option<(u64, Arc<T>)>>;

pub(crate) struct Published<T> {
    generation: AtomicU64,
    current: RwLock<Arc<T>>,
}

impl<T: Default> Default for Published<T> {
    fn default() -> Self {
        Self {
            generation: AtomicU64::new(0),
            current: RwLock::new(Arc::new(T::default())),
        }
    }
}

// A panic under the write lock happens in `T::clone` or in `update`'s
// `f`, both before the new snapshot is stored, so a poisoned lock still
// holds the last complete one, and it is used as it is.
impl<T: Clone> Published<T> {
    /// Apply `f` to a copy of the current value and install the copy.
    pub(crate) fn update<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let mut current = poison::write(&self.current);
        let mut next = T::clone(&current);
        let r = f(&mut next);
        *current = Arc::new(next);
        // After the store above, so a reader that sees the new number
        // also reads the new snapshot.
        self.generation.fetch_add(1, Ordering::Release);
        r
    }
}

impl<T> Published<T> {
    /// Run `f` on the current value through this thread's copy in
    /// `local`. `f` must not read the same value again (the copy is
    /// borrowed while it runs).
    pub(crate) fn read<R>(
        &self,
        local: &'static LocalKey<LocalCopy<T>>,
        f: impl FnOnce(&T) -> R,
    ) -> R {
        let generation = self.generation.load(Ordering::Acquire);
        let mut f = Some(f);
        let local = local.try_with(|copy| {
            let stale = !matches!(&*copy.borrow(), Some((g, _)) if *g == generation);
            if stale {
                let snapshot = Arc::clone(&*poison::read(&self.current));
                *copy.borrow_mut() = Some((generation, snapshot));
            }
            let copy = copy.borrow();
            let (_, snapshot) = copy.as_ref().expect("filled above");
            f.take().expect("try_with runs this once")(snapshot)
        });
        match local {
            Ok(r) => r,
            // During thread exit the copy may be gone already: read the
            // shared value. `try_with` did not run the closure, so `f`
            // is still here.
            Err(_) => f.expect("not taken")(&poison::read(&self.current)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        // See CLASS_CACHE_COPY in stringrep.rs.
        #[allow(clippy::missing_const_for_thread_local)]
        static LOCAL: LocalCopy<Vec<u32>> = const { RefCell::new(None) };
    }

    #[test]
    fn readers_see_each_update() {
        let p: &'static Published<Vec<u32>> = Box::leak(Box::default());
        assert_eq!(p.read(&LOCAL, |v| v.len()), 0);
        p.update(|v| v.push(7));
        assert_eq!(p.read(&LOCAL, |v| v.clone()), vec![7]);
        let other = std::thread::spawn(move || {
            p.update(|v| v.push(8));
            p.read(&LOCAL, |v| v.clone())
        })
        .join()
        .unwrap();
        assert_eq!(other, vec![7, 8]);
        assert_eq!(p.read(&LOCAL, |v| v.clone()), vec![7, 8]);
    }

    /// An update that panics poisons the lock and installs nothing: the
    /// last snapshot stays, and later reads and updates use it.
    #[test]
    fn a_panicking_update_leaves_the_last_snapshot() {
        let p: &'static Published<Vec<u32>> = Box::leak(Box::default());
        p.update(|v| v.push(7));
        let panicked = std::thread::spawn(move || {
            p.update(|v| {
                v.push(8);
                panic!("in update");
            })
        })
        .join();
        assert!(panicked.is_err());
        assert!(p.current.is_poisoned());
        assert_eq!(p.read(&LOCAL, |v| v.clone()), vec![7]);
        p.update(|v| v.push(9));
        assert_eq!(p.read(&LOCAL, |v| v.clone()), vec![7, 9]);
    }
}

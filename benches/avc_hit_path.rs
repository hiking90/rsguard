// Copyright 2026 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Throughput of `check_access`'s cache-hit path as the number of
//! threads calling it grows.
//!
//! Every call on that path takes process-wide locks (the SID table, the
//! class cache, the AVC cache) and bumps shared counters, so threads
//! can wait on each other. This runs the path through
//! `rsguard::__bench::AvcHitPath`, which is the AVC without the kernel
//! status page, so it needs no SELinux on the host.
//!
//! Run with:
//!   cargo bench --bench avc_hit_path [-- <ms per run> <runs>]
//!
//! For each mode, key spread and thread count it prints the median
//! total calls per second over the runs, the range, and the CPU other
//! processes used during the runs. A run during which other processes
//! used more than half a CPU on average is repeated (up to 3 times),
//! then reported with a `*`.

use std::fs;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use rsguard::__bench::{seed_class, AvcHitPath};
use rsguard::{SecurityClass, SecurityContext, SecurityId};

const THREADS: &[usize] = &[1, 2, 4, 8, 16];
const FILE_PERMS: &[&str] = &["ioctl", "read", "write", "create", "getattr", "setattr"];
const TARGET: &str = "system_u:object_r:etc_t:s0";
const MAX_RETRIES: usize = 3;

#[derive(Clone, Copy)]
enum Mode {
    /// Both SIDs, class and permission names, cache lookup.
    Check,
    /// `context_to_sid` for source and target only.
    Sids,
    /// `SecurityClass::from_name` and `perm_from_name` only.
    Names,
    /// The cache lookup only, with SIDs resolved up front.
    Lookup,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Check => "check",
            Mode::Sids => "sids",
            Mode::Names => "names",
            Mode::Lookup => "lookup",
        }
    }
}

struct Fixture {
    path: AvcHitPath,
    sources: Vec<(SecurityContext, SecurityId)>,
    target: (SecurityContext, SecurityId),
    class: SecurityClass,
    read: u32,
}

impl Fixture {
    fn new(sources: usize) -> Self {
        let class = SecurityClass::new(6);
        seed_class("file", class, FILE_PERMS);
        let path = AvcHitPath::new();
        let tcon = AvcHitPath::context(TARGET);
        let tsid = path.sid(&tcon).unwrap();
        let read = class.perm_from_name("read").unwrap();
        let sources = (0..sources)
            .map(|i| {
                let scon = AvcHitPath::context(&format!("user_u:user_r:user_t:s0:c{i}"));
                let ssid = path.sid(&scon).unwrap();
                path.seed(&ssid, &tsid, class, read).unwrap();
                (scon, ssid)
            })
            .collect();
        Fixture {
            path,
            sources,
            target: (tcon, tsid),
            class,
            read,
        }
    }

    fn call(&self, mode: Mode, source: usize) {
        let (scon, ssid) = &self.sources[source];
        let (tcon, tsid) = &self.target;
        match mode {
            Mode::Check => {
                let r = self.path.check(scon, tcon, "file", "read").unwrap();
                assert_eq!(r, Some(true));
            }
            Mode::Sids => {
                black_box(self.path.sid(scon).unwrap());
                black_box(self.path.sid(tcon).unwrap());
            }
            Mode::Names => {
                let class = SecurityClass::from_name("file").unwrap();
                black_box(class.perm_from_name("read").unwrap());
            }
            Mode::Lookup => {
                let r = self.path.lookup(ssid, tsid, self.class, self.read);
                assert_eq!(r, Some(true));
            }
        }
    }
}

/// Busy jiffies of the whole machine and of this process.
fn jiffies() -> (u64, u64) {
    let stat = fs::read_to_string("/proc/stat").unwrap();
    let cpu: Vec<u64> = stat
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .skip(1)
        .map(|f| f.parse().unwrap())
        .collect();
    // user nice system idle iowait irq softirq steal ...
    let busy = cpu[0] + cpu[1] + cpu[2] + cpu[5] + cpu[6] + cpu[7];
    let me = fs::read_to_string("/proc/self/stat").unwrap();
    // Fields after the parenthesised command name; utime and stime are
    // fields 14 and 15 of the whole line.
    let rest = &me[me.rfind(')').unwrap() + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let own = f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap();
    (busy, own)
}

/// One timed run: total calls per second, and the CPUs other processes
/// used on average during it.
fn run(fx: &Arc<Fixture>, mode: Mode, distinct: bool, threads: usize, dur: Duration) -> (f64, f64) {
    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(threads + 1));
    let workers: Vec<_> = (0..threads)
        .map(|t| {
            let fx = Arc::clone(fx);
            let stop = Arc::clone(&stop);
            let barrier = Arc::clone(&barrier);
            let source = if distinct { t } else { 0 };
            thread::spawn(move || {
                barrier.wait();
                let mut n = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    for _ in 0..64 {
                        fx.call(mode, source);
                    }
                    n += 64;
                }
                n
            })
        })
        .collect();
    barrier.wait();
    let (busy0, own0) = jiffies();
    let start = Instant::now();
    thread::sleep(dur);
    stop.store(true, Ordering::Relaxed);
    let total: u64 = workers.into_iter().map(|w| w.join().unwrap()).sum();
    let elapsed = start.elapsed().as_secs_f64();
    let (busy1, own1) = jiffies();
    let hz = rustix::param::clock_ticks_per_second() as f64;
    let others = (busy1 - busy0).saturating_sub(own1 - own0) as f64 / hz / elapsed;
    (total as f64 / elapsed, others)
}

fn main() {
    // `cargo bench` passes `--bench`; take the numbers that follow `--`.
    let nums: Vec<u64> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let dur = Duration::from_millis(nums.first().copied().unwrap_or(1000));
    let runs = nums.get(1).copied().unwrap_or(5) as usize;

    let fx = Arc::new(Fixture::new(*THREADS.last().unwrap()));
    println!(
        "{} ms per run, {runs} runs, {} CPUs",
        dur.as_millis(),
        thread::available_parallelism().unwrap()
    );
    println!("mode    keys      threads  median calls/s   min..max calls/s          others(max)");
    for mode in [Mode::Check, Mode::Sids, Mode::Names, Mode::Lookup] {
        for distinct in [false, true] {
            for &threads in THREADS {
                let mut rates = Vec::new();
                let mut worst_others = 0f64;
                let mut noisy = false;
                for _ in 0..runs {
                    let mut tries = 0;
                    let (rate, others) = loop {
                        let (rate, others) = run(&fx, mode, distinct, threads, dur);
                        tries += 1;
                        if others <= 0.5 || tries > MAX_RETRIES {
                            break (rate, others);
                        }
                    };
                    noisy |= others > 0.5;
                    worst_others = worst_others.max(others);
                    rates.push(rate);
                }
                rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
                println!(
                    "{:<7} {:<9} {:>7}  {:>15.0}  {:>12.0}..{:<12.0}  {:.2}{}",
                    mode.name(),
                    if distinct { "distinct" } else { "same" },
                    threads,
                    rates[rates.len() / 2],
                    rates[0],
                    rates[rates.len() - 1],
                    worst_others,
                    if noisy { " *" } else { "" },
                );
            }
        }
    }
}

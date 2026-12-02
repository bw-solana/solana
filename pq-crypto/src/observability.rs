//! Bounded process-lifetime signature work counters; never used for verification decisions.
//!
//! CPU uses the calling thread clock, wall uses Instant. Histograms are disjoint
//! log2 microsecond buckets: 0 <1us, i in [2^(i-1),2^i)us, 31 includes overflow.
//! Snapshots use relaxed independent loads, so an active snapshot is approximate;
//! final quiescent snapshots are exact. Counts include failed algorithm calls.
use {
    serde::Serialize,
    std::{
        marker::PhantomData,
        rc::Rc,
        sync::atomic::{AtomicU64, Ordering},
        time::Instant,
    },
};

pub const OPERATIONS: [&str; 23] = [
    "falcon_transaction_sign",
    "falcon_transaction_verify",
    "falcon_network_handshake_sign",
    "falcon_network_handshake_verify",
    "falcon_gossip_sign",
    "falcon_gossip_verify",
    "falcon_repair_sign",
    "falcon_repair_verify",
    "falcon_validator_binding_sign",
    "falcon_validator_binding_verify",
    "falcon_leader_batch_sign",
    "falcon_leader_batch_verify",
    "falcon_checkpoint_sign",
    "falcon_checkpoint_verify",
    "falcon_consensus_root_sign",
    "falcon_consensus_root_verify",
    "falcon_consensus_material_sign",
    "falcon_consensus_material_verify",
    "ax_zero_sign",
    "ax_wots_sign",
    "ax_zero_verify",
    "ax_wots_verify",
    "ax_merkle_verify",
];
const BUCKETS: usize = 32;
static COUNTERS: [Counters; OPERATIONS.len()] = [const { Counters::new() }; OPERATIONS.len()];
static CACHE_HITS: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
static CACHE_MISSES: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];

struct Counters {
    count: AtomicU64,
    failures: AtomicU64,
    cpu_samples: AtomicU64,
    wall_ns: AtomicU64,
    cpu_ns: AtomicU64,
    max_wall_ns: AtomicU64,
    max_cpu_ns: AtomicU64,
    wall_hist: [AtomicU64; BUCKETS],
    cpu_hist: [AtomicU64; BUCKETS],
}
impl Counters {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            cpu_samples: AtomicU64::new(0),
            wall_ns: AtomicU64::new(0),
            cpu_ns: AtomicU64::new(0),
            max_wall_ns: AtomicU64::new(0),
            max_cpu_ns: AtomicU64::new(0),
            wall_hist: [const { AtomicU64::new(0) }; BUCKETS],
            cpu_hist: [const { AtomicU64::new(0) }; BUCKETS],
        }
    }
    fn record(&self, wall: u64, cpu: Option<u64>, success: bool) {
        self.wall_ns.fetch_add(wall, Ordering::Relaxed);
        self.max_wall_ns.fetch_max(wall, Ordering::Relaxed);
        self.wall_hist[bucket(wall)].fetch_add(1, Ordering::Relaxed);
        if let Some(cpu) = cpu {
            self.cpu_ns.fetch_add(cpu, Ordering::Relaxed);
            self.max_cpu_ns.fetch_max(cpu, Ordering::Relaxed);
            self.cpu_hist[bucket(cpu)].fetch_add(1, Ordering::Relaxed);
            self.cpu_samples.fetch_add(1, Ordering::Relaxed);
        }
        self.failures
            .fetch_add(u64::from(!success), Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }
    fn snapshot(&self, operation: &'static str) -> SignatureWork {
        let load = |x: &AtomicU64| x.load(Ordering::Relaxed);
        SignatureWork {
            operation,
            count: load(&self.count),
            failures: load(&self.failures),
            cpu_samples: load(&self.cpu_samples),
            wall_ns: load(&self.wall_ns),
            cpu_ns: load(&self.cpu_ns),
            max_wall_ns: load(&self.max_wall_ns),
            max_cpu_ns: load(&self.max_cpu_ns),
            wall_hist: std::array::from_fn(|i| load(&self.wall_hist[i])),
            cpu_hist: std::array::from_fn(|i| load(&self.cpu_hist[i])),
        }
    }
}
fn bucket(ns: u64) -> usize {
    (u64::BITS - (ns / 1000).leading_zeros()).min(31) as usize
}

#[derive(Debug, Serialize)]
pub struct SignatureWork {
    pub operation: &'static str,
    pub count: u64,
    pub failures: u64,
    pub cpu_samples: u64,
    pub wall_ns: u64,
    pub cpu_ns: u64,
    pub max_wall_ns: u64,
    pub max_cpu_ns: u64,
    pub wall_hist: [u64; BUCKETS],
    pub cpu_hist: [u64; BUCKETS],
}
#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub schema: &'static str,
    pub scope: &'static str,
    pub histogram: &'static str,
    pub operations: Vec<SignatureWork>,
    pub falcon_math_cache_hits_by_domain: [u64; 9],
    pub falcon_math_cache_misses_by_domain: [u64; 9],
}
pub fn snapshot() -> Snapshot {
    Snapshot {
        schema: "pq-signature-work-v1",
        scope: "process_lifetime_cumulative_relaxed_snapshot",
        histogram: "disjoint_us_log2_bucket0_lt1_bucket31_ge2pow30",
        operations: OPERATIONS
            .iter()
            .enumerate()
            .map(|(i, &name)| COUNTERS[i].snapshot(name))
            .collect(),
        falcon_math_cache_hits_by_domain: std::array::from_fn(|i| {
            CACHE_HITS[i].load(Ordering::Relaxed)
        }),
        falcon_math_cache_misses_by_domain: std::array::from_fn(|i| {
            CACHE_MISSES[i].load(Ordering::Relaxed)
        }),
    }
}
pub(crate) fn cache_lookup(domain: usize, hit: bool) {
    let counters = if hit { &CACHE_HITS } else { &CACHE_MISSES };
    counters[domain].fetch_add(1, Ordering::Relaxed);
}

// !Send prevents accidentally subtracting clocks from different threads.
pub(crate) struct Timer {
    operation: usize,
    wall: Instant,
    cpu: Option<u64>,
    _same_thread: PhantomData<Rc<()>>,
}
impl Timer {
    pub(crate) fn start(operation: usize) -> Self {
        Self {
            operation,
            wall: Instant::now(),
            cpu: thread_cpu_ns(),
            _same_thread: PhantomData,
        }
    }
    pub(crate) fn finish(self, success: bool) {
        let cpu = thread_cpu_ns()
            .zip(self.cpu)
            .and_then(|(end, start)| end.checked_sub(start));
        let wall = u64::try_from(self.wall.elapsed().as_nanos()).unwrap_or(u64::MAX);
        COUNTERS[self.operation].record(wall, cpu, success);
    }
}
#[cfg(unix)]
fn thread_cpu_ns() -> Option<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: time points to a writable timespec and the thread clock has no external ownership.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) } != 0 {
        return None;
    }
    u64::try_from(time.tv_sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(time.tv_nsec).ok()?)
}
#[cfg(not(unix))]
fn thread_cpu_ns() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signature_work_bucket_boundaries_and_missing_cpu() {
        assert_eq!(
            [0, 999, 1000, 1999, 2000, u64::MAX].map(bucket),
            [0, 0, 1, 1, 2, 31]
        );
        let counters = Counters::new();
        counters.record(2000, Some(1000), true);
        counters.record(9000, None, false);
        let s = counters.snapshot("fixture");
        assert_eq!((s.count, s.failures, s.cpu_samples), (2, 1, 1));
        assert_eq!(
            (s.wall_ns, s.cpu_ns, s.max_wall_ns, s.max_cpu_ns),
            (11000, 1000, 9000, 1000)
        );
        assert_eq!(s.wall_hist.iter().sum::<u64>(), 2);
        assert_eq!(s.cpu_hist.iter().sum::<u64>(), 1);
    }
    #[test]
    fn signature_work_concurrent_aggregation_keeps_every_sample() {
        let counters = std::sync::Arc::new(Counters::new());
        let threads = (0..8)
            .map(|_| {
                let c = counters.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        c.record(5000, Some(3000), true);
                    }
                })
            })
            .collect::<Vec<_>>();
        for thread in threads {
            thread.join().unwrap();
        }
        let s = counters.snapshot("fixture");
        assert_eq!(
            (s.count, s.cpu_samples, s.wall_ns, s.cpu_ns),
            (8000, 8000, 40_000_000, 24_000_000)
        );
        assert_eq!(s.wall_hist.iter().sum::<u64>(), s.count);
        assert_eq!(s.cpu_hist.iter().sum::<u64>(), s.cpu_samples);
    }
    #[test]
    #[cfg(unix)]
    fn signature_work_actual_thread_clock_is_monotonic() {
        let before = thread_cpu_ns().unwrap();
        let mut value = 0u64;
        for i in 0..10000u64 {
            value = std::hint::black_box(value.wrapping_add(i));
        }
        std::hint::black_box(value);
        assert!(thread_cpu_ns().unwrap() >= before);
    }
}

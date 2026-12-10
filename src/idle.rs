use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::Duration;

pub const DEFAULT_IDLE_MAX_LOAD_PERCENT: u8 = 80;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const PARKED_POLL: Duration = Duration::from_millis(200);
const LOAD_SMOOTHING: f64 = 0.5;
const FULL_SPEED: u32 = 1000;
const WORKER_NICE: i32 = 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub busy: u64,
    pub total: u64,
}

pub fn parse_proc_stat(text: &str) -> Option<CpuTimes> {
    let line = text.lines().next()?;
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let v: Vec<u64> = fields.map(|f| f.parse().unwrap_or(0)).collect();
    if v.len() < 4 {
        return None;
    }
    let get = |i: usize| v.get(i).copied().unwrap_or(0);
    let (user, nice, system, idle, iowait, irq, softirq, steal) = (
        get(0),
        get(1),
        get(2),
        get(3),
        get(4),
        get(5),
        get(6),
        get(7),
    );
    Some(CpuTimes {
        busy: user + system + irq + softirq,
        total: user + nice + system + idle + iowait + irq + softirq + steal,
    })
}

pub fn foreign_load(prev: CpuTimes, cur: CpuTimes) -> Option<f64> {
    let total = cur.total.checked_sub(prev.total)?;
    if total == 0 {
        return None;
    }
    let busy = cur.busy.saturating_sub(prev.busy);
    Some(busy as f64 / total as f64)
}

#[cfg(target_os = "linux")]
fn read_cpu_times() -> Option<CpuTimes> {
    parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?)
}

#[cfg(not(target_os = "linux"))]
fn read_cpu_times() -> Option<CpuTimes> {
    None
}

pub fn idle_detection_supported() -> bool {
    read_cpu_times().is_some()
}

pub fn speed_permille(load: f64, zero_at_load: f64) -> u32 {
    if zero_at_load <= 0.0 || load >= zero_at_load {
        return 0;
    }
    let frac = 1.0 - load.max(0.0) / zero_at_load;
    (frac * f64::from(FULL_SPEED)).round() as u32
}

pub fn workers_allowed(total: usize, permille: u32) -> usize {
    let n = (total as u64 * u64::from(permille.min(FULL_SPEED)) + 500) / u64::from(FULL_SPEED);
    n as usize
}

pub struct IdleGate {
    speed_permille: AtomicU32,
    zero_at_load_percent: u8,
}

impl IdleGate {
    pub fn start(zero_at_load_percent: u8) -> Arc<Self> {
        let gate = Arc::new(Self {
            speed_permille: AtomicU32::new(FULL_SPEED),
            zero_at_load_percent: zero_at_load_percent.clamp(1, 100),
        });
        let weak = Arc::downgrade(&gate);
        thread::spawn(move || sample_loop(weak));
        gate
    }

    pub fn zero_at_load_percent(&self) -> u8 {
        self.zero_at_load_percent
    }

    pub fn speed_permille(&self) -> u32 {
        self.speed_permille.load(Ordering::Relaxed)
    }

    pub fn worker_allowed(&self, idx: usize, total: usize) -> bool {
        idx < workers_allowed(total, self.speed_permille())
    }

    pub fn wait_until_allowed(&self, idx: usize, total: usize, cancel: &AtomicBool) {
        while !self.worker_allowed(idx, total) && !cancel.load(Ordering::Acquire) {
            thread::sleep(PARKED_POLL);
        }
    }

    pub fn lower_current_thread_priority(&self) {
        lower_thread_priority();
    }

    #[cfg(test)]
    pub(crate) fn manual(speed_permille: u32) -> Arc<Self> {
        Arc::new(Self {
            speed_permille: AtomicU32::new(speed_permille),
            zero_at_load_percent: DEFAULT_IDLE_MAX_LOAD_PERCENT,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_speed_permille(&self, speed_permille: u32) {
        self.speed_permille.store(speed_permille, Ordering::Relaxed);
    }
}

fn sample_loop(gate: Weak<IdleGate>) {
    let mut prev = read_cpu_times();
    let mut smoothed: Option<f64> = None;
    let mut last_logged_workers_pct = u32::MAX;
    loop {
        thread::sleep(SAMPLE_INTERVAL);
        let Some(gate) = gate.upgrade() else { return };
        let cur = read_cpu_times();
        if let (Some(p), Some(c)) = (prev, cur) {
            if let Some(raw) = foreign_load(p, c) {
                let load = match smoothed {
                    Some(s) => s + (raw - s) * LOAD_SMOOTHING,
                    None => raw,
                };
                smoothed = Some(load);
                let limit = f64::from(gate.zero_at_load_percent) / 100.0;
                let speed = speed_permille(load, limit);
                gate.speed_permille.store(speed, Ordering::Relaxed);
                let pct = speed / 100 * 10;
                if pct != last_logged_workers_pct {
                    last_logged_workers_pct = pct;
                    eprintln!(
                        "[idle] other CPU load {:.0}% (zero threads at {}%): mining at {}% of threads",
                        load * 100.0,
                        gate.zero_at_load_percent,
                        speed / 10
                    );
                }
            }
        }
        prev = cur;
    }
}

#[cfg(target_os = "linux")]
fn lower_thread_priority() {
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, WORKER_NICE);
    }
}

#[cfg(not(target_os = "linux"))]
fn lower_thread_priority() {
    let _ = WORKER_NICE;
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "cpu  100 50 100 700 40 5 5 0 0 0\ncpu0 1 1 1 1 1 1 1 0 0 0\n";

    #[test]
    fn parses_proc_stat_and_excludes_nice_from_busy() {
        let t = parse_proc_stat(SAMPLE).unwrap();
        assert_eq!(t.busy, 100 + 100 + 5 + 5);
        assert_eq!(t.total, 100 + 50 + 100 + 700 + 40 + 5 + 5);
    }

    #[test]
    fn rejects_non_cpu_line() {
        assert!(parse_proc_stat("intr 1 2 3").is_none());
        assert!(parse_proc_stat("").is_none());
    }

    #[test]
    fn niced_work_is_not_foreign_load() {
        let a = CpuTimes {
            busy: 100,
            total: 1000,
        };
        let b = CpuTimes {
            busy: 100,
            total: 1400,
        };
        assert_eq!(foreign_load(a, b), Some(0.0));
    }

    #[test]
    fn foreign_load_fraction() {
        let a = CpuTimes { busy: 0, total: 0 };
        let b = CpuTimes {
            busy: 300,
            total: 1000,
        };
        assert_eq!(foreign_load(a, b), Some(0.3));
        assert_eq!(foreign_load(b, b), None);
    }

    #[test]
    fn speed_scales_linearly_to_zero_at_limit() {
        assert_eq!(speed_permille(0.0, 0.8), 1000);
        assert_eq!(speed_permille(0.4, 0.8), 500);
        assert_eq!(speed_permille(0.79, 0.8), 12);
        assert_eq!(speed_permille(0.8, 0.8), 0);
        assert_eq!(speed_permille(0.95, 0.8), 0);
    }

    #[test]
    fn worker_count_scales_with_speed() {
        assert_eq!(workers_allowed(48, 1000), 48);
        assert_eq!(workers_allowed(48, 500), 24);
        assert_eq!(workers_allowed(48, 0), 0);
        assert_eq!(workers_allowed(1, 400), 0);
        assert_eq!(workers_allowed(1, 600), 1);
    }

    #[test]
    fn highest_indices_park_first() {
        let gate = IdleGate::manual(500);
        let running: Vec<bool> = (0..4).map(|i| gate.worker_allowed(i, 4)).collect();
        assert_eq!(running, vec![true, true, false, false]);
    }
}

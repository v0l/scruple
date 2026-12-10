use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::Duration;

pub const DEFAULT_IDLE_MAX_LOAD_PERCENT: u8 = 25;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const PAUSED_POLL: Duration = Duration::from_millis(200);
const RESUME_AFTER_QUIET_SAMPLES: u32 = 3;
const RESUME_HYSTERESIS: f64 = 0.8;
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

#[derive(Debug, Clone)]
pub struct IdlePolicy {
    max_load: f64,
    paused: bool,
    quiet_samples: u32,
}

impl IdlePolicy {
    pub fn new(max_load_percent: u8) -> Self {
        Self {
            max_load: f64::from(max_load_percent.clamp(1, 100)) / 100.0,
            paused: false,
            quiet_samples: 0,
        }
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    pub fn update(&mut self, load: f64) -> bool {
        if load > self.max_load {
            self.paused = true;
            self.quiet_samples = 0;
        } else if self.paused {
            if load <= self.max_load * RESUME_HYSTERESIS {
                self.quiet_samples += 1;
                if self.quiet_samples >= RESUME_AFTER_QUIET_SAMPLES {
                    self.paused = false;
                    self.quiet_samples = 0;
                }
            } else {
                self.quiet_samples = 0;
            }
        }
        self.paused
    }
}

pub struct IdleGate {
    paused: AtomicBool,
    max_load_percent: u8,
}

impl IdleGate {
    pub fn start(max_load_percent: u8) -> Arc<Self> {
        let gate = Arc::new(Self {
            paused: AtomicBool::new(false),
            max_load_percent: max_load_percent.clamp(1, 100),
        });
        let weak = Arc::downgrade(&gate);
        thread::spawn(move || sample_loop(weak, max_load_percent));
        gate
    }

    pub fn max_load_percent(&self) -> u8 {
        self.max_load_percent
    }

    #[cfg(test)]
    pub(crate) fn manual(paused: bool) -> Arc<Self> {
        Arc::new(Self {
            paused: AtomicBool::new(paused),
            max_load_percent: 25,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn wait_while_paused(&self, cancel: &AtomicBool) {
        while self.is_paused() && !cancel.load(Ordering::Acquire) {
            thread::sleep(PAUSED_POLL);
        }
    }

    pub fn lower_current_thread_priority(&self) {
        lower_thread_priority();
    }
}

fn sample_loop(gate: Weak<IdleGate>, max_load_percent: u8) {
    let mut policy = IdlePolicy::new(max_load_percent);
    let mut prev = read_cpu_times();
    loop {
        thread::sleep(SAMPLE_INTERVAL);
        let Some(gate) = gate.upgrade() else { return };
        let cur = read_cpu_times();
        if let (Some(p), Some(c)) = (prev, cur) {
            if let Some(load) = foreign_load(p, c) {
                let was_paused = policy.paused();
                let now_paused = policy.update(load);
                gate.paused.store(now_paused, Ordering::Relaxed);
                if was_paused != now_paused {
                    eprintln!(
                        "[idle] other CPU load {:.0}% (limit {}%): mining {}",
                        load * 100.0,
                        max_load_percent,
                        if now_paused { "paused" } else { "resumed" }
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
    fn pauses_at_once_and_resumes_after_quiet_samples() {
        let mut p = IdlePolicy::new(25);
        assert!(!p.update(0.10));
        assert!(p.update(0.60));
        assert!(p.update(0.10));
        assert!(p.update(0.10));
        assert!(!p.update(0.10));
    }

    #[test]
    fn hysteresis_band_keeps_paused() {
        let mut p = IdlePolicy::new(25);
        assert!(p.update(0.30));
        for _ in 0..10 {
            assert!(p.update(0.23));
        }
    }

    #[test]
    fn loud_sample_resets_quiet_count() {
        let mut p = IdlePolicy::new(25);
        p.update(0.9);
        p.update(0.0);
        p.update(0.0);
        assert!(p.update(0.5));
        assert!(p.update(0.0));
        assert!(p.update(0.0));
        assert!(!p.update(0.0));
    }
}

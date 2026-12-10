use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_IDLE_MAX_LOAD_PERCENT: u8 = 80;
pub const DEFAULT_IDLE_MAX_PSI_PERCENT: u8 = 50;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const PARKED_POLL: Duration = Duration::from_millis(200);
const FULL_SPEED: u32 = 1000;
const WORKER_NICE: i32 = 19;
const CGROUP_REFRESH_SAMPLES: u32 = 30;
const LOAD_TAU_SECS: f64 = 2.0;
const THROTTLE_TAU_SECS: f64 = 4.0;
const THROTTLE_ZERO_AT_TIME_FRACTION: f64 = 0.5;
const TEMP_FLOOR_C: f64 = 30.0;
const TEMP_TAU_SECS: f64 = 4.0;
const SPEED_TAU_SECS: f64 = 3.0;
pub const DEFAULT_TJMAX_C: u8 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleConfig {
    pub max_load_percent: u8,
    pub max_psi_percent: u8,
    pub max_temp_c: Option<u8>,
}

impl Default for IdleConfig {
    fn default() -> Self {
        Self {
            max_load_percent: DEFAULT_IDLE_MAX_LOAD_PERCENT,
            max_psi_percent: DEFAULT_IDLE_MAX_PSI_PERCENT,
            max_temp_c: None,
        }
    }
}

impl IdleConfig {
    pub fn with_max_load(mut self, percent: Option<u8>) -> Self {
        if let Some(p) = percent {
            self.max_load_percent = p.clamp(1, 100);
        }
        self
    }

    pub fn with_max_psi(mut self, percent: Option<u8>) -> Self {
        if let Some(p) = percent {
            self.max_psi_percent = p.clamp(1, 100);
        }
        self
    }

    pub fn with_max_temp(mut self, celsius: Option<u8>) -> Self {
        self.max_temp_c = celsius;
        self
    }
}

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

pub fn parse_pressure_some_total(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("some "))?;
    line.split_whitespace()
        .find_map(|f| f.strip_prefix("total="))?
        .parse()
        .ok()
}

pub fn own_cgroup_path(proc_self_cgroup: &str) -> Option<String> {
    proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.trim().to_string())
}

pub fn sibling_pressure_files(root: &Path, own: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut cur = root.to_path_buf();
    for comp in own.split('/').filter(|c| !c.is_empty()) {
        if let Ok(entries) = std::fs::read_dir(&cur) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy() == comp {
                    continue;
                }
                let file = entry.path().join("cpu.pressure");
                if file.is_file() {
                    files.push(file);
                }
            }
        }
        cur = cur.join(comp);
    }
    files.sort();
    files
}

pub fn pressure_fraction(value: f64, zero_at: f64) -> f64 {
    if zero_at <= 0.0 {
        return 1.0;
    }
    (value / zero_at).clamp(0.0, 1.0)
}

pub fn temp_fraction(temp_c: f64, tjmax_c: f64) -> f64 {
    let span = tjmax_c - TEMP_FLOOR_C;
    if span <= 0.0 {
        return 1.0;
    }
    let headroom = (tjmax_c - temp_c).clamp(0.0, span);
    1.0 - (1.0 + headroom).ln() / (1.0 + span).ln()
}

pub fn speed_from_fractions(fractions: &[f64]) -> u32 {
    let worst = fractions.iter().copied().fold(0.0_f64, f64::max);
    ((1.0 - worst.clamp(0.0, 1.0)) * f64::from(FULL_SPEED)).round() as u32
}

pub fn workers_allowed(total: usize, permille: u32) -> usize {
    let n = (total as u64 * u64::from(permille.min(FULL_SPEED)) + 500) / u64::from(FULL_SPEED);
    n as usize
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ThrottleSample {
    pub package_ms: u64,
    pub core_ms: u64,
    pub cpus: u64,
}

pub fn throttled_time_fraction(prev: ThrottleSample, cur: ThrottleSample, elapsed_ms: f64) -> f64 {
    if elapsed_ms <= 0.0 {
        return 0.0;
    }
    let package = cur.package_ms.saturating_sub(prev.package_ms) as f64 / elapsed_ms;
    let cpus = cur.cpus.max(1) as f64;
    let core = cur.core_ms.saturating_sub(prev.core_ms) as f64 / (elapsed_ms * cpus);
    package.max(core).clamp(0.0, 1.0)
}

pub fn throttle_fraction(smoothed_time_fraction: f64) -> f64 {
    (smoothed_time_fraction / THROTTLE_ZERO_AT_TIME_FRACTION).clamp(0.0, 1.0)
}

fn read_cpu_times() -> Option<CpuTimes> {
    parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?)
}

pub fn idle_detection_supported() -> bool {
    cfg!(target_os = "linux") && read_cpu_times().is_some()
}

#[cfg(target_os = "linux")]
fn read_throttle_sample() -> Option<ThrottleSample> {
    let mut s = ThrottleSample::default();
    let mut seen = false;
    for entry in std::fs::read_dir("/sys/devices/system/cpu").ok()?.flatten() {
        let dir = entry.path().join("thermal_throttle");
        let read = |name: &str| -> Option<u64> {
            std::fs::read_to_string(dir.join(name))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        if let Some(v) = read("package_throttle_total_time_ms") {
            s.package_ms = s.package_ms.max(v);
            seen = true;
        }
        if let Some(v) = read("core_throttle_total_time_ms") {
            s.core_ms += v;
            s.cpus += 1;
            seen = true;
        }
    }
    seen.then_some(s)
}

#[cfg(not(target_os = "linux"))]
fn read_throttle_sample() -> Option<ThrottleSample> {
    None
}

#[cfg(target_os = "linux")]
fn read_cpu_temp() -> Option<(f64, Option<f64>)> {
    read_cpu_temp_in(Path::new("/sys/class/hwmon"))
}

fn package_sensor_prefix(label: &str) -> bool {
    let l = label.trim();
    l.starts_with("Package id") || l == "Tctl" || l == "Tdie"
}

pub fn read_cpu_temp_in(hwmon_root: &Path) -> Option<(f64, Option<f64>)> {
    let read_c = |p: PathBuf| -> Option<f64> {
        Some(
            std::fs::read_to_string(p)
                .ok()?
                .trim()
                .parse::<f64>()
                .ok()?
                / 1000.0,
        )
    };
    let mut hottest: Option<(f64, Option<f64>)> = None;
    for entry in std::fs::read_dir(hwmon_root).ok()?.flatten() {
        let dir = entry.path();
        let name = std::fs::read_to_string(dir.join("name")).unwrap_or_default();
        if !matches!(name.trim(), "coretemp" | "k10temp" | "zenpower") {
            continue;
        }
        let mut chosen: Option<String> = None;
        for n in 1..=64 {
            let label =
                std::fs::read_to_string(dir.join(format!("temp{n}_label"))).unwrap_or_default();
            if package_sensor_prefix(&label) && dir.join(format!("temp{n}_input")).is_file() {
                chosen = Some(format!("temp{n}"));
                break;
            }
        }
        let base = chosen.unwrap_or_else(|| "temp1".to_string());
        let Some(t) = read_c(dir.join(format!("{base}_input"))) else {
            continue;
        };
        let crit = read_c(dir.join(format!("{base}_crit")));
        if hottest.map_or(true, |(h, _)| t > h) {
            hottest = Some((t, crit));
        }
    }
    hottest
}

#[cfg(not(target_os = "linux"))]
fn read_cpu_temp() -> Option<(f64, Option<f64>)> {
    None
}

pub struct IdleGate {
    speed_permille: AtomicU32,
    config: IdleConfig,
}

impl IdleGate {
    pub fn start(config: IdleConfig) -> Arc<Self> {
        let gate = Arc::new(Self {
            speed_permille: AtomicU32::new(FULL_SPEED),
            config,
        });
        let weak = Arc::downgrade(&gate);
        thread::spawn(move || sample_loop(weak));
        gate
    }

    pub fn config(&self) -> IdleConfig {
        self.config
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
            config: IdleConfig::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_speed_permille(&self, speed_permille: u32) {
        self.speed_permille.store(speed_permille, Ordering::Relaxed);
    }
}

struct Ema {
    value: Option<f64>,
    tau_secs: f64,
}

impl Ema {
    fn new(tau_secs: f64) -> Self {
        Self {
            value: None,
            tau_secs,
        }
    }

    fn push(&mut self, raw: f64, dt_secs: f64) -> f64 {
        let v = match self.value {
            Some(prev) => prev + (raw - prev) * ema_alpha(dt_secs, self.tau_secs),
            None => raw,
        };
        self.value = Some(v);
        v
    }
}

pub fn ema_alpha(dt_secs: f64, tau_secs: f64) -> f64 {
    if tau_secs <= 0.0 {
        return 1.0;
    }
    1.0 - (-dt_secs.max(0.0) / tau_secs).exp()
}

struct PsiSampler {
    paths: Vec<PathBuf>,
    prev: HashMap<PathBuf, u64>,
    samples_since_refresh: u32,
    ema: Ema,
}

impl PsiSampler {
    fn new() -> Self {
        Self {
            paths: Vec::new(),
            prev: HashMap::new(),
            samples_since_refresh: CGROUP_REFRESH_SAMPLES,
            ema: Ema::new(LOAD_TAU_SECS),
        }
    }

    fn refresh_paths(&mut self) {
        let root = Path::new("/sys/fs/cgroup");
        let own = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|t| own_cgroup_path(&t))
            .unwrap_or_default();
        let mut paths = sibling_pressure_files(root, &own);
        if paths.is_empty() {
            let rootfile = root.join("cpu.pressure");
            if rootfile.is_file() {
                paths.push(rootfile);
            }
        }
        self.paths = paths;
        self.samples_since_refresh = 0;
    }

    fn sample(&mut self, elapsed: Duration) -> Option<f64> {
        if self.samples_since_refresh >= CGROUP_REFRESH_SAMPLES {
            self.refresh_paths();
        }
        self.samples_since_refresh += 1;
        let elapsed_us = elapsed.as_micros() as f64;
        if elapsed_us <= 0.0 {
            return None;
        }
        let mut worst: Option<f64> = None;
        let mut next = HashMap::new();
        for path in &self.paths {
            let Some(total) = std::fs::read_to_string(path)
                .ok()
                .and_then(|t| parse_pressure_some_total(&t))
            else {
                continue;
            };
            if let Some(prev) = self.prev.get(path) {
                let pct = total.saturating_sub(*prev) as f64 / elapsed_us * 100.0;
                worst = Some(worst.map_or(pct, |w: f64| w.max(pct)));
            }
            next.insert(path.clone(), total);
        }
        self.prev = next;
        worst.map(|w| self.ema.push(w, elapsed.as_secs_f64()))
    }
}

fn sample_loop(gate: Weak<IdleGate>) {
    let mut prev_cpu = read_cpu_times();
    let mut load = Ema::new(LOAD_TAU_SECS);
    let mut temp_avg = Ema::new(TEMP_TAU_SECS);
    let mut tjmax_cache: Option<f64> = None;
    let mut psi = PsiSampler::new();
    let mut throttle_avg = Ema::new(THROTTLE_TAU_SECS);
    let mut speed_avg = Ema::new(SPEED_TAU_SECS);
    let mut prev_throttle = read_throttle_sample();
    let mut last_tick = Instant::now();
    let mut last_logged = u32::MAX;
    loop {
        thread::sleep(SAMPLE_INTERVAL);
        let Some(gate) = gate.upgrade() else { return };
        let cfg = gate.config;
        let elapsed = last_tick.elapsed();
        last_tick = Instant::now();

        let dt = elapsed.as_secs_f64();

        let cur_cpu = read_cpu_times();
        let load_pct = match (prev_cpu, cur_cpu) {
            (Some(p), Some(c)) => foreign_load(p, c).map(|l| load.push(l, dt) * 100.0),
            _ => None,
        };
        prev_cpu = cur_cpu;
        let load_frac = load_pct
            .map(|v| pressure_fraction(v, f64::from(cfg.max_load_percent)))
            .unwrap_or(0.0);

        let psi_pct = psi.sample(elapsed);
        let psi_frac = psi_pct
            .map(|v| pressure_fraction(v, f64::from(cfg.max_psi_percent)))
            .unwrap_or(0.0);

        let cur_throttle = read_throttle_sample();
        let throttle_time = match (prev_throttle, cur_throttle) {
            (Some(p), Some(c)) => throttle_avg.push(throttled_time_fraction(p, c, dt * 1000.0), dt),
            _ => 0.0,
        };
        prev_throttle = cur_throttle;
        let governor_frac = throttle_fraction(throttle_time);
        let temp = read_cpu_temp().map(|(t, crit)| {
            if tjmax_cache.is_none() {
                tjmax_cache = crit;
            }
            temp_avg.push(t, dt)
        });
        let tjmax = cfg
            .max_temp_c
            .map(f64::from)
            .or(tjmax_cache)
            .unwrap_or(f64::from(DEFAULT_TJMAX_C));
        let temp_frac = temp.map_or(0.0, |t| temp_fraction(t, tjmax));
        let thermal_frac = governor_frac.max(temp_frac);

        let target = speed_from_fractions(&[load_frac, psi_frac, thermal_frac]);
        let speed = speed_avg.push(f64::from(target), dt).round() as u32;
        gate.speed_permille.store(speed, Ordering::Relaxed);

        let bucket = speed / 100;
        if bucket != last_logged {
            last_logged = bucket;
            eprintln!(
                "[idle] load {:.0}%/{}% psi {}/{}% thermal {:.0}%{} -> mining at {}% of threads",
                load_pct.unwrap_or(0.0),
                cfg.max_load_percent,
                psi_pct.map_or("n/a".to_string(), |v| format!("{v:.0}")),
                cfg.max_psi_percent,
                thermal_frac * 100.0,
                temp.map_or(String::new(), |t| format!(" ({t:.0}C of {tjmax:.0}C)")),
                speed / 10
            );
        }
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
    fn speed_is_one_minus_worst_signal() {
        assert_eq!(speed_from_fractions(&[0.0, 0.0, 0.0]), 1000);
        assert_eq!(speed_from_fractions(&[0.5, 0.0, 0.0]), 500);
        assert_eq!(speed_from_fractions(&[0.1, 0.8, 0.3]), 200);
        assert_eq!(speed_from_fractions(&[0.0, 0.0, 1.0]), 0);
        assert_eq!(speed_from_fractions(&[2.0]), 0);
        assert_eq!(speed_from_fractions(&[]), 1000);
    }

    #[test]
    fn load_fraction_reaches_one_at_limit() {
        assert_eq!(pressure_fraction(0.0, 80.0), 0.0);
        assert_eq!(pressure_fraction(40.0, 80.0), 0.5);
        assert_eq!(pressure_fraction(80.0, 80.0), 1.0);
        assert_eq!(pressure_fraction(95.0, 80.0), 1.0);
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

    #[test]
    fn parses_pressure_some_total_not_full() {
        let text = "some avg10=16.25 avg60=13.89 avg300=12.38 total=7040946433\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=5\n";
        assert_eq!(parse_pressure_some_total(text), Some(7040946433));
        assert_eq!(parse_pressure_some_total("full total=5"), None);
        assert_eq!(parse_pressure_some_total(""), None);
    }

    #[test]
    fn parses_cgroup_v2_path() {
        assert_eq!(
            own_cgroup_path("0::/system.slice/scruple-miner.service\n"),
            Some("/system.slice/scruple-miner.service".into())
        );
        assert_eq!(own_cgroup_path("12:cpu:/foo\n"), None);
    }

    #[test]
    fn sibling_walk_excludes_own_cgroup_at_every_level() {
        let root = std::env::temp_dir().join(format!("scruple-idle-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in [
            "user.slice",
            "system.slice/scruple-miner.service",
            "system.slice/sshd.service",
            "machine.slice",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            std::fs::write(root.join(d).join("cpu.pressure"), "some total=1\n").unwrap();
        }
        std::fs::write(root.join("system.slice/cpu.pressure"), "some total=1\n").unwrap();
        let found = sibling_pressure_files(&root, "/system.slice/scruple-miner.service");
        let rel: Vec<String> = found
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            rel,
            vec![
                "machine.slice/cpu.pressure",
                "system.slice/sshd.service/cpu.pressure",
                "user.slice/cpu.pressure",
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn brief_throttle_blips_barely_move_the_throttle_signal() {
        let prev = ThrottleSample {
            package_ms: 1000,
            core_ms: 5000,
            cpus: 32,
        };
        let blip = ThrottleSample {
            package_ms: 1000 + 227,
            core_ms: 5000 + 14,
            cpus: 32,
        };
        let f = throttled_time_fraction(prev, blip, 1000.0);
        assert!((f - 0.227).abs() < 1e-9);
        let mut avg = Ema::new(THROTTLE_TAU_SECS);
        avg.push(0.0, 1.0);
        let smoothed = avg.push(f, 1.0);
        assert!(throttle_fraction(smoothed) < 0.25);
    }

    #[test]
    fn sustained_throttling_drives_the_throttle_signal_to_one() {
        let prev = ThrottleSample {
            package_ms: 0,
            core_ms: 0,
            cpus: 8,
        };
        let cur = ThrottleSample {
            package_ms: 600,
            core_ms: 0,
            cpus: 8,
        };
        let f = throttled_time_fraction(prev, cur, 1000.0);
        assert_eq!(throttle_fraction(f), 1.0);
        assert_eq!(throttle_fraction(0.0), 0.0);
        let none = throttled_time_fraction(cur, cur, 1000.0);
        assert_eq!(none, 0.0);
        assert_eq!(throttled_time_fraction(prev, cur, 0.0), 0.0);
    }

    #[test]
    fn ema_alpha_depends_on_elapsed_time_and_tau() {
        assert_eq!(ema_alpha(1.0, 0.0), 1.0);
        assert_eq!(ema_alpha(0.0, 2.0), 0.0);
        let a1 = ema_alpha(1.0, 2.0);
        assert!((a1 - (1.0 - (-0.5f64).exp())).abs() < 1e-12);
        let two_half = 1.0 - (1.0 - ema_alpha(0.5, 2.0)).powi(2);
        assert!((two_half - a1).abs() < 1e-12);
    }

    #[test]
    fn ema_converges_smoothly_without_overshoot() {
        let mut e = Ema::new(3.0);
        assert_eq!(e.push(1000.0, 1.0), 1000.0);
        let mut prev = 1000.0;
        for _ in 0..30 {
            let v = e.push(0.0, 1.0);
            assert!(v < prev && v >= 0.0);
            prev = v;
        }
        assert!(prev < 1.0);
    }

    #[test]
    fn ema_step_response_hits_63_percent_after_one_tau() {
        let mut e = Ema::new(4.0);
        e.push(0.0, 1.0);
        let mut v = 0.0;
        for _ in 0..4 {
            v = e.push(1.0, 1.0);
        }
        assert!((v - (1.0 - (-1.0f64).exp())).abs() < 1e-9);
    }

    #[test]
    fn temp_fraction_is_log_scaled_to_tjmax() {
        assert!((temp_fraction(100.0, 100.0) - 1.0).abs() < 1e-9);
        assert!(temp_fraction(30.0, 100.0).abs() < 1e-9);
        assert!(temp_fraction(20.0, 100.0).abs() < 1e-9);
        assert!(temp_fraction(120.0, 100.0) >= 1.0 - 1e-9);
        let t60 = temp_fraction(60.0, 100.0);
        let t80 = temp_fraction(80.0, 100.0);
        let t95 = temp_fraction(95.0, 100.0);
        assert!(t60 < 0.2, "{t60}");
        assert!(t80 > 0.25 && t80 < 0.35, "{t80}");
        assert!(t95 > 0.55, "{t95}");
        assert!(t60 < t80 && t80 < t95);
        assert!(t95 - t80 > t80 - t60 - 0.05);
    }

    #[test]
    fn temp_reader_prefers_package_sensor_over_core_and_returns_crit() {
        let root = std::env::temp_dir().join(format!("scruple-idle-hw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dev = root.join("hwmon6");
        std::fs::create_dir_all(&dev).unwrap();
        let w = |f: &str, v: &str| std::fs::write(dev.join(f), v).unwrap();
        w("name", "coretemp\n");
        w("temp1_label", "Package id 0\n");
        w("temp1_input", "58000\n");
        w("temp1_crit", "100000\n");
        w("temp2_label", "Core 0\n");
        w("temp2_input", "90000\n");
        let other = root.join("hwmon1");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("name"), "nvme\n").unwrap();
        std::fs::write(other.join("temp1_input"), "99000\n").unwrap();
        assert_eq!(read_cpu_temp_in(&root), Some((58.0, Some(100.0))));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn temp_reader_uses_tctl_and_none_without_sensor() {
        let root = std::env::temp_dir().join(format!("scruple-idle-hw2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(read_cpu_temp_in(&root), None);
        let dev = root.join("hwmon5");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("name"), "k10temp\n").unwrap();
        std::fs::write(dev.join("temp1_label"), "Tctl\n").unwrap();
        std::fs::write(dev.join("temp1_input"), "88250\n").unwrap();
        assert_eq!(read_cpu_temp_in(&root), Some((88.25, None)));
        let _ = std::fs::remove_dir_all(&root);
    }
}

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{CpuTimes, Thermal, ThrottleSample};

const WORKER_NICE: i32 = 19;
const CGROUP_REFRESH_SAMPLES: u32 = 30;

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

struct PsiSampler {
    paths: Vec<PathBuf>,
    prev: HashMap<PathBuf, u64>,
    samples_since_refresh: u32,
}

impl PsiSampler {
    fn new() -> Self {
        Self {
            paths: Vec::new(),
            prev: HashMap::new(),
            samples_since_refresh: CGROUP_REFRESH_SAMPLES,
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
        worst
    }
}

pub struct Platform {
    psi: PsiSampler,
    prev_throttle: Option<ThrottleSample>,
}

impl Platform {
    pub fn new() -> Self {
        Self {
            psi: PsiSampler::new(),
            prev_throttle: read_throttle_sample(),
        }
    }

    pub fn cpu_times(&mut self) -> Option<CpuTimes> {
        parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?)
    }

    pub fn pressure_percent(&mut self, elapsed: Duration) -> Option<f64> {
        self.psi.sample(elapsed)
    }

    pub fn thermal(&mut self, elapsed: Duration) -> Thermal {
        let cur = read_throttle_sample();
        let throttle = match (self.prev_throttle, cur) {
            (Some(p), Some(c)) => Some(super::throttled_time_fraction(
                p,
                c,
                elapsed.as_secs_f64() * 1000.0,
            )),
            _ => None,
        };
        self.prev_throttle = cur;
        let temp = read_cpu_temp_in(Path::new("/sys/class/hwmon"));
        Thermal {
            temp_c: temp.map(|t| t.0),
            tjmax_c: temp.and_then(|t| t.1),
            throttle,
        }
    }
}

pub fn lower_thread_priority() {
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, WORKER_NICE);
    }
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

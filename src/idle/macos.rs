use std::time::Duration;

use super::{CpuTimes, Thermal};

const NOMINAL: u64 = 0;
const THERMAL_NOTIFY_KEY: &[u8] = b"com.apple.system.thermalpressurelevel\0";
const BACKGROUND_PRIORITY: libc::c_int = 0x1000;

extern "C" {
    fn notify_register_check(name: *const libc::c_char, out_token: *mut libc::c_int) -> u32;
    fn notify_get_state(token: libc::c_int, state: *mut u64) -> u32;
    fn notify_cancel(token: libc::c_int) -> u32;
}

pub fn thermal_level_to_fraction(level: u64) -> f64 {
    match level {
        NOMINAL => 0.0,
        1 => 0.25,
        2 => 0.6,
        3 => 0.85,
        _ => 1.0,
    }
}

pub fn run_queue_percent(load_avg_1m: f64, cpus: f64) -> f64 {
    if cpus <= 0.0 {
        return 0.0;
    }
    ((load_avg_1m / cpus) - 1.0).max(0.0) * 100.0
}

pub fn busy_from_ticks(user: u64, system: u64, nice: u64, idle: u64) -> CpuTimes {
    CpuTimes {
        busy: user + system,
        total: user + system + nice + idle,
    }
}

fn host_ticks() -> Option<CpuTimes> {
    let mut info = libc::host_cpu_load_info {
        cpu_ticks: [0; libc::CPU_STATE_MAX as usize],
    };
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    let rc = unsafe {
        libc::host_statistics(
            libc::mach_host_self(),
            libc::HOST_CPU_LOAD_INFO,
            (&mut info as *mut libc::host_cpu_load_info).cast::<libc::integer_t>(),
            &mut count,
        )
    };
    if rc != 0 {
        return None;
    }
    let t = |i: libc::c_int| u64::from(info.cpu_ticks[i as usize]);
    Some(busy_from_ticks(
        t(libc::CPU_STATE_USER),
        t(libc::CPU_STATE_SYSTEM),
        t(libc::CPU_STATE_NICE),
        t(libc::CPU_STATE_IDLE),
    ))
}

fn thermal_level(token: libc::c_int) -> Option<u64> {
    let mut state = 0u64;
    let rc = unsafe { notify_get_state(token, &mut state) };
    (rc == 0).then_some(state)
}

pub struct Platform {
    thermal_token: Option<libc::c_int>,
    cpus: f64,
}

impl Platform {
    pub fn new() -> Self {
        let mut token: libc::c_int = 0;
        let rc = unsafe { notify_register_check(THERMAL_NOTIFY_KEY.as_ptr().cast(), &mut token) };
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);
        Self {
            thermal_token: (rc == 0).then_some(token),
            cpus,
        }
    }

    pub fn cpu_times(&mut self) -> Option<CpuTimes> {
        host_ticks()
    }

    pub fn pressure_percent(&mut self, _elapsed: Duration) -> Option<f64> {
        let mut avg = [0f64; 1];
        let n = unsafe { libc::getloadavg(avg.as_mut_ptr(), 1) };
        (n == 1).then(|| run_queue_percent(avg[0], self.cpus))
    }

    pub fn thermal(&mut self, _elapsed: Duration) -> Thermal {
        let level = self.thermal_token.and_then(thermal_level);
        Thermal {
            temp_c: None,
            tjmax_c: None,
            throttle: level
                .map(|l| thermal_level_to_fraction(l) * super::THROTTLE_ZERO_AT_TIME_FRACTION),
        }
    }
}

impl Drop for Platform {
    fn drop(&mut self) {
        if let Some(t) = self.thermal_token {
            unsafe {
                notify_cancel(t);
            }
        }
    }
}

pub fn lower_thread_priority() {
    unsafe {
        libc::setpriority(libc::PRIO_DARWIN_THREAD, 0, 1);
        let _ = BACKGROUND_PRIORITY;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thermal_levels_map_to_rising_fractions() {
        let f: Vec<f64> = (0..=5).map(thermal_level_to_fraction).collect();
        assert_eq!(f[0], 0.0);
        assert!(f.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(f[4], 1.0);
        assert_eq!(f[5], 1.0);
    }

    #[test]
    fn run_queue_only_counts_overcommit() {
        assert_eq!(run_queue_percent(5.0, 10.0), 0.0);
        assert_eq!(run_queue_percent(10.0, 10.0), 0.0);
        assert_eq!(run_queue_percent(15.0, 10.0), 50.0);
        assert_eq!(run_queue_percent(1.0, 0.0), 0.0);
    }

    #[test]
    fn nice_ticks_are_not_busy() {
        let t = busy_from_ticks(100, 50, 400, 450);
        assert_eq!(t.busy, 150);
        assert_eq!(t.total, 1000);
    }

    #[test]
    fn live_host_ticks_and_load_are_readable() {
        let mut p = Platform::new();
        let t = p.cpu_times().expect("host_statistics");
        assert!(t.total > 0);
        assert!(p.pressure_percent(Duration::from_secs(1)).is_some());
        assert!(p.thermal(Duration::from_secs(1)).throttle.is_some());
    }
}

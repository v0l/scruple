use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Power::{
    CallNtPowerInformation, ProcessorInformation, PROCESSOR_POWER_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::GetSystemInfo;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetProcessTimes, GetSystemTimes, SetThreadPriority,
    THREAD_PRIORITY_IDLE,
};

use super::{CpuTimes, Thermal};

pub fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

pub fn busy_from_times(idle: u64, kernel: u64, user: u64, own: u64) -> CpuTimes {
    let total = kernel + user;
    let busy_all = total.saturating_sub(idle);
    CpuTimes {
        busy: super::exclude_own_busy(busy_all, own),
        total,
    }
}

pub fn throttle_from_mhz(current_mhz: &[u32], limit_mhz: &[u32], max_mhz: &[u32]) -> Option<f64> {
    if current_mhz.is_empty()
        || current_mhz.len() != limit_mhz.len()
        || current_mhz.len() != max_mhz.len()
    {
        return None;
    }
    let mut worst = 0.0_f64;
    for ((cur, lim), max) in current_mhz.iter().zip(limit_mhz).zip(max_mhz) {
        if *max == 0 {
            continue;
        }
        let allowed = f64::from(*lim.min(max));
        let ceiling = f64::from(*max);
        let loss = 1.0 - (allowed / ceiling).min(1.0);
        let _ = cur;
        worst = worst.max(loss);
    }
    Some(worst)
}

fn cpu_count() -> usize {
    let mut info = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut info) };
    (info.dwNumberOfProcessors as usize).max(1)
}

fn own_process_time() -> u64 {
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return 0;
    }
    filetime_to_u64(kernel) + filetime_to_u64(user)
}

fn processor_power(cpus: usize) -> Option<Vec<PROCESSOR_POWER_INFORMATION>> {
    let mut buf: Vec<PROCESSOR_POWER_INFORMATION> = vec![unsafe { std::mem::zeroed() }; cpus];
    let bytes = (cpus * std::mem::size_of::<PROCESSOR_POWER_INFORMATION>()) as u32;
    let rc = unsafe {
        CallNtPowerInformation(
            ProcessorInformation,
            std::ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            bytes,
        )
    };
    (rc == 0).then_some(buf)
}

pub struct Platform {
    cpus: usize,
}

impl Platform {
    pub fn new() -> Self {
        Self { cpus: cpu_count() }
    }

    pub fn cpu_times(&mut self) -> Option<CpuTimes> {
        let mut idle = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut kernel = idle;
        let mut user = idle;
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
        if ok == 0 {
            return None;
        }
        Some(busy_from_times(
            filetime_to_u64(idle),
            filetime_to_u64(kernel),
            filetime_to_u64(user),
            own_process_time(),
        ))
    }

    pub fn pressure_percent(&mut self, _elapsed: Duration) -> Option<f64> {
        None
    }

    pub fn thermal(&mut self, _elapsed: Duration) -> Thermal {
        let throttle = processor_power(self.cpus).and_then(|p| {
            let cur: Vec<u32> = p.iter().map(|x| x.CurrentMhz).collect();
            let lim: Vec<u32> = p.iter().map(|x| x.MhzLimit).collect();
            let max: Vec<u32> = p.iter().map(|x| x.MaxMhz).collect();
            throttle_from_mhz(&cur, &lim, &max)
        });
        Thermal {
            temp_c: None,
            tjmax_c: None,
            throttle,
        }
    }
}

pub fn lower_thread_priority() {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_combines_high_and_low() {
        let ft = FILETIME {
            dwLowDateTime: 5,
            dwHighDateTime: 1,
        };
        assert_eq!(filetime_to_u64(ft), (1u64 << 32) + 5);
    }

    #[test]
    fn busy_excludes_idle_and_own_time() {
        let t = busy_from_times(600, 700, 300, 100);
        assert_eq!(t.total, 1000);
        assert_eq!(t.busy, 300);
        let over = busy_from_times(900, 800, 200, 500);
        assert_eq!(over.busy, 0);
    }

    #[test]
    fn throttle_is_largest_clock_loss_against_max() {
        assert_eq!(
            throttle_from_mhz(&[3000, 3000], &[3000, 3000], &[3000, 3000]),
            Some(0.0)
        );
        let t = throttle_from_mhz(&[3000, 1500], &[3000, 1500], &[3000, 3000]).unwrap();
        assert!((t - 0.5).abs() < 1e-9);
        assert_eq!(throttle_from_mhz(&[], &[], &[]), None);
        assert_eq!(throttle_from_mhz(&[1], &[1, 2], &[1]), None);
    }

    #[test]
    fn live_system_times_are_readable() {
        let mut p = Platform::new();
        assert!(p.cpu_times().expect("GetSystemTimes").total > 0);
    }
}

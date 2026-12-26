//! Real host capability probing for `sylix doctor` (zero mocked fields).

#[cfg(target_os = "linux")]
use std::fs;
use std::path::Path;

/// Detected hardware hypervisor kernel interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypervisorStatus {
    Kvm,
    Whpx,
    Hvf,
    Unavailable,
}

impl HypervisorStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Whpx => "whpx",
            Self::Hvf => "hvf",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Detected `userfaultfd` availability (unprivileged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserfaultFdStatus {
    Available,
    Unavailable,
}

impl UserfaultFdStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Detected Linux `/dev/ntsync` availability (`S22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtSyncStatus {
    Available,
    Unavailable,
}

impl NtSyncStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Detected Vulkan backend capability (`S04`, `S26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VulkanStatus {
    HardwareIcd,
    LlvmPipeSoftware,
    Unavailable,
}

impl VulkanStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwareIcd => "hardware_icd",
            Self::LlvmPipeSoftware => "llvmpipe_software",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Live host capabilities snapshot returned by `probe_host()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapabilities {
    pub schema_version: u32,
    pub host_os: &'static str,
    pub host_arch: &'static str,
    pub host_page_size: usize,
    pub hypervisor: HypervisorStatus,
    pub userfaultfd: UserfaultFdStatus,
    pub ntsync: NtSyncStatus,
    pub vulkan_backend: VulkanStatus,
    pub cpu_cores: usize,
    pub ram_total_bytes: u64,
}

impl HostCapabilities {
    /// Serializes capabilities as deterministic JSON matching `docs/05 §3.1`.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"schema_version\": {},\n",
                "  \"host_os\": \"{}\",\n",
                "  \"host_arch\": \"{}\",\n",
                "  \"host_page_size\": {},\n",
                "  \"hypervisor\": \"{}\",\n",
                "  \"userfaultfd\": \"{}\",\n",
                "  \"ntsync\": \"{}\",\n",
                "  \"vulkan_backend\": \"{}\",\n",
                "  \"cpu_cores\": {},\n",
                "  \"ram_total_bytes\": {}\n",
                "}}"
            ),
            self.schema_version,
            self.host_os,
            self.host_arch,
            self.host_page_size,
            self.hypervisor.as_str(),
            self.userfaultfd.as_str(),
            self.ntsync.as_str(),
            self.vulkan_backend.as_str(),
            self.cpu_cores,
            self.ram_total_bytes,
        )
    }
}

/// Probes the current host OS directly with zero external binaries.
#[must_use]
pub fn probe_host() -> HostCapabilities {
    let cpu_cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);

    HostCapabilities {
        schema_version: 1,
        host_os: std::env::consts::OS,
        host_arch: std::env::consts::ARCH,
        host_page_size: probe_page_size(),
        hypervisor: probe_hypervisor(),
        userfaultfd: probe_userfaultfd(),
        ntsync: probe_ntsync(),
        vulkan_backend: probe_vulkan_backend(),
        cpu_cores,
        ram_total_bytes: probe_ram_total_bytes(),
    }
}

#[cfg(unix)]
fn probe_page_size() -> usize {
    #[cfg(target_os = "linux")]
    const SC_PAGESIZE: i32 = 30;
    #[cfg(target_os = "macos")]
    const SC_PAGESIZE: i32 = 29;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const SC_PAGESIZE: i32 = 30;

    unsafe extern "C" {
        fn sysconf(name: i32) -> isize;
    }

    // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only POSIX query taking a valid integer constant.
    let val = unsafe { sysconf(SC_PAGESIZE) };
    if val > 0 { val as usize } else { 4096 }
}

#[cfg(windows)]
fn probe_page_size() -> usize {
    #[repr(C)]
    struct SystemInfo {
        oem_id: u32,
        dw_page_size: u32,
        lp_min_app_addr: *mut core::ffi::c_void,
        lp_max_app_addr: *mut core::ffi::c_void,
        dw_active_processor_mask: usize,
        dw_number_of_processors: u32,
        dw_processor_type: u32,
        dw_allocation_granularity: u32,
        w_processor_level: u16,
        w_processor_revision: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemInfo(lp_system_info: *mut SystemInfo);
    }

    let mut info = core::mem::MaybeUninit::<SystemInfo>::zeroed();
    // SAFETY: `info` is a valid, properly aligned writable buffer of exact `SystemInfo` layout.
    unsafe {
        GetSystemInfo(info.as_mut_ptr());
        let info = info.assume_init();
        if info.dw_page_size > 0 {
            info.dw_page_size as usize
        } else {
            4096
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn probe_page_size() -> usize {
    4096
}

#[cfg(target_os = "linux")]
fn probe_hypervisor() -> HypervisorStatus {
    if fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok()
    {
        HypervisorStatus::Kvm
    } else {
        HypervisorStatus::Unavailable
    }
}

#[cfg(target_os = "windows")]
fn probe_hypervisor() -> HypervisorStatus {
    if Path::new(r"C:\Windows\System32\WinHvPlatform.dll").exists() {
        HypervisorStatus::Whpx
    } else {
        HypervisorStatus::Unavailable
    }
}

#[cfg(target_os = "macos")]
fn probe_hypervisor() -> HypervisorStatus {
    if Path::new("/System/Library/Frameworks/Hypervisor.framework").exists() {
        HypervisorStatus::Hvf
    } else {
        HypervisorStatus::Unavailable
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn probe_hypervisor() -> HypervisorStatus {
    HypervisorStatus::Unavailable
}

#[cfg(target_os = "linux")]
fn probe_userfaultfd() -> UserfaultFdStatus {
    let sysctl_allows = fs::read_to_string("/proc/sys/vm/unprivileged_userfaultfd")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .is_some_and(|v| v == 1);
    if sysctl_allows && Path::new("/dev/userfaultfd").exists() {
        UserfaultFdStatus::Available
    } else {
        UserfaultFdStatus::Unavailable
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_userfaultfd() -> UserfaultFdStatus {
    UserfaultFdStatus::Unavailable
}

#[cfg(target_os = "linux")]
fn probe_ntsync() -> NtSyncStatus {
    if Path::new("/dev/ntsync").exists() {
        NtSyncStatus::Available
    } else {
        NtSyncStatus::Unavailable
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_ntsync() -> NtSyncStatus {
    NtSyncStatus::Unavailable
}

#[cfg(target_os = "linux")]
fn probe_vulkan_backend() -> VulkanStatus {
    let has_render_node = fs::read_dir("/dev/dri")
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("renderD"))
        });

    let mut has_hw_icd = false;
    let mut has_llvmpipe = false;

    for dir in ["/usr/share/vulkan/icd.d", "/etc/vulkan/icd.d"] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.ends_with(".json") {
                continue;
            }
            if name_str.contains("lvp") || name_str.contains("llvmpipe") {
                has_llvmpipe = true;
            } else {
                has_hw_icd = true;
            }
        }
    }

    if has_render_node && has_hw_icd {
        VulkanStatus::HardwareIcd
    } else if has_llvmpipe {
        VulkanStatus::LlvmPipeSoftware
    } else {
        VulkanStatus::Unavailable
    }
}

#[cfg(target_os = "windows")]
fn probe_vulkan_backend() -> VulkanStatus {
    if Path::new(r"C:\Windows\System32\vulkan-1.dll").exists() {
        VulkanStatus::HardwareIcd
    } else {
        VulkanStatus::Unavailable
    }
}

#[cfg(target_os = "macos")]
fn probe_vulkan_backend() -> VulkanStatus {
    if Path::new("/opt/homebrew/lib/libvulkan.dylib").exists()
        || Path::new("/usr/local/lib/libvulkan.dylib").exists()
    {
        VulkanStatus::LlvmPipeSoftware
    } else {
        VulkanStatus::Unavailable
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn probe_vulkan_backend() -> VulkanStatus {
    VulkanStatus::Unavailable
}

#[cfg(target_os = "linux")]
fn probe_ram_total_bytes() -> u64 {
    let Ok(content) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

#[cfg(windows)]
fn probe_ram_total_bytes() -> u64 {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    }

    let mut status = MemoryStatusEx {
        dw_length: core::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };

    // SAFETY: `status` is initialized with its exact `dw_length` per Win32 API contract.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok != 0 { status.ull_total_phys } else { 0 }
}

#[cfg(target_os = "macos")]
fn probe_ram_total_bytes() -> u64 {
    unsafe extern "C" {
        fn sysctlbyname(
            name: *const core::ffi::c_char,
            oldp: *mut core::ffi::c_void,
            oldlenp: *mut usize,
            newp: *const core::ffi::c_void,
            newlen: usize,
        ) -> i32;
    }

    let mut memsize: u64 = 0;
    let mut len = core::mem::size_of::<u64>();
    let name = c"hw.memsize";
    // SAFETY: `name` is a NUL-terminated literal and `memsize`/`len` match `u64` output size.
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr(),
            core::ptr::addr_of_mut!(memsize).cast(),
            &mut len,
            core::ptr::null(),
            0,
        )
    };
    if rc == 0 { memsize } else { 0 }
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn probe_ram_total_bytes() -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_probe_returns_real_nonzero_basics() {
        let caps = probe_host();
        assert_eq!(caps.schema_version, 1);
        assert!(!caps.host_os.is_empty());
        assert!(!caps.host_arch.is_empty());
        assert!(caps.host_page_size >= 4096);
        assert!(caps.host_page_size.is_power_of_two());
        assert!(caps.cpu_cores >= 1);
        let json = caps.to_json();
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"host_page_size\":"));
        assert!(json.contains("\"vulkan_backend\":"));
    }
}

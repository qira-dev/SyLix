//! Minimal clean-room Android `Binder` IPC service registry & `Bionic` linker namespace isolation (`docs/03 §4`, `§6`).

use std::collections::{BTreeMap, BTreeSet};

/// Core Android system services exposed over the headless `Binder` registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BinderService {
    ActivityManager,
    PackageManager,
    WindowManager,
    SurfaceFlinger,
}

/// Per-instance `Binder` service registry.
#[derive(Default)]
pub struct BinderRegistry {
    services: BTreeMap<BinderService, u64>,
}

impl BinderRegistry {
    #[must_use]
    pub fn new() -> Self {
        let mut services = BTreeMap::new();
        services.insert(BinderService::ActivityManager, 1);
        services.insert(BinderService::PackageManager, 2);
        services.insert(BinderService::WindowManager, 3);
        services.insert(BinderService::SurfaceFlinger, 4);
        Self { services }
    }

    #[must_use]
    pub fn lookup(&self, svc: BinderService) -> Option<u64> {
        self.services.get(&svc).copied()
    }

    pub fn register(&mut self, svc: BinderService, handle: u64) {
        self.services.insert(svc, handle);
    }
}

/// `Bionic` linker namespace isolating `libc++_shared.so` vs static `libc++` (`docs/03 §6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BionicNamespace {
    pub name: String,
    pub isolated: bool,
    loaded_libs: BTreeSet<String>,
}

impl BionicNamespace {
    #[must_use]
    pub fn new(name: impl Into<String>, isolated: bool) -> Self {
        Self {
            name: name.into(),
            isolated,
            loaded_libs: BTreeSet::new(),
        }
    }

    pub fn load_lib(&mut self, soname: impl Into<String>) -> bool {
        self.loaded_libs.insert(soname.into())
    }

    #[must_use]
    pub fn contains_lib(&self, soname: &str) -> bool {
        self.loaded_libs.contains(soname)
    }
}

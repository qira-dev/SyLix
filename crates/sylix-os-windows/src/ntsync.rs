//! Native `WaitForAll` synchronization arbiter (`S22`, `docs/03 §3.3`, `§6`).
//! Guarantees atomic all-or-nothing acquisition across `Mutex`, `Semaphore`, and `Event` handles
//! (no partial lock leak on timeout/failure) and reports `WAIT_ABANDONED_0 + index` on owner death.

use std::collections::BTreeMap;

/// Win32 handle ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WinHandle(pub u64);

/// Win32 `WaitForMultipleObjects` return codes (`S22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitResult {
    /// `WAIT_OBJECT_0 + index` (or `0` when `wait_all = true`).
    Signaled(usize),
    /// `WAIT_ABANDONED_0 + index` when a mutex owner exited abnormally.
    Abandoned(usize),
    /// `WAIT_TIMEOUT`.
    Timeout,
    /// Invalid or duplicate handle argument.
    InvalidHandle,
}

/// Internal state of a Windows synchronization object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncObject {
    Mutex {
        owner_tid: Option<u64>,
        recursion: u32,
        abandoned: bool,
    },
    Semaphore {
        count: i64,
        max_count: i64,
    },
    Event {
        manual_reset: bool,
        signaled: bool,
    },
}

/// In-process exact `NtSyncArbiter` fallback matching `/dev/ntsync` `WaitForAll` semantics (`S22`).
#[derive(Default)]
pub struct NtSyncArbiter {
    next_id: u64,
    objects: BTreeMap<WinHandle, SyncObject>,
}

impl NtSyncArbiter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: 1,
            objects: BTreeMap::new(),
        }
    }

    fn alloc(&mut self, obj: SyncObject) -> WinHandle {
        let h = WinHandle(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.objects.insert(h, obj);
        h
    }

    pub fn create_mutex(&mut self, initial_owner: Option<u64>) -> WinHandle {
        let recursion = u32::from(initial_owner.is_some());
        self.alloc(SyncObject::Mutex {
            owner_tid: initial_owner,
            recursion,
            abandoned: false,
        })
    }

    pub fn create_semaphore(&mut self, initial: i64, max_count: i64) -> WinHandle {
        let clamped = initial.clamp(0, max_count.max(0));
        self.alloc(SyncObject::Semaphore {
            count: clamped,
            max_count: max_count.max(0),
        })
    }

    pub fn create_event(&mut self, manual_reset: bool, initial_state: bool) -> WinHandle {
        self.alloc(SyncObject::Event {
            manual_reset,
            signaled: initial_state,
        })
    }

    pub fn set_event(&mut self, handle: WinHandle) -> bool {
        if let Some(SyncObject::Event { signaled, .. }) = self.objects.get_mut(&handle) {
            *signaled = true;
            true
        } else {
            false
        }
    }

    pub fn release_mutex(&mut self, handle: WinHandle, tid: u64) -> bool {
        if let Some(SyncObject::Mutex {
            owner_tid,
            recursion,
            ..
        }) = self.objects.get_mut(&handle)
            && *owner_tid == Some(tid)
        {
            *recursion = recursion.saturating_sub(1);
            if *recursion == 0 {
                *owner_tid = None;
            }
            return true;
        }
        false
    }

    pub fn release_semaphore(&mut self, handle: WinHandle, delta: i64) -> bool {
        if delta <= 0 {
            return false;
        }
        if let Some(SyncObject::Semaphore { count, max_count }) = self.objects.get_mut(&handle)
            && let Some(next) = count.checked_add(delta)
            && next <= *max_count
        {
            *count = next;
            return true;
        }
        false
    }

    /// Marks every mutex currently owned by `dead_tid` as abandoned (`WAIT_ABANDONED_0`).
    pub fn notify_thread_abandoned(&mut self, dead_tid: u64) {
        for obj in self.objects.values_mut() {
            if let SyncObject::Mutex {
                owner_tid,
                recursion,
                abandoned,
            } = obj
                && *owner_tid == Some(dead_tid)
            {
                *owner_tid = None;
                *recursion = 0;
                *abandoned = true;
            }
        }
    }

    fn is_signaled(&self, handle: WinHandle, tid: u64) -> Option<bool> {
        match self.objects.get(&handle)? {
            SyncObject::Mutex {
                owner_tid,
                abandoned,
                ..
            } => Some(owner_tid.is_none() || *owner_tid == Some(tid) || *abandoned),
            SyncObject::Semaphore { count, .. } => Some(*count > 0),
            SyncObject::Event { signaled, .. } => Some(*signaled),
        }
    }

    fn acquire_one(&mut self, handle: WinHandle, tid: u64) -> bool {
        match self.objects.get_mut(&handle) {
            Some(SyncObject::Mutex {
                owner_tid,
                recursion,
                abandoned,
            }) => {
                let was_abandoned = *abandoned;
                *owner_tid = Some(tid);
                *recursion = recursion.saturating_add(1);
                *abandoned = false;
                was_abandoned
            }
            Some(SyncObject::Semaphore { count, .. }) => {
                *count -= 1;
                false
            }
            Some(SyncObject::Event {
                manual_reset,
                signaled,
            }) => {
                if !*manual_reset {
                    *signaled = false;
                }
                false
            }
            None => false,
        }
    }

    /// Atomic `WaitForMultipleObjects` (`S22`):
    /// - When `wait_all = true`, checks **all** handles first; acquires **none** if any handle is unsignaled.
    /// - Returns `WaitResult::Abandoned(idx)` if an abandoned mutex was acquired.
    pub fn wait_multiple(&mut self, handles: &[WinHandle], wait_all: bool, tid: u64) -> WaitResult {
        if handles.is_empty() {
            return WaitResult::InvalidHandle;
        }
        if wait_all {
            // Reject duplicate handles (Win32 `WAIT_ALL` rejects duplicates).
            let mut sorted = handles.to_vec();
            sorted.sort_unstable();
            if sorted.windows(2).any(|w| w[0] == w[1]) {
                return WaitResult::InvalidHandle;
            }
            // Phase 1: Verify every handle exists and is currently signaled.
            for &h in handles {
                match self.is_signaled(h, tid) {
                    Some(true) => {}
                    Some(false) => return WaitResult::Timeout,
                    None => return WaitResult::InvalidHandle,
                }
            }
            // Phase 2: Acquire all handles atomically (no partial lock leak possible).
            let mut first_abandoned: Option<usize> = None;
            for (idx, &h) in handles.iter().enumerate() {
                if self.acquire_one(h, tid) && first_abandoned.is_none() {
                    first_abandoned = Some(idx);
                }
            }
            match first_abandoned {
                Some(idx) => WaitResult::Abandoned(idx),
                None => WaitResult::Signaled(0),
            }
        } else {
            for (idx, &h) in handles.iter().enumerate() {
                match self.is_signaled(h, tid) {
                    Some(true) => {
                        let abandoned = self.acquire_one(h, tid);
                        return if abandoned {
                            WaitResult::Abandoned(idx)
                        } else {
                            WaitResult::Signaled(idx)
                        };
                    }
                    Some(false) => {}
                    None => return WaitResult::InvalidHandle,
                }
            }
            WaitResult::Timeout
        }
    }
}

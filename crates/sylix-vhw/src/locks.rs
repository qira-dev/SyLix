//! Internal per-personality 4-mode file lock table (`S28`, `docs/04 §1.4`).

use std::collections::BTreeMap;

/// Lock mode semantics (`S28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockKind {
    /// Bound to `(pid, inode)`: closing ANY fd on the inode drops ALL locks for that pid.
    PosixFcntl,
    /// Bound to `open_file_desc_id`: closing unrelated fds does NOT drop the lock.
    PosixOfd,
    /// Whole-file lock bound to `open_file_desc_id`.
    BsdFlock,
    /// Mandatory byte-range lock + executable write/delete protection.
    WindowsRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RangeLock {
    kind: LockKind,
    pid: u32,
    ofd_id: u64,
    start: u64,
    len: u64, // 0 == to EOF
    exclusive: bool,
}

impl RangeLock {
    fn overlaps(&self, start: u64, len: u64) -> bool {
        let a_end = if self.len == 0 {
            u64::MAX
        } else {
            self.start.saturating_add(self.len)
        };
        let b_end = if len == 0 {
            u64::MAX
        } else {
            start.saturating_add(len)
        };
        self.start < b_end && start < a_end
    }
}

/// Errors returned by `FileLockTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    WouldBlock,
    MandatoryBlocked,
    ExecutableInUse,
}

/// In-memory per-instance file lock table modeling all 4 OS semantics independently (`S28`).
#[derive(Default)]
pub struct FileLockTable {
    inodes: BTreeMap<u64, Vec<RangeLock>>,
    mapped_exec_inodes: BTreeMap<u64, usize>,
}

impl FileLockTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquires a lock if it does not conflict with existing locks under the chosen semantics.
    #[allow(clippy::too_many_arguments)]
    pub fn lock(
        &mut self,
        inode: u64,
        kind: LockKind,
        pid: u32,
        ofd_id: u64,
        start: u64,
        len: u64,
        exclusive: bool,
    ) -> Result<(), LockError> {
        let list = self.inodes.entry(inode).or_default();
        for existing in list.iter() {
            if !existing.overlaps(start, len) {
                continue;
            }
            let same_owner = match (existing.kind, kind) {
                (LockKind::PosixFcntl, LockKind::PosixFcntl) => existing.pid == pid,
                (LockKind::PosixOfd, LockKind::PosixOfd)
                | (LockKind::BsdFlock, LockKind::BsdFlock)
                | (LockKind::WindowsRange, LockKind::WindowsRange) => existing.ofd_id == ofd_id,
                _ => false,
            };
            if !same_owner && (existing.exclusive || exclusive) {
                return Err(LockError::WouldBlock);
            }
        }
        list.push(RangeLock {
            kind,
            pid,
            ofd_id,
            start,
            len,
            exclusive,
        });
        Ok(())
    }

    /// Simulates closing a single file descriptor.
    ///
    /// - Drops ALL `PosixFcntl` locks held by `(pid, inode)` (exact POSIX hazard!).
    /// - Drops `PosixOfd`, `BsdFlock`, and `WindowsRange` locks ONLY for `ofd_id`.
    pub fn close_fd(&mut self, inode: u64, pid: u32, ofd_id: u64) {
        if let Some(list) = self.inodes.get_mut(&inode) {
            list.retain(|lk| match lk.kind {
                LockKind::PosixFcntl => lk.pid != pid,
                LockKind::PosixOfd | LockKind::BsdFlock | LockKind::WindowsRange => {
                    lk.ofd_id != ofd_id
                }
            });
        }
    }

    /// Marks an executable inode as currently mapped (blocks Windows write/delete opens).
    pub fn mark_exec_mapped(&mut self, inode: u64) {
        *self.mapped_exec_inodes.entry(inode).or_insert(0) += 1;
    }

    /// Unmarks a mapped executable inode.
    pub fn unmark_exec_mapped(&mut self, inode: u64) {
        if let Some(cnt) = self.mapped_exec_inodes.get_mut(&inode) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.mapped_exec_inodes.remove(&inode);
            }
        }
    }

    /// Checks Windows mandatory range & running-executable write/delete protection (`S28`).
    pub fn check_windows_write(
        &self,
        inode: u64,
        ofd_id: u64,
        start: u64,
        len: u64,
    ) -> Result<(), LockError> {
        if self.mapped_exec_inodes.contains_key(&inode) {
            return Err(LockError::ExecutableInUse);
        }
        if let Some(list) = self.inodes.get(&inode) {
            for lk in list {
                if lk.kind == LockKind::WindowsRange
                    && lk.ofd_id != ofd_id
                    && lk.overlaps(start, len)
                {
                    return Err(LockError::MandatoryBlocked);
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn lock_count(&self, inode: u64) -> usize {
        self.inodes.get(&inode).map_or(0, Vec::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fcntl_close_any_fd_drops_all_while_ofd_and_flock_survive() {
        let mut tbl = FileLockTable::new();
        assert_eq!(
            tbl.lock(1, LockKind::PosixFcntl, 10, 100, 0, 16, true),
            Ok(())
        );
        // Closing an unrelated fd (ofd 101) for the SAME pid (10) drops PosixFcntl!
        tbl.close_fd(1, 10, 101);
        assert_eq!(tbl.lock_count(1), 0);

        // PosixOfd & BsdFlock survive closing unrelated ofd 201!
        assert_eq!(
            tbl.lock(2, LockKind::PosixOfd, 10, 200, 0, 16, true),
            Ok(())
        );
        assert_eq!(tbl.lock(3, LockKind::BsdFlock, 10, 300, 0, 0, true), Ok(()));
        tbl.close_fd(2, 10, 201);
        tbl.close_fd(3, 10, 301);
        assert_eq!(tbl.lock_count(2), 1);
        assert_eq!(tbl.lock_count(3), 1);

        // Windows mandatory lock blocks foreign write and mapped executable blocks write!
        assert_eq!(
            tbl.lock(4, LockKind::WindowsRange, 20, 400, 0, 32, true),
            Ok(())
        );
        assert_eq!(
            tbl.check_windows_write(4, 401, 8, 4),
            Err(LockError::MandatoryBlocked)
        );
        assert_eq!(tbl.check_windows_write(4, 400, 8, 4), Ok(()));
        tbl.mark_exec_mapped(5);
        assert_eq!(
            tbl.check_windows_write(5, 500, 0, 4),
            Err(LockError::ExecutableInUse)
        );
    }
}

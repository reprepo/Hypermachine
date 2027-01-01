//! Best-effort host memory protection: swap locking (`mlock` / `VirtualLock`) and
//! core-dump exclusion (`MADV_DONTDUMP`).
//!
//! On WebAssembly (`wasm32`) and unsupported platforms, all operations are safe no-ops.

/// RAII guard for a swap-locked guest DRAM region.
///
/// Unlocks the memory region automatically on [`Drop`].
pub struct MemLockGuard {
    ptr: *const u8,
    len: usize,
    mlocked: bool,
    dontdump: bool,
}

// SAFETY: `MemLockGuard` only records the raw address/length of a buffer owned by `SystemBus`
// and calls thread-safe OS memory-lock syscalls (`mlock`/`munlock` or `VirtualLock`/`VirtualUnlock`).
unsafe impl Send for MemLockGuard {}

impl MemLockGuard {
    /// Attempts to lock `slice` in physical RAM (preventing host swap) and exclude it from
    /// core dumps (`MADV_DONTDUMP` on Linux).
    ///
    /// Both protections are best-effort: if `RLIMIT_MEMLOCK` or working-set quotas prevent
    /// locking the full buffer, the guard still succeeds with `is_locked() == false`.
    pub fn lock_slice(slice: &[u8]) -> Self {
        let ptr = slice.as_ptr();
        let len = slice.len();
        if len == 0 {
            return Self {
                ptr,
                len,
                mlocked: false,
                dontdump: false,
            };
        }

        #[cfg(target_os = "linux")]
        let dontdump = {
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page_size = if page_size > 0 && (page_size as usize).is_power_of_two() {
                page_size as usize
            } else {
                4096
            };
            let aligned_start = (ptr as usize) & !(page_size - 1);
            let aligned_end = (ptr as usize).saturating_add(len);
            let aligned_len = aligned_end.saturating_sub(aligned_start);
            unsafe {
                libc::madvise(
                    aligned_start as *mut libc::c_void,
                    aligned_len,
                    libc::MADV_DONTDUMP,
                ) == 0
            }
        };
        #[cfg(not(target_os = "linux"))]
        let dontdump = false;

        #[cfg(unix)]
        let mlocked = unsafe { libc::mlock(ptr as *const libc::c_void, len) == 0 };

        #[cfg(windows)]
        let mlocked = unsafe {
            windows_sys::Win32::System::Memory::VirtualLock(ptr as *const core::ffi::c_void, len)
                != 0
        };

        #[cfg(not(any(unix, windows)))]
        let mlocked = false;

        Self {
            ptr,
            len,
            mlocked,
            dontdump,
        }
    }

    /// Returns `true` if the OS successfully locked the memory region against swapping.
    pub fn is_locked(&self) -> bool {
        self.mlocked
    }

    /// Returns `true` if `MADV_DONTDUMP` was applied (Linux only).
    pub fn is_dontdump(&self) -> bool {
        self.dontdump
    }

    /// Returns `true` if this guard still corresponds to the exact allocation of `slice`.
    pub fn matches_slice(&self, slice: &[u8]) -> bool {
        self.ptr == slice.as_ptr() && self.len == slice.len()
    }

    /// Explicitly unlocks the memory region if currently locked.
    pub fn unlock(&mut self) {
        if !self.mlocked || self.len == 0 {
            self.mlocked = false;
            return;
        }
        #[cfg(unix)]
        unsafe {
            let _ = libc::munlock(self.ptr as *const libc::c_void, self.len);
        }
        #[cfg(windows)]
        unsafe {
            let _ = windows_sys::Win32::System::Memory::VirtualUnlock(
                self.ptr as *const core::ffi::c_void,
                self.len,
            );
        }
        self.mlocked = false;
    }

    /// Disarms the guard without calling `munlock`/`VirtualUnlock` (used if the underlying
    /// buffer was already reallocated externally).
    pub(crate) fn disarm(&mut self) {
        self.mlocked = false;
    }
}

impl Drop for MemLockGuard {
    fn drop(&mut self) {
        self.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_lock_guard_locks_and_unlocks_small_buffer_cleanly() {
        let buf = vec![0u8; 4096];
        let mut guard = MemLockGuard::lock_slice(&buf);
        assert!(guard.matches_slice(&buf));
        #[cfg(target_os = "linux")]
        assert!(guard.is_dontdump());
        guard.unlock();
        assert!(!guard.is_locked());
    }
}

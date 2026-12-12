import ctypes
import datetime
import math
import mmap
import os
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
import numpy as np

from .bcd_manager import get_existing_bad_pfns, update_bcd_badmemory
from .pfn_resolver import IS_LINUX, IS_WINDOWS, enable_privileges, kernel32, resolve_vas_to_pfns

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_DECOMMIT = 0x4000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
PAGE_SIZE = 4096

MIN_BLOCK_MB = 1
MAX_BLOCK_MB = 2048
MAX_WINDOW_BATCHES = 64
MAX_RAM_USAGE_RATIO = 0.85
MAX_BAD_PAGES_PER_BLOCK = 1024
MAX_PINNED_BLOCKS = 256

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_UNSAFE_LOG_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def sanitize_log_text(text: str) -> str:
    """Strip ANSI escapes, NUL bytes, carriage returns, and non-printable control characters from log output."""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(text))
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", " ")
    return _UNSAFE_LOG_CTRL_RE.sub("", cleaned)


def sanitize_tk_text(text: str) -> str:
    """Sanitize untrusted text (logs, minidump symbols) for safe Tcl/Tk BMP rendering."""
    cleaned = sanitize_log_text(text)
    return "".join(ch if ord(ch) <= 0xFFFF else "?" for ch in cleaned)


if IS_WINDOWS and kernel32 is not None:
    from ctypes import wintypes

    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    kernel32.VirtualFree.restype = wintypes.BOOL
    kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
    kernel32.VirtualLock.restype = wintypes.BOOL
    kernel32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    kernel32.VirtualUnlock.restype = wintypes.BOOL
    kernel32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    kernel32.GetLastError.restype = wintypes.DWORD
    kernel32.GetLastError.argtypes = []

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", wintypes.DWORD),
            ("dwMemoryLoad", wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]

    kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
    kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL
else:
    try:
        _libc = ctypes.CDLL(None)
        _libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        _libc.mlock.restype = ctypes.c_int
        _libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        _libc.munlock.restype = ctypes.c_int
    except Exception:
        _libc = None


def get_memory_status() -> Tuple[float, float, int]:
    """Return (total_gb, avail_gb, memory_load_percent) across Windows, Linux, and macOS."""
    if IS_WINDOWS and kernel32 is not None:
        ms = MEMORYSTATUSEX(dwLength=ctypes.sizeof(MEMORYSTATUSEX))
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)) and ms.ullTotalPhys > 0:
            return (
                ms.ullTotalPhys / (1024 ** 3),
                ms.ullAvailPhys / (1024 ** 3),
                max(0, min(100, int(ms.dwMemoryLoad))),
            )

    if IS_LINUX and os.path.exists("/proc/meminfo"):
        total_kb = 0
        avail_kb = 0
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail_kb = int(line.split()[1])
        except Exception:
            total_kb = 0
        if total_kb > 0:
            total_gb = total_kb / (1024 ** 2)
            avail_gb = avail_kb / (1024 ** 2)
            load = int(round((1.0 - avail_gb / total_gb) * 100))
            return total_gb, avail_gb, max(0, min(100, load))

    # macOS / POSIX fallback
    try:
        total_bytes = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        total_gb = total_bytes / (1024 ** 3)
        avail_gb = total_gb * 0.5
        if sys.platform == "darwin":
            out = subprocess.check_output(
                ["vm_stat"], text=True, encoding="utf-8", errors="ignore", timeout=5.0
            )
            free_pages = 0
            for line in out.splitlines():
                if any(k in line for k in ("Pages free:", "Pages inactive:", "Pages speculative:")):
                    val_str = line.split(":")[1].strip().rstrip(".")
                    free_pages += int(val_str)
            page_sz = os.sysconf("SC_PAGE_SIZE")
            avail_gb = (free_pages * page_sz) / (1024 ** 3)
        load = int(round((1.0 - avail_gb / max(0.1, total_gb)) * 100))
        return total_gb, avail_gb, max(0, min(100, load))
    except Exception:
        return 16.0, 8.0, 50


def compute_decommit_spans(base_va: int, block_sz: int, bad_page_vas: Iterable[int]) -> List[Tuple[int, int]]:
    """
    Compute exact (start_va, byte_length) spans of healthy 4KB pages to decommit inside an allocation block,
    preserving only the faulty 4KB pages locked in RAM.
    """
    if block_sz <= 0:
        return []
    aligned_base = base_va & ~(PAGE_SIZE - 1)
    aligned_end = (base_va + block_sz) & ~(PAGE_SIZE - 1)
    if aligned_end <= aligned_base:
        return []

    sorted_bad = sorted(
        {va & ~(PAGE_SIZE - 1) for va in bad_page_vas if aligned_base <= (va & ~(PAGE_SIZE - 1)) < aligned_end}
    )
    if not sorted_bad:
        return [(aligned_base, aligned_end - aligned_base)]

    spans: List[Tuple[int, int]] = []
    cursor = aligned_base
    for bad_va in sorted_bad:
        if bad_va > cursor:
            spans.append((cursor, bad_va - cursor))
        cursor = min(aligned_end, bad_va + PAGE_SIZE)
    if cursor < aligned_end:
        spans.append((cursor, aligned_end - cursor))
    return spans


def recommend_hunter_params() -> Dict[str, Any]:
    """Calculate safe, adaptive FIFO sliding-window parameters for the current system's RAM."""
    total_gb, avail_gb, _ = get_memory_status()
    if total_gb >= 48.0:
        min_avail = max(12.0, round(total_gb * 0.25, 1))
        batch_gb = 4.0
        window_batches = 3
        block_mb = 256
    elif total_gb >= 24.0:
        min_avail = max(6.0, round(total_gb * 0.25, 1))
        batch_gb = 2.0
        window_batches = 3
        block_mb = 128
    elif total_gb >= 12.0:
        min_avail = 4.0
        batch_gb = 1.0
        window_batches = 3
        block_mb = 64
    else:
        min_avail = max(2.0, round(avail_gb * 0.4, 1))
        batch_gb = 0.5
        window_batches = 2
        block_mb = 32

    if avail_gb - min_avail < batch_gb:
        min_avail = max(2.0, round(avail_gb * 0.5, 1))
        batch_gb = max(0.5, round((avail_gb - min_avail) / 2.0, 1))

    return {
        "window_batches": window_batches,
        "batch_gb": batch_gb,
        "block_mb": block_mb,
        "min_avail_gb": min_avail,
        "soak_seconds": 10.0,
    }


def _validate_finite_number(name: str, value: float, *, min_val: float, max_val: Optional[float] = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise ValueError(f"Invalid {name}: expected finite number, got {value!r}")
    fval = float(value)
    if fval < min_val:
        raise ValueError(f"Invalid {name}={fval}: must be >= {min_val}")
    if max_val is not None and fval > max_val:
        raise ValueError(f"Invalid {name}={fval}: must be <= {max_val}")
    return fval


class BadPageHunter:
    """
    Low-memory FIFO sliding-window DRAM charge-retention bit-flip hunter.
    Cycles through free physical pages without starving the OS, pins any page exhibiting
    bit-flips via VirtualLock/mlock, translates its VA to a hardware PFN via Superfetch or
    /proc/self/pagemap, and records the faulty PFN (+ DRAM row-twin siblings).
    """

    def __init__(
        self,
        window_batches: int = 3,
        batch_gb: float = 6.0,
        block_mb: int = 256,
        min_avail_gb: float = 16.0,
        soak_seconds: float = 15.0,
        include_row_twins: bool = True,
        log_file: Optional[str] = "bad_page_hunter.log",
        on_log: Optional[Callable[[str], None]] = None,
        on_stats: Optional[Callable[[Dict[str, Any]], None]] = None,
        stop_event: Optional[threading.Event] = None,
        max_footprint_gb: Optional[float] = None,
    ):
        if isinstance(window_batches, bool) or not isinstance(window_batches, int) or not (1 <= window_batches <= MAX_WINDOW_BATCHES):
            raise ValueError(f"window_batches must be an integer in [1, {MAX_WINDOW_BATCHES}], got {window_batches!r}")
        if isinstance(block_mb, bool) or not isinstance(block_mb, int) or not (MIN_BLOCK_MB <= block_mb <= MAX_BLOCK_MB):
            raise ValueError(f"block_mb must be an integer in [{MIN_BLOCK_MB}, {MAX_BLOCK_MB}], got {block_mb!r}")

        self.window_batches = window_batches
        self.batch_gb = _validate_finite_number("batch_gb", batch_gb, min_val=1.0 / 1024.0, max_val=1024.0)
        self.block_mb = block_mb
        self.min_avail_gb = _validate_finite_number("min_avail_gb", min_avail_gb, min_val=0.0, max_val=4096.0)
        self.soak_seconds = _validate_finite_number("soak_seconds", soak_seconds, min_val=0.0, max_val=86400.0)
        self.include_row_twins = bool(include_row_twins)
        self.log_file = log_file
        self.on_log = on_log
        self.on_stats = on_stats
        self._stop_event = stop_event or threading.Event()
        self._log_lock = threading.Lock()
        self._blocks_lock = threading.Lock()

        self.block_sz = self.block_mb * 1024 * 1024
        self.block_gb = self.block_mb / 1024.0
        self.qwords_per_block = self.block_sz // 8
        self.blocks_per_batch = max(1, int((self.batch_gb * 1024) // self.block_mb))

        total_gb, _, _ = get_memory_status()
        hard_ram_cap = max(self.block_gb, total_gb * MAX_RAM_USAGE_RATIO)
        requested_cap = self.window_batches * self.batch_gb
        if max_footprint_gb is not None:
            validated_cap = _validate_finite_number("max_footprint_gb", max_footprint_gb, min_val=self.block_gb)
            self.max_footprint_gb = min(validated_cap, hard_ram_cap)
        else:
            self.max_footprint_gb = min(requested_cap, hard_ram_cap)

        self.patterns = [
            np.uint64(0xFFFFFFFFFFFFFFFF),
            np.uint64(0xFFFFDF87873AF040),
            np.uint64(0xFFFF808FD6286258),
            np.uint64(0xFFFF9889F6F1C038),
        ]
        enable_privileges()
        self.bad_pfns: Set[int] = get_existing_bad_pfns()
        self._active_blocks: Set[int] = set()
        self.pinned_blocks: List[int] = []
        self._pinned_page_vas: Dict[int, Set[int]] = {}
        self._posix_mmaps: Dict[int, mmap.mmap] = {}
        self.total_flips_caught: int = 0
        self.newly_isolated_pfns: Set[int] = set()

    def stop(self) -> None:
        """Signal the hunter loop to stop immediately and clean up allocated test buffers."""
        self._stop_event.set()

    def _alloc_block(self) -> Optional[int]:
        if IS_WINDOWS and kernel32 is not None:
            base_va = kernel32.VirtualAlloc(None, self.block_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
            if not base_va:
                return None
            addr = int(base_va)
            if (addr & (PAGE_SIZE - 1)) != 0:
                kernel32.VirtualFree(addr, 0, MEM_RELEASE)
                return None
            with self._blocks_lock:
                self._active_blocks.add(addr)
            return addr
        try:
            mm_obj = mmap.mmap(-1, self.block_sz)
            addr = ctypes.addressof(ctypes.c_char.from_buffer(mm_obj))
            if (addr & (PAGE_SIZE - 1)) != 0:
                mm_obj.close()
                return None
            with self._blocks_lock:
                self._posix_mmaps[addr] = mm_obj
                self._active_blocks.add(addr)
            return addr
        except Exception:
            return None

    def _free_block(self, base_va: int) -> None:
        """Idempotently release an active (unpinned) block."""
        with self._blocks_lock:
            if base_va not in self._active_blocks:
                return
            self._active_blocks.discard(base_va)
            mm_obj = self._posix_mmaps.pop(base_va, None)

        if IS_WINDOWS and kernel32 is not None:
            kernel32.VirtualFree(base_va, 0, MEM_RELEASE)
            return
        if mm_obj is not None:
            try:
                mm_obj.close()
            except Exception:
                pass

    def _lock_page(self, page_va: int) -> bool:
        aligned_va = page_va & ~(PAGE_SIZE - 1)
        if IS_WINDOWS and kernel32 is not None:
            return bool(kernel32.VirtualLock(aligned_va, PAGE_SIZE))
        if _libc is not None:
            try:
                return int(_libc.mlock(ctypes.c_void_p(aligned_va), PAGE_SIZE)) == 0
            except Exception:
                return False
        return False

    def _unlock_page(self, page_va: int) -> None:
        aligned_va = page_va & ~(PAGE_SIZE - 1)
        if IS_WINDOWS and kernel32 is not None:
            try:
                kernel32.VirtualUnlock(aligned_va, PAGE_SIZE)
            except Exception:
                pass
        elif _libc is not None:
            try:
                _libc.munlock(ctypes.c_void_p(aligned_va), PAGE_SIZE)
            except Exception:
                pass

    def release_all_active_blocks(self) -> int:
        """Release every unpinned active allocation block safely (idempotent, leak-proof)."""
        with self._blocks_lock:
            remaining = list(self._active_blocks)
        for base_va in remaining:
            self._free_block(base_va)
        return len(remaining)

    def release_pinned_blocks(self) -> int:
        """Unlock and release all pinned faulty blocks (for explicit cleanup or test teardown)."""
        with self._blocks_lock:
            blocks = list(self.pinned_blocks)
            self.pinned_blocks.clear()
            pinned_pages = dict(self._pinned_page_vas)
            self._pinned_page_vas.clear()

        for base_va in blocks:
            for page_va in pinned_pages.get(base_va, ()):
                self._unlock_page(page_va)
            if IS_WINDOWS and kernel32 is not None:
                kernel32.VirtualFree(base_va, 0, MEM_RELEASE)
            else:
                with self._blocks_lock:
                    mm_obj = self._posix_mmaps.pop(base_va, None)
                if mm_obj is not None:
                    try:
                        mm_obj.close()
                    except Exception:
                        pass
        return len(blocks)

    def _emit_stats(self, cycle: int, active_batches: int, active_gb: float, phase: str, soak_progress: float = 0.0) -> None:
        if self.on_stats:
            try:
                self.on_stats({
                    "cycle": cycle,
                    "active_batches": active_batches,
                    "active_gb": active_gb,
                    "total_flips": self.total_flips_caught,
                    "bad_pfns_count": len(self.bad_pfns),
                    "newly_isolated_count": len(self.newly_isolated_pfns),
                    "pinned_count": len(self.pinned_blocks),
                    "phase": sanitize_log_text(phase),
                    "soak_progress": soak_progress,
                })
            except Exception:
                pass

    def log(self, msg: str) -> None:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {sanitize_log_text(msg)}"
        with self._log_lock:
            if sys.stdout is not None:
                try:
                    print(line, flush=True)
                except UnicodeEncodeError:
                    try:
                        enc = getattr(sys.stdout, "encoding", None) or "ascii"
                        safe_line = line.encode(enc, errors="replace").decode(enc, errors="replace")
                        print(safe_line, flush=True)
                    except Exception:
                        pass
                except Exception:
                    pass
            if self.log_file:
                try:
                    with open(self.log_file, "a", encoding="utf-8", errors="replace") as f:
                        f.write(line + "\n")
                except Exception:
                    pass
        if self.on_log:
            try:
                self.on_log(line)
            except Exception:
                pass

    def inspect_and_free_block(self, base_va: int, expected_val: np.uint64, label: str) -> int:
        arr = np.ctypeslib.as_array((ctypes.c_uint64 * self.qwords_per_block).from_address(base_va))
        mismatch_indices = np.flatnonzero(arr != expected_val)
        flips = int(len(mismatch_indices))
        if flips == 0:
            del arr
            self._free_block(base_va)
            return 0

        self.total_flips_caught += flips

        # Collect ALL unique bad 4KB pages across the entire block (not truncated to first 64 qwords)
        unique_page_offsets = np.unique((mismatch_indices.astype(np.uint64) * np.uint64(8)) >> np.uint64(12))
        bad_page_vas: Set[int] = set()
        locked_pages: Set[int] = set()
        lock_failures = 0
        for p_idx in unique_page_offsets[:MAX_BAD_PAGES_PER_BLOCK]:
            page_va = (base_va + int(p_idx) * PAGE_SIZE) & ~(PAGE_SIZE - 1)
            bad_page_vas.add(page_va)
            if self._lock_page(page_va):
                locked_pages.add(page_va)
            else:
                lock_failures += 1

        flip_details: List[Tuple[int, int, int, int, int]] = []
        for m_idx in mismatch_indices[:64]:
            actual_val = int(arr[m_idx])
            diff = actual_val ^ int(expected_val)
            byte_off = int(m_idx) * 8
            bad_va = base_va + byte_off
            page_va = bad_va & ~(PAGE_SIZE - 1)
            flip_details.append((byte_off, actual_val, diff, bad_va, page_va))

        del arr

        pfn_map = resolve_vas_to_pfns(bad_page_vas)
        newly_caught_set: Set[int] = set()
        for offset, actual_val, diff, bad_va, page_va in flip_details:
            pfn = pfn_map.get(page_va)
            pfn_str = f"0x{pfn:X} (PhysAddr 0x{pfn << 12:012X})" if pfn is not None else "Unknown"
            self.log(f"  [!] BIT FLIP CAUGHT in {label}, offset 0x{offset:X} (page_offset=0x{offset & 0xFFF:03X}):")
            self.log(f"      Expected: 0x{int(expected_val):016X}")
            self.log(f"      Actual  : 0x{actual_val:016X} (XOR=0x{diff:016X})")
            self.log(f"      VA      : 0x{bad_va:016X} -> Physical PFN: {pfn_str}")

        for page_va in sorted(bad_page_vas):
            pfn = pfn_map.get(page_va)
            if pfn is not None:
                newly_caught_set.add(pfn)
                self.newly_isolated_pfns.add(pfn)

        newly_caught = sorted(newly_caught_set)
        if newly_caught:
            updated_set, bcd_msg = update_bcd_badmemory(newly_caught, include_row_twins=self.include_row_twins)
            self.bad_pfns = updated_set
            self.log(
                f"  [BCD UPDATED] Isolated {[hex(x) for x in newly_caught]} "
                f"(total isolated PFNs: {len(self.bad_pfns)}) | {bcd_msg}"
            )
        else:
            self.log(
                f"  [!] Could not resolve hardware PFN for {len(bad_page_vas)} faulty page(s) "
                "(Administrator privileges / Superfetch required on Windows)."
            )

        if lock_failures > 0:
            self.log(
                f"  [WARN] VirtualLock/mlock could not lock {lock_failures}/{len(bad_page_vas)} bad page(s) "
                "(check Administrator/SeLockMemoryPrivilege or working set quota)."
            )

        if len(self.pinned_blocks) >= MAX_PINNED_BLOCKS:
            for page_va in locked_pages:
                self._unlock_page(page_va)
            self._free_block(base_va)
            self.log(
                f"  [WARN] Pinned block cap ({MAX_PINNED_BLOCKS}) reached; released {label} after recording PFNs."
            )
            return flips

        if IS_WINDOWS and kernel32 is not None:
            for span_va, span_len in compute_decommit_spans(base_va, self.block_sz, bad_page_vas):
                kernel32.VirtualFree(span_va, span_len, MEM_DECOMMIT)

        with self._blocks_lock:
            self._active_blocks.discard(base_va)
            self.pinned_blocks.append(base_va)
            self._pinned_page_vas[base_va] = locked_pages

        self.log(
            f"  [PINNED] Locked {len(locked_pages)}/{len(bad_page_vas)} bad 4KB page(s) in RAM "
            f"and decommitted healthy pages of {label}."
        )
        return flips

    def run(self, max_cycles: Optional[int] = None) -> Set[int]:
        if max_cycles is not None and (isinstance(max_cycles, bool) or not isinstance(max_cycles, int) or max_cycles < 0):
            raise ValueError(f"max_cycles must be a non-negative integer or None, got {max_cycles!r}")
        if max_cycles == 0:
            max_cycles = None

        fifo_queue: List[Tuple[int, List[Tuple[int, np.uint64]]]] = []
        cycle = 0
        self.log(
            f"=== Started BadPageHunter (Window={self.window_batches}x{self.batch_gb}GB, "
            f"HardCap={self.max_footprint_gb:.2f}GB, MinAvailFloor={self.min_avail_gb}GB, "
            f"Soak={self.soak_seconds}s, ExistingBadPFNs={len(self.bad_pfns)}) ==="
        )
        try:
            while not self._stop_event.is_set() and (max_cycles is None or cycle < max_cycles):
                cycle += 1
                _, avail_gb, load = get_memory_status()

                while not self._stop_event.is_set() and (
                    len(fifo_queue) >= self.window_batches
                    or (len(fifo_queue) > 0 and avail_gb - self.batch_gb < self.min_avail_gb)
                ):
                    old_cycle, old_blocks = fifo_queue.pop(0)
                    active_blocks = sum(len(b) for _, b in fifo_queue)
                    self._emit_stats(
                        cycle, len(fifo_queue), active_blocks * self.block_gb, f"Verifying Batch c{old_cycle}"
                    )
                    flips = 0
                    for blk_i, (base_va, pat) in enumerate(old_blocks):
                        if self._stop_event.is_set():
                            # Release remaining blocks in this popped batch cleanly
                            for rem_va, _ in old_blocks[blk_i:]:
                                self._free_block(rem_va)
                            break
                        flips += self.inspect_and_free_block(base_va, pat, f"c{old_cycle}.{blk_i}")
                    _, avail_gb, load = get_memory_status()
                    self.log(
                        f"[Cycle {cycle}] Verified & released Batch c{old_cycle}: "
                        f"flips={flips}, TotalBadPFNs={len(self.bad_pfns)}, Pinned={len(self.pinned_blocks)} | "
                        f"AvailPhys={avail_gb:.2f}GB (Load={load}%)"
                    )

                if self._stop_event.is_set():
                    break

                pat = self.patterns[cycle % len(self.patterns)]
                inv_pat = np.uint64(~pat)
                new_blocks: List[Tuple[int, np.uint64]] = []
                stopped_by_floor = False
                for blk_idx in range(self.blocks_per_batch):
                    if self._stop_event.is_set():
                        break
                    _, avail_now, _ = get_memory_status()
                    if avail_now - self.block_gb < self.min_avail_gb:
                        stopped_by_floor = True
                        break
                    active_blocks_now = sum(len(b) for _, b in fifo_queue) + len(new_blocks)
                    if (active_blocks_now + 1) * self.block_gb > self.max_footprint_gb + 1e-6:
                        break
                    base_va = self._alloc_block()
                    if not base_va:
                        break
                    arr = np.ctypeslib.as_array((ctypes.c_uint64 * self.qwords_per_block).from_address(base_va))
                    arr.fill(inv_pat)
                    arr.fill(pat)
                    del arr
                    new_blocks.append((base_va, pat))
                    active_blocks = active_blocks_now + 1
                    self._emit_stats(
                        cycle,
                        len(fifo_queue) + 1,
                        active_blocks * self.block_gb,
                        f"Allocating Batch c{cycle} ({blk_idx + 1}/{self.blocks_per_batch})",
                    )
                    self._stop_event.wait(0.03)

                if new_blocks:
                    fifo_queue.append((cycle, new_blocks))
                    _, avail_after, load_after = get_memory_status()
                    self.log(
                        f"[Cycle {cycle}] Queued Batch c{cycle} "
                        f"({len(new_blocks) * self.block_gb:.2f}GB, pat=0x{int(pat):016X}). "
                        f"ActiveWindow={len(fifo_queue)} batches | AvailPhys={avail_after:.2f}GB (Load={load_after}%)"
                    )
                elif stopped_by_floor and not fifo_queue:
                    _, avail_after, load_after = get_memory_status()
                    self.log(
                        f"[Cycle {cycle}] [Safety Guard] Available RAM ({avail_after:.2f}GB, Load={load_after}%) "
                        f"below MinAvailFloor ({self.min_avail_gb:.2f}GB) + block ({self.block_gb:.2f}GB); "
                        "skipping allocation to prevent OOM."
                    )

                active_blocks = sum(len(b) for _, b in fifo_queue)
                active_gb = active_blocks * self.block_gb
                soak_start = time.monotonic()
                while not self._stop_event.is_set():
                    elapsed = time.monotonic() - soak_start
                    if elapsed >= self.soak_seconds:
                        break
                    pct = min(100.0, (elapsed / max(0.1, self.soak_seconds)) * 100.0)
                    self._emit_stats(
                        cycle,
                        len(fifo_queue),
                        active_gb,
                        f"Charge-Retention Soak ({elapsed:.1f}s / {self.soak_seconds:.1f}s)",
                        soak_progress=pct,
                    )
                    self._stop_event.wait(min(0.1, max(0.01, self.soak_seconds - elapsed)))
        except KeyboardInterrupt:
            self.log("Interrupted by user. Cleaning up healthy test buffers...")
        finally:
            if self._stop_event.is_set():
                self.log("Stopping BadPageHunter and releasing healthy test buffers...")
            released = self.release_all_active_blocks()
            fifo_queue.clear()
            self._emit_stats(cycle, 0, 0.0, "Stopped", soak_progress=0.0)
            self.log(
                f"=== BadPageHunter stopped. Released {released} active test buffer(s); "
                f"{len(self.pinned_blocks)} faulty block(s) remain pinned. ==="
            )
        return self.bad_pfns

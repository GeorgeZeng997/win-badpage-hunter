import ctypes
import os
import struct
import sys
from typing import Dict, Iterable, List, Set, Tuple

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
IS_MACOS = sys.platform == "darwin"

MAX_VALID_PFN = (1 << 40) - 1  # 52-bit physical address space cap (4 PiB)

STATUS_SUCCESS = 0x00000000
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
STATUS_INVALID_PARAMETER = 0xC000000D
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_PRIVILEGE_NOT_HELD = 0xC0000061
STATUS_INVALID_PARAMETER_2 = 0xC00000F0

CM_RESOURCE_TYPE_MEMORY = 3
CM_RESOURCE_TYPE_MEMORY_LARGE = 7

# PF_PFN_PRIO_REQUEST header sizes: Win11 24H2 (0xC0) and Win10/older Win11 (0x88)
SUPERFETCH_HEADER_SIZES = (0xC0, 0x88)

if IS_WINDOWS:
    from ctypes import wintypes
    import winreg

    ntdll = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32")

    SE_LOCK_MEMORY_PRIVILEGE = 4
    SE_PROFILE_SINGLE_PROCESS_PRIVILEGE = 13
    SE_DEBUG_PRIVILEGE = 20

    SYSTEM_SUPERFETCH_INFORMATION = 79
    SUPERFETCH_VERSION = 45
    SUPERFETCH_MAGIC = 0x6B756843  # 'Chuk'
    SUPERFETCH_PFN_QUERY = 6

    class SUPERFETCH_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Version", wintypes.ULONG),
            ("Magic", wintypes.ULONG),
            ("InfoClass", wintypes.ULONG),
            ("Pad0", wintypes.ULONG),
            ("Data", ctypes.c_void_p),
            ("Length", wintypes.ULONG),
            ("Pad1", wintypes.ULONG),
        ]

    ntdll.RtlAdjustPrivilege.argtypes = [
        wintypes.ULONG,
        wintypes.BOOLEAN,
        wintypes.BOOLEAN,
        ctypes.POINTER(wintypes.BOOLEAN),
    ]
    ntdll.RtlAdjustPrivilege.restype = ctypes.c_uint32

    ntdll.NtQuerySystemInformation.argtypes = [
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.ULONG),
    ]
    ntdll.NtQuerySystemInformation.restype = ctypes.c_uint32
else:
    ntdll = None
    kernel32 = None


def classify_pfn_status(ntstatus: int, u1: int, va: int) -> str:
    """
    Classify a single Superfetch/_MMPFN query result tuple into one of:
      - "EXCISED": Frame was excised by winload.efi {badmemory} (or Linux KPF_HWPOISON/NOPAGE)
      - "STAGED": Frame is currently active in MmPhysicalMemoryBlock (reboot pending)
      - "PRIVILEGE_REQUIRED": Insufficient privileges to query _MMPFN (non-admin)
      - "QUERY_ERROR": Unexpected NTSTATUS error returned by kernel
    """
    st = ntstatus & 0xFFFFFFFF
    if st == STATUS_INVALID_PARAMETER_2:
        return "EXCISED"
    if st in (STATUS_PRIVILEGE_NOT_HELD, STATUS_ACCESS_DENIED):
        return "PRIVILEGE_REQUIRED"
    if st != STATUS_SUCCESS:
        return "QUERY_ERROR"
    if u1 == 0 and va <= 2:
        return "EXCISED"
    return "STAGED"


def parse_cm_resource_list_memory(raw_bytes: bytes) -> List[Tuple[int, int, float]]:
    """
    Safely parse a Windows Registry CM_RESOURCE_LIST (.Translated) binary blob into
    (start_pfn, end_pfn, size_mb) tuples with full bounds and resource-type validation.
    """
    if not raw_bytes or len(raw_bytes) < 20:
        return []
    cnt = struct.unpack_from("<I", raw_bytes, 16)[0]
    max_possible = (len(raw_bytes) - 20) // 20
    safe_cnt = min(cnt, max_possible, 65536)

    off = 20
    ranges: List[Tuple[int, int, float]] = []
    for _ in range(safe_cnt):
        if off + 20 > len(raw_bytes):
            break
        rtype, _share, flags = struct.unpack_from("<BBH", raw_bytes, off)
        start_phys, length_raw = struct.unpack_from("<QI", raw_bytes, off + 4)
        off += 20

        if rtype not in (CM_RESOURCE_TYPE_MEMORY, CM_RESOURCE_TYPE_MEMORY_LARGE):
            continue
        if rtype == CM_RESOURCE_TYPE_MEMORY_LARGE:
            if flags & 0x0200:
                byte_len = length_raw << 8
            elif flags & 0x0400:
                byte_len = length_raw << 16
            elif flags & 0x0800:
                byte_len = length_raw << 32
            else:
                byte_len = length_raw
        else:
            if flags & 0x0200:
                byte_len = length_raw << 8
            elif flags & 0x0400:
                byte_len = length_raw << 16
            elif flags & 0x0800:
                byte_len = length_raw << 32
            else:
                byte_len = length_raw

        start_pfn = start_phys >> 12
        npages = byte_len >> 12
        if npages > 0 and start_pfn <= MAX_VALID_PFN:
            end_pfn = min(MAX_VALID_PFN + 1, start_pfn + npages)
            if end_pfn > start_pfn:
                ranges.append((start_pfn, end_pfn, ((end_pfn - start_pfn) * 4096) / (1024 * 1024)))
    return ranges


def parse_linux_iomem_ranges(iomem_text: str) -> List[Tuple[int, int, float]]:
    """Parse Linux /proc/iomem 'System RAM' entries into (start_pfn, end_pfn, size_mb) tuples."""
    ranges: List[Tuple[int, int, float]] = []
    for line in iomem_text.splitlines():
        if "System RAM" not in line or ":" not in line:
            continue
        addr_part = line.split(":", 1)[0].strip()
        if "-" not in addr_part:
            continue
        try:
            s_hex, e_hex = addr_part.split("-", 1)
            start_phys = int(s_hex.strip(), 16)
            end_phys = int(e_hex.strip(), 16) + 1
        except ValueError:
            continue
        if end_phys > start_phys:
            s_pfn = start_phys >> 12
            e_pfn = end_phys >> 12
            if e_pfn > s_pfn:
                ranges.append((s_pfn, e_pfn, (end_phys - start_phys) / (1024 * 1024)))
    return ranges


def enable_privileges() -> Dict[int, int]:
    """Enable SeProfileSingleProcessPrivilege, SeLockMemoryPrivilege, and SeDebugPrivilege on Windows."""
    if not IS_WINDOWS or ntdll is None:
        return {}
    results: Dict[int, int] = {}
    for priv in (SE_PROFILE_SINGLE_PROCESS_PRIVILEGE, SE_LOCK_MEMORY_PRIVILEGE, SE_DEBUG_PRIVILEGE):
        try:
            old_priv = wintypes.BOOLEAN(0)
            status = ntdll.RtlAdjustPrivilege(priv, True, False, ctypes.byref(old_priv)) & 0xFFFFFFFF
            results[priv] = status
        except Exception:
            results[priv] = STATUS_ACCESS_DENIED
    return results


def get_kernel_physical_memory_ranges() -> List[Tuple[int, int, float]]:
    """
    Read active physical memory PFN ranges:
    - Windows: HKLM\\HARDWARE\\RESOURCEMAP\\System Resources\\Physical Memory\\.Translated
    - Linux: /proc/iomem ("System RAM") or /proc/meminfo fallback
    - macOS: sysconf SC_PHYS_PAGES * SC_PAGE_SIZE
    Returns a list of (start_pfn, end_pfn, size_mb).
    """
    if IS_WINDOWS:
        key_path = r"HARDWARE\RESOURCEMAP\System Resources\Physical Memory"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                val, _ = winreg.QueryValueEx(key, ".Translated")
        except OSError:
            return []
        if not isinstance(val, (bytes, bytearray)):
            return []
        return parse_cm_resource_list_memory(bytes(val))

    if IS_LINUX:
        ranges: List[Tuple[int, int, float]] = []
        try:
            with open("/proc/iomem", "r", encoding="utf-8", errors="ignore") as f:
                ranges = parse_linux_iomem_ranges(f.read())
        except Exception:
            pass
        if not ranges:
            try:
                with open("/proc/meminfo", "r", encoding="utf-8") as f:
                    for line in f:
                        if line.startswith("MemTotal:"):
                            kb = int(line.split()[1])
                            pages = kb // 4
                            if pages > 0:
                                ranges.append((0, pages, kb / 1024.0))
                            break
            except Exception:
                pass
        return ranges

    # macOS / POSIX fallback
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_sz = os.sysconf("SC_PAGE_SIZE")
        total_bytes = pages * page_sz
        total_4k_pages = total_bytes >> 12
        return [(0, total_4k_pages, total_bytes / (1024 * 1024))] if total_4k_pages > 0 else []
    except Exception:
        return []


def resolve_vas_to_pfns(target_page_vas: Iterable[int]) -> Dict[int, int]:
    """
    Translate 4KB page-aligned user-mode virtual addresses to hardware Page Frame Numbers (PFNs):
    - Windows: NtQuerySystemInformation(SystemSuperfetchInformation=79, SuperfetchPfnQuery=6)
      with automatic header-size detection (Win11 24H2 0xC0 / Win10 0x88)
    - Linux: /proc/self/pagemap (bits 0..54 when bit 63 page-present is set)
    """
    remaining: Set[int] = {
        va & ~0xFFF
        for va in target_page_vas
        if isinstance(va, int) and not isinstance(va, bool) and 0 <= va <= 0xFFFFFFFFFFFFFFFF
    }
    found: Dict[int, int] = {}
    if not remaining:
        return found

    if IS_WINDOWS and ntdll is not None:
        enable_privileges()
        chunk = 65536
        ret_len = wintypes.ULONG(0)
        ranges = get_kernel_physical_memory_ranges()
        if not ranges:
            return found

        header_idx = 0
        header_sz = SUPERFETCH_HEADER_SIZES[header_idx]
        buf = ctypes.create_string_buffer(header_sz + 24 * chunk)
        pfn_arr = ctypes.cast(ctypes.byref(buf, header_sz), ctypes.POINTER(ctypes.c_uint64 * (3 * chunk))).contents

        for start_pfn, end_pfn, _ in ranges:
            cur = start_pfn
            while cur < end_pfn and remaining:
                n = min(chunk, end_pfn - cur)
                ctypes.memset(buf, 0, header_sz)
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[0] = 1  # Version = 1
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[1] = 1  # RequestFlags = 1
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint64))[1] = n  # PfnCount = n
                for i in range(n):
                    pfn_arr[i * 3 + 0] = 0
                    pfn_arr[i * 3 + 1] = cur + i
                    pfn_arr[i * 3 + 2] = 0

                sf = SUPERFETCH_INFORMATION(
                    Version=SUPERFETCH_VERSION,
                    Magic=SUPERFETCH_MAGIC,
                    InfoClass=SUPERFETCH_PFN_QUERY,
                    Data=ctypes.cast(buf, ctypes.c_void_p),
                    Length=header_sz + 24 * n,
                )
                st = ntdll.NtQuerySystemInformation(
                    SYSTEM_SUPERFETCH_INFORMATION,
                    ctypes.byref(sf),
                    ctypes.sizeof(sf),
                    ctypes.byref(ret_len),
                ) & 0xFFFFFFFF

                if st == STATUS_INFO_LENGTH_MISMATCH and header_idx + 1 < len(SUPERFETCH_HEADER_SIZES):
                    header_idx += 1
                    header_sz = SUPERFETCH_HEADER_SIZES[header_idx]
                    buf = ctypes.create_string_buffer(header_sz + 24 * chunk)
                    pfn_arr = ctypes.cast(
                        ctypes.byref(buf, header_sz), ctypes.POINTER(ctypes.c_uint64 * (3 * chunk))
                    ).contents
                    continue

                if st in (STATUS_ACCESS_DENIED, STATUS_PRIVILEGE_NOT_HELD):
                    return found

                if st == STATUS_SUCCESS:
                    for i in range(n):
                        va_page = int(pfn_arr[i * 3 + 2]) & ~0xFFF
                        if va_page in remaining:
                            pfn = cur + i
                            found[va_page] = pfn
                            remaining.remove(va_page)
                            if not remaining:
                                break
                cur += n
        return found

    if IS_LINUX and os.path.exists("/proc/self/pagemap"):
        try:
            with open("/proc/self/pagemap", "rb") as f:
                for va_page in list(remaining):
                    vpn = va_page >> 12
                    if vpn < 0:
                        continue
                    f.seek(vpn * 8)
                    raw = f.read(8)
                    if len(raw) == 8:
                        entry = struct.unpack("<Q", raw)[0]
                        present = (entry >> 63) & 1
                        pfn = entry & ((1 << 55) - 1)
                        if present and 0 < pfn <= MAX_VALID_PFN:
                            found[va_page] = pfn
        except Exception:
            pass
    return found


def query_pfn_database_status(pfns: List[int]) -> List[Tuple[int, int, int, int]]:
    """
    Query kernel page frame status for each PFN in `pfns`.
    Returns a list of (pfn, ntstatus, u1, va) tuples.
    - Windows: STATUS_INVALID_PARAMETER_2 (0xC00000F0) indicates excised by winload.efi {badmemory}.
    - Linux: checks /proc/kpageflags for KPF_HWPOISON (bit 19) or KPF_NOPAGE (bit 20).
    """
    if not pfns:
        return []

    if IS_WINDOWS and ntdll is not None:
        enable_privileges()
        header_idx = 0
        header_sz = SUPERFETCH_HEADER_SIZES[header_idx]
        buf_sz = header_sz + 24
        buf = ctypes.create_string_buffer(buf_sz)
        pfn_arr = ctypes.cast(ctypes.byref(buf, header_sz), ctypes.POINTER(ctypes.c_uint64 * 3)).contents
        ret_len = wintypes.ULONG(0)

        records: List[Tuple[int, int, int, int]] = []
        for p in pfns:
            if isinstance(p, bool) or not isinstance(p, int) or p < 0 or p > MAX_VALID_PFN:
                records.append((p if isinstance(p, int) else -1, STATUS_INVALID_PARAMETER, 0, 0))
                continue

            while True:
                ctypes.memset(buf, 0, buf_sz)
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[0] = 1
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[1] = 1
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint64))[1] = 1
                pfn_arr[1] = p

                sf = SUPERFETCH_INFORMATION(
                    Version=SUPERFETCH_VERSION,
                    Magic=SUPERFETCH_MAGIC,
                    InfoClass=SUPERFETCH_PFN_QUERY,
                    Data=ctypes.cast(buf, ctypes.c_void_p),
                    Length=buf_sz,
                )
                st = ntdll.NtQuerySystemInformation(
                    SYSTEM_SUPERFETCH_INFORMATION,
                    ctypes.byref(sf),
                    ctypes.sizeof(sf),
                    ctypes.byref(ret_len),
                ) & 0xFFFFFFFF

                if st == STATUS_INFO_LENGTH_MISMATCH and header_idx + 1 < len(SUPERFETCH_HEADER_SIZES):
                    header_idx += 1
                    header_sz = SUPERFETCH_HEADER_SIZES[header_idx]
                    buf_sz = header_sz + 24
                    buf = ctypes.create_string_buffer(buf_sz)
                    pfn_arr = ctypes.cast(ctypes.byref(buf, header_sz), ctypes.POINTER(ctypes.c_uint64 * 3)).contents
                    continue
                break

            records.append((p, st, int(pfn_arr[0]), int(pfn_arr[2])))
        return records

    if IS_LINUX and os.path.exists("/proc/kpageflags"):
        records = []
        try:
            with open("/proc/kpageflags", "rb") as f:
                for p in pfns:
                    if isinstance(p, bool) or not isinstance(p, int) or p < 0 or p > MAX_VALID_PFN:
                        records.append((p if isinstance(p, int) else -1, STATUS_INVALID_PARAMETER, 0, 0))
                        continue
                    f.seek(p * 8)
                    raw = f.read(8)
                    if len(raw) == 8:
                        flags = struct.unpack("<Q", raw)[0]
                        # KPF_HWPOISON (bit 19) or KPF_NOPAGE (bit 20)
                        if flags & ((1 << 19) | (1 << 20)):
                            records.append((p, STATUS_INVALID_PARAMETER_2, 0, 0))
                        else:
                            records.append((p, STATUS_SUCCESS, flags, 1))
                    else:
                        records.append((p, STATUS_INVALID_PARAMETER_2, 0, 0))
            return records
        except Exception:
            pass

    return [
        (
            p if isinstance(p, int) else -1,
            STATUS_INVALID_PARAMETER if (isinstance(p, bool) or not isinstance(p, int) or p < 0 or p > MAX_VALID_PFN) else STATUS_SUCCESS,
            1,
            1,
        )
        for p in pfns
    ]

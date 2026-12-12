import ctypes
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import __version__

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if IS_WINDOWS else 0
BCDEDIT_TIMEOUT_SEC = 15.0

# x86_64 physical address space max is 52 bits -> 40-bit 4KB PFN ceiling (4 PiB)
MAX_VALID_PFN = (1 << 40) - 1
# Safe margin under Windows CreateProcess 32,767-character command line cap
MAX_BCDEDIT_CMD_CHARS = 30000

# Strict token grammar: unsigned hex (0x...) or unsigned decimal only — zero shell/flag injection surface
_PFN_TOKEN_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]{1,10}|[0-9]{1,13})$")
_UNSAFE_PATH_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def validate_pfn(value: Any) -> int:
    """Validate a single Page Frame Number (PFN) integer strictly."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Invalid PFN type {type(value).__name__}: expected unsigned integer")
    if value < 0 or value > MAX_VALID_PFN:
        raise ValueError(f"PFN {value} out of valid 40-bit range [0, 0x{MAX_VALID_PFN:x}]")
    return value


def parse_pfn_token(token: str) -> int:
    """Parse a single PFN string token (unsigned hex '0x...' or decimal) with anti-injection validation."""
    if not isinstance(token, str):
        raise ValueError(f"Expected string PFN token, got {type(token).__name__}")
    cleaned = token.strip()
    if not cleaned or not _PFN_TOKEN_RE.match(cleaned):
        raise ValueError(
            f"Invalid PFN token {token!r}: expected unsigned hex (e.g. 0x2c008d) or decimal integer"
        )
    return validate_pfn(int(cleaned, 0))


def parse_pfn_tokens(tokens: Iterable[str]) -> List[int]:
    """Parse, validate, deduplicate, and sort an iterable of PFN string tokens."""
    return sorted({parse_pfn_token(tok) for tok in tokens})


def validate_and_normalize_pfns(pfns: Iterable[int]) -> List[int]:
    """Validate every PFN in `pfns`, deduplicate, and return sorted ascending integers."""
    return sorted({validate_pfn(p) for p in pfns})


def _validate_safe_file_path(path: str, *, for_bcdedit: bool = False) -> str:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Backup/store file path must be a non-empty string")
    if _UNSAFE_PATH_CHARS_RE.search(path):
        raise ValueError("File path contains illegal control or NUL characters")
    norm = os.path.abspath(path.strip())
    if for_bcdedit and (norm.startswith("/") or norm.startswith("-")):
        raise ValueError(f"Refusing ambiguous switch-like path for bcdedit: {norm!r}")
    return norm


def _atomic_write_json(path: str, payload: Dict[str, Any]) -> None:
    """Atomically write JSON via same-directory temp file + os.replace to prevent partial-write corruption."""
    target = _validate_safe_file_path(path)
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".badpage_tmp_", suffix=".json", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def build_bcdedit_commands(pfns: Iterable[int], *, include_row_twins: bool = False) -> List[List[str]]:
    """
    Construct validated, deduplicated, injection-proof argv lists for Windows bcdedit {badmemory}.
    Returns an empty list if `pfns` is empty.
    """
    normalized = validate_and_normalize_pfns(pfns)
    if not normalized:
        return []
    if include_row_twins:
        normalized = sorted(infer_dram_row_twins(normalized))
    hex_list = [f"0x{p:x}" for p in normalized]
    return [
        ["bcdedit", "/set", "{badmemory}", "badmemorylist"] + hex_list,
        ["bcdedit", "/set", "{badmemory}", "badmemoryaccess", "no"],
        ["bcdedit", "/set", "{globalsettings}", "badmemoryaccess", "no"],
    ]


def check_bcdedit_cmd_length(argv: List[str]) -> bool:
    """Return True if the formatted command line fits safely under Windows CreateProcess 32 KB cap."""
    return len(" ".join(argv)) <= MAX_BCDEDIT_CMD_CHARS


def format_bcdedit_command(pfns: Iterable[int], *, include_row_twins: bool = False) -> Tuple[str, bool]:
    """
    Format the primary `bcdedit /set {badmemory} badmemorylist ...` preview command.
    Returns (command_string, exceeds_win32_cli_limit).
    """
    cmds = build_bcdedit_commands(pfns, include_row_twins=include_row_twins)
    if not cmds:
        return "", False
    cmd_str = " ".join(cmds[0])
    return cmd_str, len(cmd_str) > MAX_BCDEDIT_CMD_CHARS


def _posix_store_path() -> str:
    base = os.path.expanduser("~/.config/win-badpage-hunter")
    os.makedirs(base, exist_ok=True)
    return os.path.join(base, "isolated_pfns.json")


def _run_bcdedit(args: List[str], timeout: float = BCDEDIT_TIMEOUT_SEC) -> Tuple[int, str]:
    try:
        res = subprocess.run(
            ["bcdedit"] + args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
            shell=False,
        )
        out = (res.stdout or res.stderr or "").strip()
        return res.returncode, out
    except subprocess.TimeoutExpired:
        return 1, f"bcdedit timed out after {timeout:.0f}s"
    except Exception as exc:
        return 1, str(exc)


def _load_bcd_dll() -> Any:
    """Load native Windows bcd.dll with explicit 64-bit ctypes prototypes."""
    from ctypes import wintypes

    bcd = ctypes.WinDLL("bcd.dll")
    bcd.BcdOpenSystemStore.argtypes = [ctypes.POINTER(wintypes.HANDLE)]
    bcd.BcdOpenSystemStore.restype = ctypes.c_uint32
    bcd.BcdCloseStore.argtypes = [wintypes.HANDLE]
    bcd.BcdCloseStore.restype = ctypes.c_uint32
    bcd.BcdOpenObject.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(wintypes.HANDLE)]
    bcd.BcdOpenObject.restype = ctypes.c_uint32
    bcd.BcdCloseObject.argtypes = [wintypes.HANDLE]
    bcd.BcdCloseObject.restype = ctypes.c_uint32
    bcd.BcdGetElementData.argtypes = [
        wintypes.HANDLE,
        wintypes.ULONG,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
    ]
    bcd.BcdGetElementData.restype = ctypes.c_uint32
    bcd.BcdSetElementData.argtypes = [
        wintypes.HANDLE,
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.ULONG,
    ]
    bcd.BcdSetElementData.restype = ctypes.c_uint32
    return bcd


def _write_bcd_dll_pfns(sorted_pfns: List[int]) -> bool:
    """Write badmemorylist directly via native bcd.dll (avoids Windows 32 KB CLI length cap)."""
    if not IS_WINDOWS or not sorted_pfns:
        return False
    try:
        import struct
        from ctypes import wintypes

        normalized = validate_and_normalize_pfns(sorted_pfns)
        bcd = _load_bcd_dll()
        hStore = wintypes.HANDLE()
        if (bcd.BcdOpenSystemStore(ctypes.byref(hStore)) & 0xFFFFFFFF) == 0:
            try:
                guid_badmem = (ctypes.c_ubyte * 16).in_dll(bcd, "GUID_BAD_MEMORY_GROUP")
                hObj = wintypes.HANDLE()
                if (bcd.BcdOpenObject(hStore, ctypes.byref(guid_badmem), ctypes.byref(hObj)) & 0xFFFFFFFF) == 0:
                    try:
                        blob = struct.pack(f"<{len(normalized)}Q", *normalized)
                        st = bcd.BcdSetElementData(hObj, 0x1700000A, blob, len(blob)) & 0xFFFFFFFF
                        if st == 0:
                            _run_bcdedit(["/set", "{badmemory}", "badmemoryaccess", "no"])
                            _run_bcdedit(["/set", "{globalsettings}", "badmemoryaccess", "no"])
                            return True
                    finally:
                        bcd.BcdCloseObject(hObj)
            finally:
                bcd.BcdCloseStore(hStore)
    except Exception:
        pass
    return False


def is_admin() -> bool:
    """Return True if the current process is running with Administrator / root privileges."""
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def get_existing_bad_pfns() -> Set[int]:
    """Read currently configured PFNs in Windows BCD {badmemory} (via native bcd.dll or fallback bcdedit)."""
    if not IS_WINDOWS:
        store = _posix_store_path()
        if os.path.exists(store):
            try:
                with open(store, "r", encoding="utf-8") as f:
                    data = json.load(f)
                raw_items = data.get("pfns", [])
                result: Set[int] = set()
                for item in raw_items:
                    try:
                        result.add(parse_pfn_token(str(item)))
                    except ValueError:
                        pass
                return result
            except Exception:
                return set()
        return set()

    try:
        import struct
        from ctypes import wintypes

        bcd = _load_bcd_dll()
        hStore = wintypes.HANDLE()
        if (bcd.BcdOpenSystemStore(ctypes.byref(hStore)) & 0xFFFFFFFF) == 0:
            try:
                guid_badmem = (ctypes.c_ubyte * 16).in_dll(bcd, "GUID_BAD_MEMORY_GROUP")
                hObj = wintypes.HANDLE()
                if (bcd.BcdOpenObject(hStore, ctypes.byref(guid_badmem), ctypes.byref(hObj)) & 0xFFFFFFFF) == 0:
                    try:
                        sz = wintypes.ULONG(0)
                        bcd.BcdGetElementData(hObj, 0x1700000A, None, ctypes.byref(sz))
                        if sz.value > 0 and sz.value % 8 == 0 and sz.value <= 64 * 1024 * 1024:
                            buf = ctypes.create_string_buffer(sz.value)
                            st = bcd.BcdGetElementData(hObj, 0x1700000A, buf, ctypes.byref(sz)) & 0xFFFFFFFF
                            if st == 0:
                                unpacked = struct.unpack(f"<{sz.value // 8}Q", buf.raw)
                                return {p for p in unpacked if 0 <= p <= MAX_VALID_PFN}
                    finally:
                        bcd.BcdCloseObject(hObj)
            finally:
                bcd.BcdCloseStore(hStore)
    except Exception:
        pass

    rc, stdout = _run_bcdedit(["/enum", "{badmemory}"])
    if rc != 0:
        return set()
    pfns: Set[int] = set()
    in_list = False
    for line in stdout.splitlines():
        low = line.lower()
        if "badmemorylist" in low:
            in_list = True
            parts = line.split()[1:]
            for p in parts:
                try:
                    pfns.add(parse_pfn_token(p))
                except ValueError:
                    pass
        elif in_list:
            if line.startswith(" ") or line.startswith("\t"):
                for p in line.split():
                    try:
                        pfns.add(parse_pfn_token(p))
                    except ValueError:
                        pass
            else:
                in_list = False
    return pfns


def infer_dram_row_twins(pfns: Iterable[int]) -> Set[int]:
    """
    In dual-channel interleaved DDR4/DDR5 architectures, every 8 consecutive 4KB pages
    (Group = PFN >> 3, 32KB) map to the same DRAM row/bank activation cluster where
    page offsets +3 and +5 (hex suffixes 3/5 or B/D) share coupled bitlines.
    """
    validated = validate_and_normalize_pfns(pfns)
    expanded: Set[int] = set(validated)
    for pfn in validated:
        group = pfn >> 3
        twin3 = (group << 3) | 3
        twin5 = (group << 3) | 5
        if twin3 <= MAX_VALID_PFN:
            expanded.add(twin3)
        if twin5 <= MAX_VALID_PFN:
            expanded.add(twin5)
    return expanded


def synthesize_imc_bank_pfns(pfns: Iterable[int], offsets: Tuple[int, ...] = (0, 3, 4, 5, 7)) -> Set[int]:
    """
    Given a seed set of faulty PFNs on an Intel Alder Lake / Raptor Lake dual-channel IMC,
    synthesize the full algebraic family of 8-page groups sharing the same defective DRAM Bank
    and Sub-Array column across active rank prefixes (Group = PFN >> 3):
      b0 = b1 ^ (((b2 & 1) ^ ((b2 >> 3) & 1)) << 3) ^ ((((b2 >> 1) & 1) ^ ((b2 >> 2) & 1) ^ r) << 2)
      where b1 in {0, 1, 2, 3, 8, 9, 10, 11} ((b1 & 4) == 0).
    """
    validated = validate_and_normalize_pfns(pfns)
    for rem in offsets:
        if isinstance(rem, bool) or not isinstance(rem, int) or not (0 <= rem <= 7):
            raise ValueError(f"Invalid 8-page group offset {rem!r}: expected int in [0..7]")
    expanded: Set[int] = set(validated)
    prefixes = {(p >> 15) for p in validated}
    max_b2 = max((((p >> 3) >> 8) & 0xF for p in validated), default=8)
    for pref in prefixes:
        r = (pref >> 7) & 1
        base_grp = pref << 12
        for b2 in range(0, max_b2 + 1):
            bit3 = (b2 & 1) ^ ((b2 >> 3) & 1)
            bit2 = ((b2 >> 1) & 1) ^ ((b2 >> 2) & 1) ^ r
            mask = (bit3 << 3) | (bit2 << 2)
            for b1 in (0, 1, 2, 3, 8, 9, 10, 11):
                b0 = b1 ^ mask
                grp = base_grp | (b2 << 8) | (b1 << 4) | b0
                for rem in offsets:
                    cand = (grp << 3) | rem
                    if cand <= MAX_VALID_PFN:
                        expanded.add(cand)
    return expanded


def analyze_pfn_clusters(pfns: Iterable[int], total_ram_gb: float = 0.0) -> Dict[str, Any]:
    """
    Analyze physical DRAM clustering, 1 GB rank-band locality, +3/+5 row-twin coverage,
    and compute an overall DRAM containment health score (0..100).
    """
    sorted_pfns = validate_and_normalize_pfns(pfns)
    count = len(sorted_pfns)
    if count == 0:
        return {
            "isolated_pages": 0,
            "isolated_kb": 0,
            "isolated_ram_pct": 0.0 if total_ram_gb > 0 else None,
            "contiguous_runs": 0,
            "row_groups_affected": 0,
            "rank_bands_gb": {},
            "missing_row_twins": [],
            "health_score": 100,
            "severity": "CLEAN",
        }

    pfn_set = set(sorted_pfns)
    runs = 1
    for prev, cur in zip(sorted_pfns, sorted_pfns[1:]):
        if cur != prev + 1:
            runs += 1

    row_groups = {p >> 3 for p in sorted_pfns}
    rank_bands: Dict[str, int] = {}
    missing_twins: List[str] = []
    for p in sorted_pfns:
        gb_band = p >> 18  # 1 GiB = 262,144 x 4KB pages (2^18)
        band_key = f"{gb_band}GB..{gb_band + 1}GB"
        rank_bands[band_key] = rank_bands.get(band_key, 0) + 1
        if (p & 7) in (3, 5):
            twin = p ^ 6
            if twin not in pfn_set:
                missing_twins.append(f"0x{twin:x}")

    bands_count = len(rank_bands)
    penalty = min(40, len(row_groups) // 2) + max(0, (bands_count - 2) * 10) + min(20, len(missing_twins) * 2)
    if count > 2048:
        penalty += 25
    score = max(10, 100 - penalty)

    if count <= 256 and bands_count <= 2:
        severity = "CONTAINED_CLUSTER"
    elif count <= 2048 and bands_count <= 6:
        severity = "MULTI_RANK_DECAY"
    else:
        severity = "SEVERE_SCATTER"

    pct_ram = round((count * 4096) / (total_ram_gb * (1024 ** 3)) * 100.0, 6) if total_ram_gb > 0 else None
    return {
        "isolated_pages": count,
        "isolated_kb": count * 4,
        "isolated_ram_pct": pct_ram,
        "contiguous_runs": runs,
        "row_groups_affected": len(row_groups),
        "rank_bands_gb": rank_bands,
        "missing_row_twins": sorted(set(missing_twins)),
        "health_score": score,
        "severity": severity,
    }


def diff_status_snapshots(old_snap: Dict[str, Any], new_snap: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two status snapshots to identify newly isolated PFNs, newly excised frames, and cluster growth."""
    old_pfns = {parse_pfn_token(str(x)) for x in old_snap.get("isolated_pfns_hex", [])}
    new_pfns = {parse_pfn_token(str(x)) for x in new_snap.get("isolated_pfns_hex", [])}

    added = sorted(new_pfns - old_pfns)
    removed = sorted(old_pfns - new_pfns)

    old_excised = {parse_pfn_token(str(x)) for x in old_snap.get("excised_pfns_hex", [])}
    new_excised = {parse_pfn_token(str(x)) for x in new_snap.get("excised_pfns_hex", [])}
    newly_excised = sorted(new_excised - old_excised)

    old_bands = set((old_snap.get("cluster_analysis") or {}).get("rank_bands_gb", {}).keys())
    new_bands = set((new_snap.get("cluster_analysis") or {}).get("rank_bands_gb", {}).keys())
    new_rank_bands = sorted(new_bands - old_bands)

    old_score = int((old_snap.get("cluster_analysis") or {}).get("health_score", 100))
    new_score = int((new_snap.get("cluster_analysis") or {}).get("health_score", 100))

    return {
        "old_isolated_count": len(old_pfns),
        "new_isolated_count": len(new_pfns),
        "added_pfns_hex": [f"0x{p:x}" for p in added],
        "removed_pfns_hex": [f"0x{p:x}" for p in removed],
        "newly_excised_pfns_hex": [f"0x{p:x}" for p in newly_excised],
        "new_rank_bands": new_rank_bands,
        "old_ranges_count": len(old_snap.get("physical_ranges", [])),
        "new_ranges_count": len(new_snap.get("physical_ranges", [])),
        "health_score_delta": new_score - old_score,
        "old_health_score": old_score,
        "new_health_score": new_score,
        "status": "STABLE" if not added else ("EXPANDED_NEW_BAND" if new_rank_bands else "NEW_PAGES_IN_EXISTING_BAND"),
    }


def backup_bcd_badmemory(
    backup_path: str,
    *,
    export_bcd_store_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Create an atomic JSON backup of the current {badmemory} PFN list for safe rollback.
    On Windows, optionally also runs `bcdedit /export <export_bcd_store_path>` for full BCD store backup.
    """
    safe_backup_path = _validate_safe_file_path(backup_path)
    pfns = sorted(get_existing_bad_pfns())
    cmd_str, exceeds_cli = format_bcdedit_command(pfns) if pfns else ("", False)

    payload: Dict[str, Any] = {
        "tool": "win-badpage-hunter",
        "version": __version__,
        "backup_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "platform": sys.platform,
        "count": len(pfns),
        "pfns_hex": [f"0x{p:x}" for p in pfns],
        "pfns_int": pfns,
        "bcdedit_command": cmd_str,
        "exceeds_win32_cli_limit": exceeds_cli,
    }

    if export_bcd_store_path:
        safe_store_path = _validate_safe_file_path(export_bcd_store_path, for_bcdedit=True)
        if IS_WINDOWS:
            if not is_admin():
                payload["bcd_store_export"] = {
                    "path": safe_store_path,
                    "ok": False,
                    "output": "Administrator privileges required for bcdedit /export",
                }
            else:
                parent = os.path.dirname(safe_store_path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                rc, out = _run_bcdedit(["/export", safe_store_path])
                payload["bcd_store_export"] = {
                    "path": safe_store_path,
                    "ok": rc == 0,
                    "output": out,
                }
        else:
            payload["bcd_store_export"] = {
                "path": safe_store_path,
                "ok": False,
                "output": "Native bcdedit /export is only available on Windows",
            }

    _atomic_write_json(safe_backup_path, payload)
    return payload


def _apply_exact_pfn_list(
    sorted_pfns: List[int],
    *,
    existing_pfns: Set[int],
    new_pfns_for_linux_offline: Iterable[int] = (),
) -> Tuple[Set[int], str]:
    """Persist an exact validated sorted PFN list to Windows BCD or POSIX store."""
    if not sorted_pfns:
        ok, msg = clear_bcd_badmemory()
        return (set() if ok else set(existing_pfns)), msg

    target_set = set(sorted_pfns)
    if not IS_WINDOWS:
        store = _posix_store_path()
        _atomic_write_json(store, {"pfns": [f"0x{p:x}" for p in sorted_pfns]})
        offlined = 0
        if IS_LINUX and os.path.exists("/sys/devices/system/memory/soft_offline_page"):
            for p in validate_and_normalize_pfns(new_pfns_for_linux_offline):
                try:
                    with open("/sys/devices/system/memory/soft_offline_page", "w", encoding="utf-8") as sf:
                        sf.write(f"0x{p << 12:x}\n")
                    offlined += 1
                except Exception:
                    pass
        grub_arg = " ".join(f"memmap=4K\\$0x{p << 12:x}" for p in sorted_pfns[:8])
        return target_set, f"Saved {len(target_set)} PFNs (soft-offlined={offlined}). GRUB: {grub_arg}"

    if not is_admin():
        return set(existing_pfns), "Administrator privileges required to modify Windows BCD {badmemory}."

    if _write_bcd_dll_pfns(sorted_pfns):
        return target_set, f"Written {len(sorted_pfns)} PFNs via native bcd.dll (NTSTATUS=0x00000000)"

    cmds = build_bcdedit_commands(sorted_pfns, include_row_twins=False)
    primary_args = cmds[0][1:]
    if not check_bcdedit_cmd_length(cmds[0]):
        return (
            set(existing_pfns),
            f"Refusing bcdedit CLI fallback: {len(sorted_pfns)} PFNs exceed Windows 32 KB command-line cap "
            "and native bcd.dll write did not succeed.",
        )

    rc, out = _run_bcdedit(primary_args)
    if rc != 0:
        return set(existing_pfns), f"bcdedit failed (rc={rc}): {out}"

    _run_bcdedit(cmds[1][1:])
    _run_bcdedit(cmds[2][1:])
    return target_set, out or f"Updated {len(sorted_pfns)} PFNs via bcdedit."


def update_bcd_badmemory(
    new_pfns: Iterable[int],
    include_row_twins: bool = True,
    *,
    dry_run: bool = False,
    backup_path: Optional[str] = None,
) -> Tuple[Set[int], str]:
    """
    Merge new PFNs into Windows BCD {badmemory} badmemorylist (or Linux soft_offline_page + store).
    Supports strict validation, deduplication, dry-run command preview, and pre-write JSON backup.
    Returns (resulting_or_planned_pfns, status_message).
    """
    validated_new = validate_and_normalize_pfns(new_pfns)
    existing = get_existing_bad_pfns()
    pfns: Set[int] = set(existing)
    pfns.update(validated_new)
    if include_row_twins and pfns:
        pfns = infer_dram_row_twins(pfns)

    if not pfns:
        return pfns, "No PFNs to write."

    sorted_pfns = sorted(pfns)
    if dry_run:
        cmd_str, exceeds = format_bcdedit_command(sorted_pfns)
        added_cnt = len(pfns - existing)
        note = " [uses native bcd.dll: exceeds 32KB CLI limit]" if exceeds else ""
        preview = cmd_str if len(cmd_str) <= 240 else (cmd_str[:240] + " ...")
        return (
            pfns,
            f"[DRY-RUN] Would isolate {len(sorted_pfns)} total PFNs (+{added_cnt} new){note}: {preview}",
        )

    if backup_path:
        backup_bcd_badmemory(backup_path)

    return _apply_exact_pfn_list(
        sorted_pfns,
        existing_pfns=existing,
        new_pfns_for_linux_offline=validated_new,
    )


def remove_bcd_badmemory_pfns(
    pfns_to_remove: Iterable[int],
    *,
    dry_run: bool = False,
    backup_path: Optional[str] = None,
) -> Tuple[Set[int], str]:
    """
    Remove specific PFNs from Windows BCD {badmemory} badmemorylist.
    Returns (remaining_pfns, output).
    """
    validated_remove = set(validate_and_normalize_pfns(pfns_to_remove))
    existing = get_existing_bad_pfns()
    remaining = existing - validated_remove

    if dry_run:
        if not remaining:
            return set(), "[DRY-RUN] Would execute: bcdedit /deletevalue {badmemory} badmemorylist"
        cmd_str, _ = format_bcdedit_command(remaining)
        preview = cmd_str if len(cmd_str) <= 240 else (cmd_str[:240] + " ...")
        return (
            remaining,
            f"[DRY-RUN] Would remove {len(existing - remaining)} PFN(s), keeping {len(remaining)}: {preview}",
        )

    if backup_path:
        backup_bcd_badmemory(backup_path)

    if not remaining:
        ok, msg = clear_bcd_badmemory()
        return (set() if ok else existing), msg

    return _apply_exact_pfn_list(sorted(remaining), existing_pfns=existing)


def clear_bcd_badmemory(
    *,
    dry_run: bool = False,
    backup_path: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Delete the badmemorylist value from Windows BCD {badmemory}.
    Returns (success, output).
    """
    if dry_run:
        return True, "[DRY-RUN] Would execute: bcdedit /deletevalue {badmemory} badmemorylist"

    if backup_path:
        backup_bcd_badmemory(backup_path)

    if not IS_WINDOWS:
        store = _posix_store_path()
        if os.path.exists(store):
            os.remove(store)
        return True, "Cleared local isolated PFN store."

    if not is_admin():
        return False, "Administrator privileges required to clear Windows BCD {badmemory}."

    rc, out = _run_bcdedit(["/deletevalue", "{badmemory}", "badmemorylist"])
    return rc == 0, out


def restore_bcd_badmemory(
    backup_path: str,
    *,
    dry_run: bool = False,
) -> Tuple[Set[int], str]:
    """
    Restore Windows BCD {badmemory} (or POSIX store) to the exact validated PFN list stored in a JSON backup.
    Does not auto-expand row twins so rollback is bit-exact.
    """
    safe_path = _validate_safe_file_path(backup_path)
    with open(safe_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Invalid backup JSON format: expected top-level object")

    raw_items = data.get("pfns_hex")
    if raw_items is None:
        raw_items = data.get("pfns_int")
    if raw_items is None:
        raw_items = data.get("pfns")
    if raw_items is None or not isinstance(raw_items, list):
        raise ValueError("Backup JSON missing PFN list ('pfns_hex', 'pfns_int', or 'pfns')")

    restored_list: List[int] = []
    for item in raw_items:
        if isinstance(item, int) and not isinstance(item, bool):
            restored_list.append(validate_pfn(item))
        else:
            restored_list.append(parse_pfn_token(str(item)))
    sorted_restored = sorted(set(restored_list))

    if dry_run:
        if not sorted_restored:
            return set(), "[DRY-RUN] Would restore empty list via: bcdedit /deletevalue {badmemory} badmemorylist"
        cmd_str, _ = format_bcdedit_command(sorted_restored)
        preview = cmd_str if len(cmd_str) <= 240 else (cmd_str[:240] + " ...")
        return (
            set(sorted_restored),
            f"[DRY-RUN] Would restore {len(sorted_restored)} exact PFN(s) from {os.path.basename(safe_path)}: {preview}",
        )

    existing = get_existing_bad_pfns()
    return _apply_exact_pfn_list(sorted_restored, existing_pfns=existing)

import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from badpage_hunter import bcd_manager
from badpage_hunter.bcd_manager import (
    MAX_VALID_PFN,
    backup_bcd_badmemory,
    build_bcdedit_commands,
    clear_bcd_badmemory,
    format_bcdedit_command,
    parse_pfn_token,
    parse_pfn_tokens,
    remove_bcd_badmemory_pfns,
    restore_bcd_badmemory,
    update_bcd_badmemory,
    validate_and_normalize_pfns,
    validate_pfn,
)
from badpage_hunter.pfn_resolver import (
    STATUS_ACCESS_DENIED,
    STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_PARAMETER,
    STATUS_INVALID_PARAMETER_2,
    STATUS_PRIVILEGE_NOT_HELD,
    STATUS_SUCCESS,
    classify_pfn_status,
    parse_cm_resource_list_memory,
    parse_linux_iomem_ranges,
    query_pfn_database_status,
)


def _pack_cm_resource_list(entries) -> bytes:
    """Build a Windows CM_RESOURCE_LIST binary blob for .Translated registry parsing tests."""
    buf = bytearray(20 + 20 * len(entries))
    struct.pack_into("<I", buf, 16, len(entries))
    off = 20
    for rtype, flags, start_phys, length_raw in entries:
        struct.pack_into("<BBH", buf, off, rtype, 0, flags)
        struct.pack_into("<QI", buf, off + 4, start_phys, length_raw)
        off += 20
    return bytes(buf)


class TestPfnResolverParsing(unittest.TestCase):
    def test_parse_cm_resource_list_memory_valid_and_large_flags(self) -> None:
        blob = _pack_cm_resource_list(
            [
                # Standard type 3 memory: 0x100000 .. +16MB
                (3, 0x0000, 0x00100000, 16 * 1024 * 1024),
                # Non-memory descriptor (type 1 = port) must be skipped
                (1, 0x0000, 0x000003F8, 0x00000008),
                # Large memory type 7 with 0x0200 (<< 8): 0x100000000, len_raw=0x100000 -> 256MB
                (7, 0x0200, 0x100000000, 0x00100000),
                # Large memory type 7 with 0x0400 (<< 16): 0x200000000, len_raw=0x1000 -> 256MB
                (7, 0x0400, 0x200000000, 0x00001000),
                # Large memory type 7 with 0x0800 (<< 32): 0x400000000, len_raw=1 -> 4GB
                (7, 0x0800, 0x400000000, 1),
            ]
        )
        ranges = parse_cm_resource_list_memory(blob)
        self.assertEqual(len(ranges), 4)
        self.assertEqual(ranges[0][:2], (0x100, 0x100 + 4096))
        self.assertAlmostEqual(ranges[0][2], 16.0, places=2)
        self.assertEqual(ranges[1][:2], (0x100000, 0x100000 + 65536))
        self.assertAlmostEqual(ranges[1][2], 256.0, places=2)
        self.assertEqual(ranges[2][:2], (0x200000, 0x200000 + 65536))
        self.assertEqual(ranges[3][:2], (0x400000, 0x400000 + 1048576))
        self.assertAlmostEqual(ranges[3][2], 4096.0, places=2)

    def test_parse_cm_resource_list_memory_malformed_and_truncated(self) -> None:
        self.assertEqual(parse_cm_resource_list_memory(b""), [])
        self.assertEqual(parse_cm_resource_list_memory(b"\x00" * 12), [])
        # Malicious huge count must be safely clamped to actual buffer length
        evil = bytearray(20 + 20)
        struct.pack_into("<I", evil, 16, 0xFFFFFFFF)
        struct.pack_into("<BBH", evil, 20, 3, 0, 0)
        struct.pack_into("<QI", evil, 24, 0x100000, 0x2000)
        ranges = parse_cm_resource_list_memory(bytes(evil))
        self.assertEqual(len(ranges), 1)
        self.assertEqual(ranges[0][:2], (0x100, 0x102))

    def test_parse_linux_iomem_ranges(self) -> None:
        sample = (
            "00001000-0009ffff : System RAM\n"
            "000a0000-000fffff : Reserved\n"
            "100000000-1ffffffff : System RAM\n"
            "malformed-line : System RAM\n"
        )
        ranges = parse_linux_iomem_ranges(sample)
        self.assertEqual(len(ranges), 2)
        self.assertEqual(ranges[0][:2], (0x1, 0xA0))
        self.assertEqual(ranges[1][:2], (0x100000, 0x200000))
        self.assertAlmostEqual(ranges[1][2], 4096.0, places=2)

    def test_classify_pfn_status_regression_non_admin_zero_buffer(self) -> None:
        # Bootloader excised
        self.assertEqual(classify_pfn_status(STATUS_INVALID_PARAMETER_2, 0, 0), "EXCISED")
        # Regression: Non-admin query failure leaves u1=0, va=0 — MUST NOT classify as EXCISED!
        self.assertEqual(classify_pfn_status(STATUS_PRIVILEGE_NOT_HELD, 0, 0), "PRIVILEGE_REQUIRED")
        self.assertEqual(classify_pfn_status(STATUS_ACCESS_DENIED, 0, 0), "PRIVILEGE_REQUIRED")
        # Unexpected kernel error with zeroed buffer MUST NOT classify as EXCISED!
        self.assertEqual(classify_pfn_status(STATUS_INFO_LENGTH_MISMATCH, 0, 0), "QUERY_ERROR")
        # Success with zeroed frame metadata -> EXCISED; active mapped page -> STAGED
        self.assertEqual(classify_pfn_status(STATUS_SUCCESS, 0, 0), "EXCISED")
        self.assertEqual(classify_pfn_status(STATUS_SUCCESS, 1, 0x7FF00000), "STAGED")

    def test_query_pfn_database_status_rejects_negative_and_overflow(self) -> None:
        recs = query_pfn_database_status([-5, MAX_VALID_PFN + 1])
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0][1], STATUS_INVALID_PARAMETER)
        self.assertEqual(recs[1][1], STATUS_INVALID_PARAMETER)


class TestBcdSecurityAndRollback(unittest.TestCase):
    def test_strict_pfn_validation_and_anti_injection(self) -> None:
        self.assertEqual(validate_pfn(0x2C008D), 0x2C008D)
        self.assertEqual(parse_pfn_token("0x2C008D"), 0x2C008D)
        self.assertEqual(parse_pfn_token(" 2883725 "), 0x2C008D)
        self.assertEqual(parse_pfn_tokens(["0x2c008d", "0x2c008b", "0x2C008D"]), [0x2C008B, 0x2C008D])
        self.assertEqual(validate_and_normalize_pfns([5, 3, 5, 1]), [1, 3, 5])

        # Reject invalid types / ranges
        for bad_int in (-1, MAX_VALID_PFN + 1, True, False, "0x1", None):
            with self.assertRaises(ValueError):
                validate_pfn(bad_int)

        # Reject shell injection, switch injection, signs, whitespace, and garbage
        injection_payloads = [
            "",
            "   ",
            "-0x1",
            "+0x1",
            "0x1; calc.exe",
            "0x1 && whoami",
            "0x1 | dir",
            "/deletevalue",
            "{badmemory}",
            "$(id)",
            "0x1\n/set",
            "0x1_000",
            "0x10000000000",  # > 40-bit max PFN
        ]
        for payload in injection_payloads:
            with self.assertRaises(ValueError, msg=f"Should reject payload: {payload!r}"):
                parse_pfn_token(payload)

    def test_build_and_format_bcdedit_commands_dedup_and_cli_cap(self) -> None:
        cmds = build_bcdedit_commands([0x2C008D, 0x2C008B, 0x2C008D], include_row_twins=True)
        self.assertEqual(len(cmds), 3)
        self.assertEqual(cmds[0], ["bcdedit", "/set", "{badmemory}", "badmemorylist", "0x2c008b", "0x2c008d"])
        self.assertEqual(cmds[1], ["bcdedit", "/set", "{badmemory}", "badmemoryaccess", "no"])
        self.assertEqual(cmds[2], ["bcdedit", "/set", "{globalsettings}", "badmemoryaccess", "no"])

        cmd_str, exceeds = format_bcdedit_command([0x2C008B, 0x2C008D])
        self.assertEqual(cmd_str, "bcdedit /set {badmemory} badmemorylist 0x2c008b 0x2c008d")
        self.assertFalse(exceeds)

        # 4000 PFNs exceeds Windows 32 KB CreateProcess CLI cap
        huge_pfns = list(range(0x100000, 0x100000 + 4000))
        _, exceeds_huge = format_bcdedit_command(huge_pfns)
        self.assertTrue(exceeds_huge)

    def test_dry_run_never_mutates_bcd(self) -> None:
        with (
            mock.patch.object(bcd_manager, "get_existing_bad_pfns", return_value={0x2C008B}),
            mock.patch.object(bcd_manager, "_run_bcdedit") as mock_run,
            mock.patch.object(bcd_manager, "_write_bcd_dll_pfns") as mock_dll,
        ):
            planned, msg = update_bcd_badmemory([0x2C008D], include_row_twins=True, dry_run=True)
            self.assertEqual(planned, {0x2C008B, 0x2C008D})
            self.assertIn("[DRY-RUN]", msg)
            self.assertIn("0x2c008b", msg)
            self.assertIn("0x2c008d", msg)
            mock_run.assert_not_called()
            mock_dll.assert_not_called()

            rem, rmsg = remove_bcd_badmemory_pfns([0x2C008B], dry_run=True)
            self.assertEqual(rem, set())
            self.assertIn("[DRY-RUN]", rmsg)
            self.assertIn("/deletevalue", rmsg)

            ok, cmsg = clear_bcd_badmemory(dry_run=True)
            self.assertTrue(ok)
            self.assertIn("[DRY-RUN]", cmsg)
            mock_run.assert_not_called()

    def test_windows_non_admin_and_failed_bcdedit_safety(self) -> None:
        with (
            mock.patch.object(bcd_manager, "IS_WINDOWS", True),
            mock.patch.object(bcd_manager, "is_admin", return_value=False),
            mock.patch.object(bcd_manager, "get_existing_bad_pfns", return_value={0x100}),
            mock.patch.object(bcd_manager, "_run_bcdedit") as mock_run,
        ):
            res_pfns, msg = update_bcd_badmemory([0x200], include_row_twins=False)
            self.assertEqual(res_pfns, {0x100})
            self.assertIn("Administrator privileges required", msg)
            mock_run.assert_not_called()

            ok, cmsg = clear_bcd_badmemory()
            self.assertFalse(ok)
            self.assertIn("Administrator privileges required", cmsg)

        # Even when admin, if bcd.dll fails AND bcdedit fails (rc=1), must return existing PFNs, not pretend success
        with (
            mock.patch.object(bcd_manager, "IS_WINDOWS", True),
            mock.patch.object(bcd_manager, "is_admin", return_value=True),
            mock.patch.object(bcd_manager, "get_existing_bad_pfns", return_value={0x100}),
            mock.patch.object(bcd_manager, "_write_bcd_dll_pfns", return_value=False),
            mock.patch.object(bcd_manager, "_run_bcdedit", return_value=(1, "Access denied")) as mock_run,
        ):
            res_pfns, msg = update_bcd_badmemory([0x200], include_row_twins=False)
            self.assertEqual(res_pfns, {0x100})
            self.assertIn("bcdedit failed (rc=1)", msg)
            self.assertEqual(mock_run.call_count, 1)  # Must not invoke secondary commands after failure

    def test_backup_and_rollback_roundtrip_and_path_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_file = str(Path(tmp) / "store.json")
            backup_file = str(Path(tmp) / "backup.json")

            with (
                mock.patch.object(bcd_manager, "IS_WINDOWS", False),
                mock.patch.object(bcd_manager, "IS_LINUX", False),
                mock.patch.object(bcd_manager, "_posix_store_path", return_value=store_file),
            ):
                # 1. Seed initial state (single PFN without twin, to prove restore does not re-expand twins)
                initial, _ = update_bcd_badmemory([0x2C008B], include_row_twins=False)
                self.assertEqual(initial, {0x2C008B})

                # 2. Backup initial state
                bak = backup_bcd_badmemory(backup_file)
                self.assertEqual(bak["count"], 1)
                self.assertEqual(bak["pfns_hex"], ["0x2c008b"])

                # 3. Mutate state with additional PFNs + twins
                mutated, _ = update_bcd_badmemory([0x6C28CB], include_row_twins=True)
                self.assertEqual(mutated, {0x2C008B, 0x2C008D, 0x6C28CB, 0x6C28CD})

                # 4. Dry-run restore should NOT change store
                dry_pfns, dry_msg = restore_bcd_badmemory(backup_file, dry_run=True)
                self.assertEqual(dry_pfns, {0x2C008B})
                self.assertIn("[DRY-RUN]", dry_msg)
                self.assertEqual(bcd_manager.get_existing_bad_pfns(), {0x2C008B, 0x2C008D, 0x6C28CB, 0x6C28CD})

                # 5. Real restore rolls back bit-exactly to {0x2C008B}
                restored, _ = restore_bcd_badmemory(backup_file, dry_run=False)
                self.assertEqual(restored, {0x2C008B})
                self.assertEqual(bcd_manager.get_existing_bad_pfns(), {0x2C008B})

                # 6. Restore empty backup clears store
                empty_bak = Path(tmp) / "empty.json"
                empty_bak.write_text(json.dumps({"pfns_hex": []}), encoding="utf-8")
                restored_empty, _ = restore_bcd_badmemory(str(empty_bak))
                self.assertEqual(restored_empty, set())
                self.assertEqual(bcd_manager.get_existing_bad_pfns(), set())

                # 7. Malicious backup token must be rejected
                evil_bak = Path(tmp) / "evil.json"
                evil_bak.write_text(json.dumps({"pfns_hex": ["0x1; calc.exe"]}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    restore_bcd_badmemory(str(evil_bak))

            # NUL byte in backup path must be rejected
            with self.assertRaises(ValueError):
                backup_bcd_badmemory(str(Path(tmp) / "bad\x00.json"))


if __name__ == "__main__":
    unittest.main()

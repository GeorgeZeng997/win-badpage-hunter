import ctypes
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import numpy as np

from badpage_hunter import cli, hunter as hunter_mod
from badpage_hunter.hunter import BadPageHunter, sanitize_log_text
from tests.test_badpage_hunter import _build_synthetic_pagedu64


class TestBadPageHunterSafety(unittest.TestCase):
    def test_parameter_validation_and_oom_cap(self) -> None:
        with mock.patch.object(hunter_mod, "get_existing_bad_pfns", return_value=set()):
            with self.assertRaises(ValueError):
                BadPageHunter(window_batches=0, log_file=None)
            with self.assertRaises(ValueError):
                BadPageHunter(block_mb=0, log_file=None)
            with self.assertRaises(ValueError):
                BadPageHunter(block_mb=4096, log_file=None)
            with self.assertRaises(ValueError):
                BadPageHunter(batch_gb=0.0, log_file=None)
            with self.assertRaises(ValueError):
                BadPageHunter(min_avail_gb=-1.0, log_file=None)
            with self.assertRaises(ValueError):
                BadPageHunter(soak_seconds=-0.5, log_file=None)
            with self.assertRaises(ValueError):
                BadPageHunter(batch_gb=float("nan"), log_file=None)
            with self.assertRaises(ValueError):
                BadPageHunter(window_batches=True, log_file=None)  # type: ignore[arg-type]

            # Hard anti-OOM cap must clamp requested footprint to <= 85% of total RAM
            with mock.patch.object(hunter_mod, "get_memory_status", return_value=(16.0, 12.0, 25)):
                h = BadPageHunter(window_batches=10, batch_gb=8.0, block_mb=1, min_avail_gb=2.0, log_file=None)
                self.assertLessEqual(h.max_footprint_gb, 16.0 * 0.85 + 1e-6)

    def test_multi_page_vectorized_bitflip_detection_and_pin_cleanup(self) -> None:
        """
        Regression test: When page 0 has >64 corrupted qwords AND page 5 also has a flipped qword,
        inspect_and_free_block must detect, lock, and resolve BOTH pages (not truncate at [:64]).
        """
        logs = []
        with (
            mock.patch.object(hunter_mod, "get_existing_bad_pfns", return_value=set()),
            mock.patch.object(hunter_mod, "resolve_vas_to_pfns") as mock_resolve,
            mock.patch.object(hunter_mod, "update_bcd_badmemory") as mock_bcd,
        ):
            h = BadPageHunter(
                window_batches=1,
                batch_gb=1.0 / 1024.0,
                block_mb=1,
                min_avail_gb=0.0,
                soak_seconds=0.0,
                log_file=None,
                on_log=logs.append,
            )
            base_va = h._alloc_block()
            self.assertIsNotNone(base_va)
            assert base_va is not None
            self.assertEqual(base_va & 0xFFF, 0)
            self.assertIn(base_va, h._active_blocks)

            expected = np.uint64(0xFFFFFFFFFFFFFFFF)
            arr = np.ctypeslib.as_array((ctypes.c_uint64 * h.qwords_per_block).from_address(base_va))
            arr.fill(expected)

            # Corrupt 100 qwords on page 0 (> 64!) AND 1 qword on page 5 (offset 5*4096 = 2560 qwords)
            arr[0:100] = np.uint64(0xFEFFFFFFFFFFFFFF)
            arr[5 * 512 + 3] = np.uint64(0xFDFFFFFFFFFFFFFF)
            del arr

            page0_va = base_va
            page5_va = base_va + 5 * 4096
            mock_resolve.return_value = {page0_va: 0x2C008B, page5_va: 0x6C28CB}
            mock_bcd.return_value = ({0x2C008B, 0x2C008D, 0x6C28CB, 0x6C28CD}, "mocked ok")

            try:
                with redirect_stdout(io.StringIO()):
                    flips = h.inspect_and_free_block(base_va, expected, "test.0")
                self.assertEqual(flips, 101)
                self.assertEqual(h.total_flips_caught, 101)
                resolved_arg = mock_resolve.call_args[0][0]
                self.assertIn(page0_va, resolved_arg)
                self.assertIn(page5_va, resolved_arg)
                self.assertEqual(h.newly_isolated_pfns, {0x2C008B, 0x6C28CB})
                self.assertNotIn(base_va, h._active_blocks)
                self.assertIn(base_va, h.pinned_blocks)
            finally:
                released_pinned = h.release_pinned_blocks()
                self.assertEqual(released_pinned, 1)
                self.assertEqual(len(h.pinned_blocks), 0)
                self.assertEqual(len(h._active_blocks), 0)

    def test_mid_run_cancellation_and_keyboard_interrupt_leak_free(self) -> None:
        stop_evt = threading.Event()
        with (
            mock.patch.object(hunter_mod, "get_existing_bad_pfns", return_value=set()),
            mock.patch.object(hunter_mod, "get_memory_status", return_value=(16.0, 12.0, 25)),
        ):
            # 1. Cancel cleanly during allocation/soak
            h = BadPageHunter(
                window_batches=2,
                batch_gb=2.0 / 1024.0,
                block_mb=1,
                min_avail_gb=1.0,
                soak_seconds=0.05,
                log_file=None,
                stop_event=stop_evt,
            )
            with redirect_stdout(io.StringIO()):
                h.run(max_cycles=2)
            self.assertEqual(len(h._active_blocks), 0)

            # 2. Simulate KeyboardInterrupt mid-allocation (before batch enters fifo_queue)
            h2 = BadPageHunter(
                window_batches=2,
                batch_gb=4.0 / 1024.0,
                block_mb=1,
                min_avail_gb=1.0,
                soak_seconds=0.05,
                log_file=None,
            )
            real_alloc = h2._alloc_block
            calls = {"n": 0}

            def _interrupt_on_second_alloc():
                calls["n"] += 1
                if calls["n"] == 2:
                    raise KeyboardInterrupt()
                return real_alloc()

            with mock.patch.object(h2, "_alloc_block", side_effect=_interrupt_on_second_alloc), redirect_stdout(io.StringIO()):
                h2.run(max_cycles=1)
            # First allocated block MUST have been released in finally even though it never reached fifo_queue!
            self.assertEqual(len(h2._active_blocks), 0)

    def test_oom_floor_skips_allocation_cleanly(self) -> None:
        logs = []
        with (
            mock.patch.object(hunter_mod, "get_existing_bad_pfns", return_value=set()),
            mock.patch.object(hunter_mod, "get_memory_status", return_value=(16.0, 2.0, 88)),
        ):
            h = BadPageHunter(
                window_batches=2,
                batch_gb=1.0,
                block_mb=1,
                min_avail_gb=4.0,
                soak_seconds=0.0,
                log_file=None,
                on_log=logs.append,
            )
            with redirect_stdout(io.StringIO()):
                h.run(max_cycles=1)
            self.assertEqual(len(h._active_blocks), 0)
            self.assertTrue(any("Safety Guard" in line for line in logs))

    def test_log_sanitization_and_ascii_stdout_fallback(self) -> None:
        raw = "\x1b[31mALERT\x1b[0m\x00\r\x07line"
        cleaned = sanitize_log_text(raw)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertIn("ALERT", cleaned)

        class _AsciiOnlyStream(io.StringIO):
            encoding = "ascii"

            def write(self, s: str) -> int:
                s.encode("ascii")  # Raises UnicodeEncodeError on non-ASCII
                return super().write(s)

        buf = _AsciiOnlyStream()
        with (
            mock.patch.object(hunter_mod, "get_existing_bad_pfns", return_value=set()),
            mock.patch("sys.stdout", buf),
        ):
            h = BadPageHunter(window_batches=1, batch_gb=1.0, block_mb=1, min_avail_gb=1.0, soak_seconds=0.0, log_file=None)
            h.log("Status ✔ OK — test")
        self.assertIn("Status", buf.getvalue())
        self.assertIn("OK", buf.getvalue())


class TestCliEndToEnd(unittest.TestCase):
    def test_cli_analyze_dumps_json_and_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dmp_path = Path(tmp) / "bsod.dmp"
            dmp_path.write_bytes(_build_synthetic_pagedu64(0xFEFFDF87873AF040))
            export_path = Path(tmp) / "report.json"

            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(["analyze-dumps", "--dir", str(tmp), "--json", "--export", str(export_path)])
            self.assertEqual(rc, 0)
            parsed = json.loads(out.getvalue())
            self.assertEqual(parsed["summary"]["verdict"], "HARDWARE_DRAM_BITFLIP_CONFIRMED")
            self.assertTrue(export_path.exists())

            err = io.StringIO()
            with redirect_stderr(err):
                rc_miss = cli.main(["analyze-dumps", "--dir", str(Path(tmp) / "does_not_exist")])
            self.assertEqual(rc_miss, 1)

    def test_cli_status_diff_isolate_backup_restore_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # status --json
            out = io.StringIO()
            with (
                mock.patch.object(cli, "get_existing_bad_pfns", return_value={0x2C008B, 0x2C008D}),
                mock.patch.object(cli, "get_kernel_physical_memory_ranges", return_value=[(0x100, 0x200, 1.0)]),
                mock.patch.object(cli, "query_pfn_database_status", return_value=[(0x2C008B, 0xC00000F0, 0, 0), (0x2C008D, 0xC0000061, 0, 0)]),
                redirect_stdout(out),
            ):
                rc = cli.main(["status", "--json"])
            self.assertEqual(rc, 0)
            snap = json.loads(out.getvalue())
            self.assertEqual(snap["excised_pfns_hex"], ["0x2c008b"])
            self.assertEqual(snap["unverified_pfns_hex"], ["0x2c008d"])

            # diff two snapshots
            snap1 = Path(tmp) / "s1.json"
            snap2 = Path(tmp) / "s2.json"
            snap1.write_text(json.dumps({"isolated_pfns_hex": ["0x2c008b"], "excised_pfns_hex": [], "cluster_analysis": {"health_score": 96, "rank_bands_gb": {"11GB..12GB": 1}}}), encoding="utf-8")
            snap2.write_text(json.dumps({"isolated_pfns_hex": ["0x2c008b", "0x2c008d"], "excised_pfns_hex": ["0x2c008b"], "cluster_analysis": {"health_score": 98, "rank_bands_gb": {"11GB..12GB": 2}}}), encoding="utf-8")
            out_diff = io.StringIO()
            with redirect_stdout(out_diff):
                rc_diff = cli.main(["diff", str(snap1), str(snap2), "--json"])
            self.assertEqual(rc_diff, 0)
            delta = json.loads(out_diff.getvalue())
            self.assertEqual(delta["added_pfns_hex"], ["0x2c008d"])
            self.assertEqual(delta["newly_excised_pfns_hex"], ["0x2c008b"])

            # diff missing file returns 1 cleanly
            err_diff = io.StringIO()
            with redirect_stderr(err_diff):
                self.assertEqual(cli.main(["diff", str(Path(tmp) / "missing.json")]), 1)

            # isolate --dry-run (valid + dedup)
            out_iso = io.StringIO()
            with (
                mock.patch("badpage_hunter.bcd_manager.get_existing_bad_pfns", return_value=set()),
                redirect_stdout(out_iso),
            ):
                rc_iso = cli.main(["isolate", "0x2c008b", "0x2C008B", "--dry-run"])
            self.assertEqual(rc_iso, 0)
            self.assertIn("[DRY-RUN]", out_iso.getvalue())
            self.assertIn("0x2c008d", out_iso.getvalue())

            # isolate with injection token returns exit code 2 cleanly
            err_iso = io.StringIO()
            with redirect_stderr(err_iso):
                rc_bad = cli.main(["isolate", "0x2c008b;calc", "--dry-run"])
            self.assertEqual(rc_bad, 2)

            # backup + restore --dry-run
            bak_path = Path(tmp) / "bcd_bak.json"
            out_bak = io.StringIO()
            with (
                mock.patch("badpage_hunter.bcd_manager.get_existing_bad_pfns", return_value={0x2C008B}),
                redirect_stdout(out_bak),
            ):
                self.assertEqual(cli.main(["backup", str(bak_path)]), 0)
            self.assertTrue(bak_path.exists())

            out_res = io.StringIO()
            with redirect_stdout(out_res):
                self.assertEqual(cli.main(["restore", str(bak_path), "--dry-run"]), 0)
            self.assertIn("[DRY-RUN]", out_res.getvalue())

            # hunt invalid parameter returns exit code 2 cleanly
            err_hunt = io.StringIO()
            with redirect_stderr(err_hunt):
                self.assertEqual(cli.main(["hunt", "--block-mb", "0"]), 2)

    def test_gui_tk_safe_text_sanitization(self) -> None:
        from badpage_hunter.hunter import sanitize_tk_text

        raw = "\x1b[31mError\x1b[0m\x00 ✔ \U0001F6A8"
        safe = sanitize_tk_text(raw)
        self.assertNotIn("\x1b", safe)
        self.assertNotIn("\x00", safe)
        self.assertIn("✔", safe)
        self.assertTrue(all(ord(ch) <= 0xFFFF for ch in safe))


if __name__ == "__main__":
    unittest.main()

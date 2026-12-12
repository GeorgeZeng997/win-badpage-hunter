import struct
import tempfile
import unittest
from pathlib import Path

from badpage_hunter.bcd_manager import (
    analyze_pfn_clusters,
    diff_status_snapshots,
    infer_dram_row_twins,
    synthesize_imc_bank_pfns,
)
from badpage_hunter.dmp_analyzer import (
    EMBEDDED_EXCEPTION_CTX_OFFSET,
    analyze_minidump_directory,
    detect_noncanonical_bitflip,
    parse_minidump,
    resolve_driver_address,
    summarize_minidump_results,
)
from badpage_hunter.hunter import compute_decommit_spans, recommend_hunter_params


def _build_synthetic_pagedu64(
    flipped_rcx: int,
    *,
    bugcheck: int = 0x0000003B,
    p2: int = 0,
    p3: int = 0,
    p4: int = 0,
    ctx_off: int = 0x2200,
    stk_off: int = 0x2800,
    stk_sz: int = 0x100,
    top_of_stack: int = 0xFFFFFA89973FE000,
    drv_off: int = 0x2900,
    drv_cnt: int = 1,
    drv_name: str = r"\SystemRoot\system32\ntoskrnl.exe",
    buf_size: int = 0x3000,
    embedded_rip: int = 0,
    embedded_r13: int = 0,
    saved_stack_ctx_rel: int = -1,
    saved_stack_r13: int = 0,
) -> bytes:
    """Construct a valid minimal Windows x64 PAGEDU64 triage minidump binary for testing."""
    buf = bytearray(buf_size)
    buf[0:8] = b"PAGEDU64"
    struct.pack_into("<II", buf, 0x08, 15, 26100)  # Windows 11 24H2
    struct.pack_into("<III", buf, 0x30, 0x8664, 12, bugcheck)
    struct.pack_into("<I", buf, 0x38, bugcheck)

    ntos_base = 0xFFFFF803B8C00000
    rip_val = p2 if p2 else (ntos_base + 0x3884E8)
    struct.pack_into("<QQQQ", buf, 0x40, 0xC0000005, rip_val, p3, p4)
    struct.pack_into("<I", buf, 0xF98, 4)  # Triage dump

    name_off = drv_off + 0x100
    struct.pack_into(
        "<13I",
        buf,
        0x200C,
        ctx_off,
        0,
        0,
        0,
        0,
        0,
        0,
        stk_off,
        stk_sz,
        drv_off,
        drv_cnt,
        0,
        0,
    )
    struct.pack_into("<Q", buf, 0x2048, top_of_stack)

    # Driver entry (ntoskrnl.exe)
    if drv_off >= 0x100 and drv_cnt > 0 and name_off + 4 + len(drv_name) * 2 <= len(buf):
        encoded_name = drv_name.encode("utf-16le")
        struct.pack_into("<I", buf, name_off, len(drv_name))
        buf[name_off + 4 : name_off + 4 + len(encoded_name)] = encoded_name

        struct.pack_into("<I", buf, drv_off, name_off)
        struct.pack_into("<Q", buf, drv_off + 0x38, ntos_base)
        struct.pack_into("<I", buf, drv_off + 0x48, 0x1000000)
        struct.pack_into("<I", buf, drv_off + 0x88, 0x65000000)

    # Primary CPU CONTEXT registers (17 QWORDs at ctx_off + 0x78)
    if ctx_off >= 0x100 and ctx_off + 0x78 + 136 <= len(buf):
        regs = [0] * 17
        regs[1] = flipped_rcx  # RCX
        regs[4] = top_of_stack  # RSP
        regs[16] = rip_val  # RIP
        struct.pack_into("<17Q", buf, ctx_off + 0x78, *regs)

    # Optional embedded exception CONTEXT at 0x348
    if embedded_rip:
        eregs = [0] * 17
        eregs[4] = top_of_stack
        eregs[13] = embedded_r13  # R13
        eregs[16] = embedded_rip  # RIP
        struct.pack_into("<17Q", buf, EMBEDDED_EXCEPTION_CTX_OFFSET + 0x78, *eregs)

    # Optional saved CONTEXT inside stack
    if saved_stack_ctx_rel >= 0:
        sregs = [0] * 17
        sregs[4] = top_of_stack
        sregs[13] = saved_stack_r13
        sregs[16] = rip_val
        struct.pack_into("<17Q", buf, stk_off + saved_stack_ctx_rel + 0x78, *sregs)
    elif stk_off >= 0x100 and stk_off + 8 <= len(buf):
        # One return address on stack
        struct.pack_into("<Q", buf, stk_off, ntos_base + 0x205EF5)
    return bytes(buf)


class TestMinidumpForensics(unittest.TestCase):
    def test_detect_noncanonical_bitflip_all_upper_bits_and_rejections(self) -> None:
        base_kernel_ptr = 0xFFFFDF87873AF040
        for bit_idx in range(47, 64):
            corrupted = base_kernel_ptr ^ (1 << bit_idx)
            self.assertEqual(
                detect_noncanonical_bitflip(corrupted),
                (bit_idx, base_kernel_ptr),
                f"Failed to detect single-bit flip at bit {bit_idx}",
            )

        # Bit 57 flipped 1 -> 0 (0xFFFF -> 0xFDFF)
        self.assertEqual(
            detect_noncanonical_bitflip(0xFDFF9889F6F1C038),
            (57, 0xFFFF9889F6F1C038),
        )
        # Bit 47 flipped 1 -> 0 while upper 16 bits remain 0xFFFF
        self.assertEqual(
            detect_noncanonical_bitflip(0xFFFF008FD6286258),
            (47, 0xFFFF808FD6286258),
        )
        # Canonical kernel & user pointers must return None
        self.assertIsNone(detect_noncanonical_bitflip(0xFFFFDF87873AF040))
        self.assertIsNone(detect_noncanonical_bitflip(0x00007FF812345678))
        # Multi-bit corruption in upper 16 bits should not be misclassified as single-bit flip
        self.assertIsNone(detect_noncanonical_bitflip(0xFCFFDF87873AF040))
        # Bitmask sentinels must NOT false-positive
        self.assertIsNone(detect_noncanonical_bitflip(0xFFFF000000000000))
        self.assertIsNone(detect_noncanonical_bitflip(0xFFFF7FFFFFFFFFFF))
        self.assertIsNone(detect_noncanonical_bitflip(0xFEFF800000000000))
        self.assertIsNone(detect_noncanonical_bitflip(0xFEFFFFFFFFFFFFFF))
        # Out-of-range / wrong types must return None safely
        self.assertIsNone(detect_noncanonical_bitflip(-1))
        self.assertIsNone(detect_noncanonical_bitflip(1 << 64))
        self.assertIsNone(detect_noncanonical_bitflip(True))  # type: ignore[arg-type]

    def test_resolve_driver_address(self) -> None:
        drivers = [
            (0xFFFFF80098200000, 0x1000000, r"\SystemRoot\system32\ntoskrnl.exe", 0),
            (0, 0x1000, "zero.sys", 0),
        ]
        self.assertEqual(
            resolve_driver_address(0xFFFFF80098405EF5, drivers),
            "ntoskrnl.exe+0x205EF5",
        )
        self.assertIsNone(resolve_driver_address(0xFFFFF80099900000, drivers))
        self.assertIsNone(resolve_driver_address(0x100, drivers))

    def test_parse_synthetic_and_context_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Primary context
            valid_path = Path(tmp) / "crash_01.dmp"
            valid_path.write_bytes(_build_synthetic_pagedu64(0xFEFFDF87873AF040))

            parsed = parse_minidump(str(valid_path))
            self.assertEqual(parsed["bugcheck"], 0x3B)
            self.assertEqual(parsed["context_source"], "primary")
            self.assertEqual(parsed["rip_symbol"], "ntoskrnl.exe+0x3884E8")
            self.assertEqual(len(parsed["bitflips"]), 1)
            self.assertEqual(parsed["bitflips"][0], ("RCX", 0xFEFFDF87873AF040, 56, 0xFFFFDF87873AF040))
            self.assertEqual(parsed["stack_symbols"][0][2], "ntoskrnl.exe+0x205EF5")

            # 2. Saved stack CONTEXT pointed to by Param3
            top_stk = 0xFFFFFA89973FE000
            saved_path = Path(tmp) / "crash_02_stack_ctx.dmp"
            saved_path.write_bytes(
                _build_synthetic_pagedu64(
                    0,
                    p3=top_stk + 0x100,
                    stk_off=0x2800,
                    stk_sz=0x800,
                    drv_off=0x3200,
                    buf_size=0x3800,
                    saved_stack_ctx_rel=0x100,
                    saved_stack_r13=0xFDFF9889F6F1C038,
                )
            )
            parsed_saved = parse_minidump(str(saved_path))
            self.assertEqual(parsed_saved["context_source"], "saved_stack")
            self.assertEqual(parsed_saved["bitflips"][0], ("R13", 0xFDFF9889F6F1C038, 57, 0xFFFF9889F6F1C038))

            # 3. Embedded exception CONTEXT fallback at 0x348 matching Param2
            ntos_rip = 0xFFFFF803B8C00000 + 0x3884E8
            emb_path = Path(tmp) / "crash_03_embedded.dmp"
            emb_path.write_bytes(
                _build_synthetic_pagedu64(
                    0,
                    p2=ntos_rip,
                    embedded_rip=ntos_rip,
                    embedded_r13=0xFEFF808FD6286258,
                )
            )
            parsed_emb = parse_minidump(str(emb_path))
            self.assertEqual(parsed_emb["context_source"], "embedded_exception")
            self.assertEqual(parsed_emb["bitflips"][0], ("R13", 0xFEFF808FD6286258, 56, 0xFFFF808FD6286258))

            summary = summarize_minidump_results([parsed, parsed_saved, parsed_emb])
            self.assertEqual(summary["verdict"], "HARDWARE_DRAM_BITFLIP_CONFIRMED")
            self.assertEqual(summary["flipped_bit_histogram"], {"bit_56": 2, "bit_57": 1})

    def test_malformed_headers_oom_cap_and_directory_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Bad signature
            bad_sig = Path(tmp) / "bad_sig.dmp"
            bad_sig.write_bytes(b"NOTADUMP" + b"\x00" * 0x2100)
            with self.assertRaises(ValueError):
                parse_minidump(str(bad_sig))

            # Truncated PAGEDU64 dump
            trunc_path = Path(tmp) / "truncated.dmp"
            trunc_path.write_bytes(b"PAGEDU64" + b"\x00" * 32)
            with self.assertRaises(ValueError):
                parse_minidump(str(trunc_path))

            # Malformed ctx_off == 0 must be rejected (must not read header bytes as CPU registers)
            zero_ctx = Path(tmp) / "zero_ctx.dmp"
            zero_ctx.write_bytes(_build_synthetic_pagedu64(0, ctx_off=0))
            with self.assertRaises(ValueError):
                parse_minidump(str(zero_ctx))

            # Regression: top_of_stack == 0 and p3 == 0 with large stk_sz must NOT falsely match stack CONTEXT
            zero_tos = Path(tmp) / "zero_tos.dmp"
            zero_tos.write_bytes(
                _build_synthetic_pagedu64(
                    0xFEFFDF87873AF040,
                    top_of_stack=0,
                    p3=0,
                    p4=0,
                    stk_sz=0x800,
                    drv_off=0x3200,
                    buf_size=0x3800,
                )
            )
            parsed_zero_tos = parse_minidump(str(zero_tos))
            self.assertEqual(parsed_zero_tos["context_source"], "primary")
            self.assertEqual(len(parsed_zero_tos["bitflips"]), 1)

            # Out-of-bounds drv_cnt and odd truncated UTF-16LE driver name should not crash
            corrupt_drv = bytearray(_build_synthetic_pagedu64(0, drv_cnt=999999))
            struct.pack_into("<I", corrupt_drv, 0x2A00, 500)  # Claim 500 chars near EOF
            corrupt_drv = corrupt_drv[: 0x2A00 + 4 + 7]  # Odd 7 bytes remaining
            odd_path = Path(tmp) / "odd_utf16.DMP"  # Uppercase .DMP tests case-insensitive scan
            odd_path.write_bytes(bytes(corrupt_drv))
            parsed_odd = parse_minidump(str(odd_path))
            self.assertEqual(parsed_odd["bitflips"], [])

            # Oversized file protection (OOM cap)
            big_path = Path(tmp) / "huge.dmp"
            big_path.write_bytes(_build_synthetic_pagedu64(0, buf_size=0x5000))
            with self.assertRaises(ValueError):
                parse_minidump(str(big_path), max_bytes=0x3000)

            # Directory scan + summary verdicts
            dir_results = analyze_minidump_directory(tmp)
            self.assertEqual(len(dir_results), 6)
            self.assertEqual(summarize_minidump_results([])["verdict"], "NO_DUMPS")
            self.assertEqual(summarize_minidump_results([parsed_odd])["verdict"], "NO_UPPER_BITFLIP_DETECTED")
            self.assertEqual(
                summarize_minidump_results([{"file": "x.dmp", "error": "bad"}])["verdict"],
                "PARSE_ERRORS_ONLY",
            )
            self.assertEqual(analyze_minidump_directory(str(Path(tmp) / "nonexistent")), [])


class TestDramClusterAndHunterMath(unittest.TestCase):
    def test_infer_dram_row_twins_and_imc_synthesis(self) -> None:
        twins = infer_dram_row_twins([0x2C008B])
        self.assertIn(0x2C008B, twins)
        self.assertIn(0x2C008D, twins)
        self.assertEqual(0x2C008B ^ 6, 0x2C008D)

        bank_family = synthesize_imc_bank_pfns([0x2C008B])
        self.assertGreater(len(bank_family), 10)
        self.assertIn(0x2C008B, bank_family)

        with self.assertRaises(ValueError):
            synthesize_imc_bank_pfns([0x2C008B], offsets=(9,))

    def test_analyze_pfn_clusters_severities_and_snapshot_diff(self) -> None:
        clean = analyze_pfn_clusters([], total_ram_gb=64.0)
        self.assertEqual(clean["health_score"], 100)
        self.assertEqual(clean["severity"], "CLEAN")

        # 0x2C008B without its 0x2C008D twin should report missing twin
        partial = analyze_pfn_clusters([0x2C008B], total_ram_gb=64.0)
        self.assertEqual(partial["missing_row_twins"], ["0x2c008d"])
        self.assertEqual(partial["severity"], "CONTAINED_CLUSTER")

        paired = analyze_pfn_clusters([0x2C008B, 0x2C008D], total_ram_gb=64.0)
        self.assertEqual(paired["missing_row_twins"], [])

        # Multi-rank decay (4 distinct 1GB bands)
        multi_rank = analyze_pfn_clusters([i << 18 | 3 for i in range(1, 5)], total_ram_gb=64.0)
        self.assertEqual(multi_rank["severity"], "MULTI_RANK_DECAY")

        # Severe scatter (>6 distinct 1GB bands)
        severe = analyze_pfn_clusters([i << 18 | 3 for i in range(1, 10)], total_ram_gb=64.0)
        self.assertEqual(severe["severity"], "SEVERE_SCATTER")

        snap_old = {
            "isolated_pfns_hex": ["0x2c008b", "0x2c008d"],
            "excised_pfns_hex": [],
            "physical_ranges": [{"index": 0}],
            "cluster_analysis": paired,
        }
        snap_new = {
            "isolated_pfns_hex": ["0x2c008b", "0x2c008d", "0x6c28cb", "0x6c28cd"],
            "excised_pfns_hex": ["0x2c008b", "0x2c008d"],
            "physical_ranges": [{"index": 0}, {"index": 1}, {"index": 2}],
            "cluster_analysis": analyze_pfn_clusters(
                [0x2C008B, 0x2C008D, 0x6C28CB, 0x6C28CD], total_ram_gb=64.0
            ),
        }
        diff = diff_status_snapshots(snap_old, snap_new)
        self.assertEqual(diff["status"], "EXPANDED_NEW_BAND")
        self.assertEqual(diff["added_pfns_hex"], ["0x6c28cb", "0x6c28cd"])
        self.assertEqual(diff["newly_excised_pfns_hex"], ["0x2c008b", "0x2c008d"])

    def test_compute_decommit_spans_and_autotune(self) -> None:
        base = 0x10000000
        block_sz = 10 * 4096  # 10 pages
        # Bad pages at page 2 and page 7 -> healthy spans [0..2), [3..7), [8..10)
        spans = compute_decommit_spans(base, block_sz, [base + 2 * 4096, base + 7 * 4096])
        self.assertEqual(
            spans,
            [
                (base, 2 * 4096),
                (base + 3 * 4096, 4 * 4096),
                (base + 8 * 4096, 2 * 4096),
            ],
        )
        # Edge cases: empty block, no bad pages, all pages bad, boundary bad pages
        self.assertEqual(compute_decommit_spans(base, 0, []), [])
        self.assertEqual(compute_decommit_spans(base, block_sz, []), [(base, block_sz)])
        self.assertEqual(
            compute_decommit_spans(base, 2 * 4096, [base, base + 4096]),
            [],
        )
        self.assertEqual(
            compute_decommit_spans(base, 3 * 4096, [base + 123, base + 2 * 4096 + 7]),
            [(base + 4096, 4096)],
        )

        rec = recommend_hunter_params()
        self.assertGreaterEqual(rec["window_batches"], 2)
        self.assertGreater(rec["batch_gb"], 0.0)


if __name__ == "__main__":
    unittest.main()

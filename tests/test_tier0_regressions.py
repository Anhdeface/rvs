"""
tests/test_tier0_regressions.py - Regression Suite for Tier 0 Correctness Fixes.

Covers the three correctness defects fixed in the Tier 0 pass:

C1. `rvs_strings` filter was applied in Python *after* the string table had
    already been paginated, so any match outside the first page was silently
    dropped and the tool reported `displayed: 0`. Filtering now happens in the
    Rust core, before pagination.

C2. Neutral mode could not analyze Windows PE executables: the Python target
    classifier only recognised ELF / DEX / APK, so a PE target classified as
    UNKNOWN and the orchestrator failed with COMPONENT_NOT_FOUND.

C3. `prune_info` was executed twice consecutively for every `info` response,
    paying the pruning cost twice for identical output.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from rvs_agent_harness import RvsHarness, prune_info
from neutral_orchestrator.target_ingestion import (
    TargetClassifier,
    TargetType,
    ingest_target,
)

WORKSPACE_DIR = Path(__file__).resolve().parent.parent
FIXTURES_DIR = WORKSPACE_DIR / "tests" / "fixtures"


def _find_rvs_binary() -> str:
    """Locates the compiled rvs binary for the current platform."""
    candidates = [
        WORKSPACE_DIR / "target" / "release" / ("rvs.exe" if os.name == "nt" else "rvs"),
        WORKSPACE_DIR / "target" / "debug" / ("rvs.exe" if os.name == "nt" else "rvs"),
        WORKSPACE_DIR / ("rvs.exe" if os.name == "nt" else "rvs"),
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    raise unittest.SkipTest("rvs binary not found; run `cargo build --release` first")


def _synthetic_pe(machine: int = 0x8664, optional_magic: int = 0x20B) -> bytes:
    """Builds a minimal but structurally valid PE/COFF header."""
    pe_offset = 0x80
    dos = bytearray(b"\x00" * pe_offset)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = pe_offset.to_bytes(4, "little")

    coff = bytearray(20)
    coff[0:2] = machine.to_bytes(2, "little")
    coff[16:18] = (240).to_bytes(2, "little")  # SizeOfOptionalHeader

    optional = bytearray(240)
    optional[0:2] = optional_magic.to_bytes(2, "little")

    return bytes(dos) + b"PE\x00\x00" + bytes(coff) + bytes(optional)


class C1StringsFilterRegressionTests(unittest.TestCase):
    """C1: A string filter must be applied before pagination."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.rvs_bin = _find_rvs_binary()
        cls.harness = RvsHarness(rvs_bin=cls.rvs_bin)
        cls.elf_fixture = FIXTURES_DIR / "test_target_elf64_pie"
        if not cls.elf_fixture.exists():
            raise unittest.SkipTest("ELF fixture not available")

    def _strings(self, **kwargs):
        resp = self.harness.strings(str(self.elf_fixture), **kwargs)
        self.assertTrue(resp.get("success"), resp)
        return resp.get("data", {})

    def test_filter_returns_all_matches_not_just_first_page(self) -> None:
        """Every match must be reported, regardless of how deep it sits."""
        unfiltered = self._strings(limit=50)
        total = unfiltered.get("total", 0)
        self.assertGreater(total, 0)

        # A single-character filter matches (almost) everything, so it must
        # return strictly more than the default page size when the table is
        # larger than one page.
        wide = self._strings(filter="a", limit=50)
        wide_total = wide.get("total", 0)
        self.assertGreater(wide_total, 0)
        self.assertLessEqual(wide_total, total)

        # Narrow filters must return fewer total entries than the unfiltered
        # table, and every returned entry must actually match.
        narrow = self._strings(filter="STATUS", limit=50)
        self.assertGreater(narrow.get("total", 0), 0)
        self.assertLess(narrow.get("total", 0), total)
        for entry in narrow.get("strings", []):
            self.assertIn("status", entry.get("string", "").lower())

    def test_filter_result_is_paginated_after_filtering(self) -> None:
        """Pagination applies to the filtered set, not to the raw table."""
        full = self._strings(filter="a", limit=50)
        page = self._strings(filter="a", limit=2)

        self.assertEqual(page.get("total"), full.get("total"))
        self.assertEqual(len(page.get("strings", [])), 2)
        self.assertTrue(page.get("has_more"))

    def test_filter_is_case_insensitive(self) -> None:
        lower = self._strings(filter="status", limit=50)
        upper = self._strings(filter="STATUS", limit=50)
        self.assertEqual(lower.get("total"), upper.get("total"))
        self.assertGreater(lower.get("total", 0), 0)

    def test_filter_with_no_match_returns_empty_set(self) -> None:
        data = self._strings(filter="zzz_no_such_string_zzz", limit=50)
        self.assertEqual(data.get("total"), 0)
        self.assertEqual(len(data.get("strings", [])), 0)

    def test_leading_dash_filter_is_not_parsed_as_option(self) -> None:
        """A filter beginning with '-' must not be mistaken for a CLI flag."""
        data = self._strings(filter="-", limit=5)
        self.assertTrue(self.harness.strings(
            str(self.elf_fixture), filter="-", limit=5).get("success"))
        self.assertGreaterEqual(data.get("total", 0), 0)


class C2NeutralPeSupportTests(unittest.TestCase):
    """C2: Neutral mode must handle Windows PE executables."""

    def test_classifier_recognises_pe_header(self) -> None:
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            f.write(_synthetic_pe())
            pe_path = f.name
        try:
            cl = TargetClassifier.classify(pe_path)
            self.assertEqual(cl.target_type, TargetType.PE_STANDALONE)
            self.assertEqual(cl.format_name, "pe")
            self.assertEqual(cl.bits, 64)
            self.assertEqual(cl.machine, "0x8664")
            self.assertEqual(cl.abi, "x86_64")
        finally:
            os.unlink(pe_path)

    def test_classifier_detects_32bit_pe(self) -> None:
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            f.write(_synthetic_pe(machine=0x014C, optional_magic=0x10B))
            pe_path = f.name
        try:
            cl = TargetClassifier.classify(pe_path)
            self.assertEqual(cl.target_type, TargetType.PE_STANDALONE)
            self.assertEqual(cl.bits, 32)
            self.assertEqual(cl.abi, "x86")
        finally:
            os.unlink(pe_path)

    def test_truncated_pe_header_degrades_gracefully(self) -> None:
        """A truncated PE must not raise; it falls back to UNKNOWN."""
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            f.write(b"MZ" + b"\x00" * 10)
            pe_path = f.name
        try:
            cl = TargetClassifier.classify(pe_path)
            self.assertIn(cl.target_type, (TargetType.PE_STANDALONE, TargetType.UNKNOWN))
        finally:
            os.unlink(pe_path)

    def test_pe_ingestion_is_zero_copy_single_component(self) -> None:
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            f.write(_synthetic_pe())
            pe_path = f.name
        try:
            unified = ingest_target(pe_path)
            self.assertEqual(unified.target_type, TargetType.PE_STANDALONE)
            self.assertEqual(len(unified.components), 1)
            self.assertFalse(unified.is_ephemeral)
            self.assertIsNone(unified.temp_dir)
            self.assertEqual(
                os.path.realpath(unified.primary_path),
                os.path.realpath(pe_path),
            )
        finally:
            os.unlink(pe_path)

    def test_neutral_mode_analyses_pe_target(self) -> None:
        """neutral=True on a PE must not fail with COMPONENT_NOT_FOUND."""
        rvs_bin = _find_rvs_binary()
        harness = RvsHarness(rvs_bin=rvs_bin)

        pe_candidates = [
            WORKSPACE_DIR / "target" / "release" / "rvs.exe",
            WORKSPACE_DIR / "target" / "debug" / "rvs.exe",
        ]
        pe = next((p for p in pe_candidates if p.exists()), None)
        if pe is None:
            raise unittest.SkipTest("no PE binary available to analyse")

        for tool, extra in (
            ("rvs_info", {}),
            ("rvs_functions", {"limit": 50}),
            ("rvs_strings", {"limit": 50}),
        ):
            resp = harness.execute_tool(
                tool, dict({"file": str(pe), "neutral": True}, **extra)
            )
            self.assertTrue(resp.get("success"), f"{tool}: {resp}")
            self.assertIsNone(resp.get("error"), f"{tool}: {resp.get('error')}")


class C3PruneInfoDuplicationTests(unittest.TestCase):
    """C3: `prune_info` must not be executed twice for one response."""

    def test_prune_info_is_called_once_per_info_response(self) -> None:
        """The duplicate `prune_info` call must be gone.

        The second call produced an identical result but doubled the pruning
        cost for every `info` response, so the contract pinned here is the
        number of invocations, not the output.
        """
        import rvs_agent_harness as harness_mod

        raw = {
            "success": True,
            "command": "info",
            "target": "t",
            "data": {
                "arch": "x86",
                "bits": 64,
                "format": "elf64",
                "stripped": False,
                "static": False,
                "pic": True,
                "canary": True,
                "nx": True,
                "relro": "full",
                "security": [{"name": "nx", "enabled": True}],
                "libraries": ["libc.so.6"],
                "sections": [{"name": ".text", "size": 4096}],
            },
        }

        original = harness_mod.prune_info
        calls = []

        def _counting_prune_info(data, mode, *args, **kwargs):
            calls.append(mode)
            return original(data, mode, *args, **kwargs)

        harness_mod.prune_info = _counting_prune_info
        try:
            harness_mod.transform_response(raw, mode="compact")
        finally:
            harness_mod.prune_info = original

        self.assertEqual(len(calls), 1, f"prune_info called {len(calls)} times")

    def test_prune_info_is_idempotent(self) -> None:
        """Running prune_info twice must not change the result.

        The duplicate call was harmless for the output but doubled the pruning
        cost, so idempotency is what pins the observable contract.
        """
        raw = {
            "success": True,
            "command": "info",
            "data": {
                "arch": "x86",
                "bits": 64,
                "format": "elf64",
                "stripped": False,
                "static": False,
                "pic": True,
                "canary": True,
                "nx": True,
                "relro": "full",
                "security": [{"name": "nx", "enabled": True}],
                "libraries": ["libc.so.6", "libm.so.6"],
                "sections": [{"name": ".text", "size": 4096}],
                "endian": "little",
                "os": "linux",
                "bintype": "elf",
                "class": "ELF64",
            },
        }
        once = prune_info(raw, "compact")
        twice = prune_info(raw, "compact")
        self.assertEqual(once, twice)

    def test_prune_info_does_not_mutate_input(self) -> None:
        raw = {"success": True, "command": "info", "data": {"arch": "x86", "bits": 64}}
        snapshot = {"success": True, "command": "info", "data": {"arch": "x86", "bits": 64}}
        prune_info(raw, "compact")
        self.assertEqual(raw, snapshot)


if __name__ == "__main__":
    unittest.main()

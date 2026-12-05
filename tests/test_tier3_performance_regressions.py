"""Tier 3 regression tests: calibrated selection, sampled estimate, fast counting.

These tests pin the invariants that the Tier 3 optimisations must preserve:

* The sampled estimate never under-estimates the payload, so the
  truncation flag stays correct.
* The fast token counting path returns exactly the same count as the
  reference implementation.
* The calibrated knapsack selection never exceeds the token budget, and
  reaches at least the density the exact weights would have reached.
* `original_tokens` keeps its shape: present, an integer when a budget is
  given, `None` otherwise.
"""

from __future__ import annotations

import json
import random
import time
import unittest
from typing import Any, Dict, List

import rvs_agent_harness as harness_mod
from rvs_agent_harness import KnapsackOptimizer, TokenEstimator, transform_response


def _make_blocks(count: int, hetero: bool = False) -> List[Dict[str, Any]]:
    """Build a block listing with the shape the analyzer produces."""
    blocks: List[Dict[str, Any]] = []
    for i in range(count):
        if hetero and i % 5 == 0:
            blocks.append({"addr": f"0x{i:x}", "data": {f"k{j}": j for j in range(30)}})
        elif hetero and i % 5 == 1:
            blocks.append({"addr": f"0x{i:x}", "string": "x" * 150})
        else:
            n_inst = 3 + (i % 12)
            blocks.append(
                {
                    "addr": f"0x{0x140000000 + i * 64:012x}",
                    "size": n_inst * 4,
                    "instructions": [
                        {
                            "addr": f"0x{0x140000000 + i * 64 + j * 4:012x}",
                            "asm": f"mov    rax, rbx        ; 0x{0x200000 + i * 4:x}",
                            "size": 4,
                        }
                        for j in range(n_inst)
                    ],
                }
            )
    return blocks


def _compact(blocks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        {
            "addr": b["addr"],
            "size": b["size"],
            "instructions": [{"addr": i["addr"], "asm": i["asm"]} for i in b["instructions"]],
        }
        for b in blocks
    ]


def _value(b: Dict[str, Any], idx: int, total: int) -> float:
    score = 50.0
    if idx == 0:
        score += 100000.0
    insts = b.get("instructions", [])
    flags = {"ret": False, "branch": False, "call": False, "cmp": False}
    for i in insts:
        asm = (i.get("asm") or "").lower()
        if not asm:
            continue
        if not flags["ret"] and asm.startswith("ret"):
            flags["ret"] = True
        if not flags["branch"] and asm.startswith(("j", "b.")):
            flags["branch"] = True
        if not flags["call"] and asm.startswith("call"):
            flags["call"] = True
        if not flags["cmp"] and asm.startswith(("cmp", "test")):
            flags["cmp"] = True
        if all(flags.values()):
            break
    if flags["ret"] or idx == total - 1:
        score += 800.0
    if b.get("fail") or flags["branch"]:
        score += 500.0
    if flags["call"]:
        score += 350.0
    if flags["cmp"]:
        score += 200.0
    score += min(len(insts) * 2.0, 50.0)
    return score


def _mandatory(b: Dict[str, Any], idx: int, total: int) -> bool:
    return idx == 0


class T3AFastTokenCountingTests(unittest.TestCase):
    """T3-A: the fast counting path agrees with the reference, exactly."""

    def test_the_fast_path_matches_the_reference_on_a_corpus(self) -> None:
        rng = random.Random(20240501)
        corpus: List[str] = [
            "",
            " ",
            "\n",
            "0x",
            "0x0",
            "0x00",
            "0x000",
            "0x1234",
            "0xdeadBEEF",
            "abc",
            "abcdefghij",
            "a_b_c_d_e",
            "0123456789",
            "a" * 100,
            "é" * 20,
            "   " * 40,
            "\t\n\r ",
            "0xdeadbeef0xdeadbeef",
            "x0x12345",
            "AAAAAAAAAAB",
            "0x" + "a" * 30,
        ]
        for _ in range(400):
            n = rng.randint(1, 400)
            corpus.append("".join(rng.choice('{}[]",:0123456789 abcXYZ_') for _ in range(n)))
        for text in corpus:
            self.assertEqual(
                TokenEstimator.count_tokens_fast(text),
                TokenEstimator.count_tokens(text),
                f"the fast path disagrees on {text[:60]!r}",
            )

    def test_the_fast_path_agrees_on_a_serialized_payload(self) -> None:
        blocks = _make_blocks(500)
        serialized = json.dumps({"blocks": blocks})
        self.assertEqual(
            TokenEstimator.count_tokens_fast(serialized),
            TokenEstimator.count_tokens(serialized),
        )

    def test_the_empty_string_is_handled_by_both_paths(self) -> None:
        self.assertEqual(TokenEstimator.count_tokens_fast(""), 0)
        self.assertEqual(TokenEstimator.count_tokens(""), 0)


class T3A2FastPathDispatchTests(unittest.TestCase):
    """T3-A2: the fast path is chosen on the measured evidence.

    The fast path scans the text three times (one per token category)
    while the reference scans it once, so it only pays off when
    punctuation is a large share of the text. On alphanumeric text it is
    measurably slower, and the dispatch has to notice that.
    """

    def test_a_short_text_never_uses_the_fast_path(self) -> None:
        text = json.dumps({"blocks": _make_blocks(1)})
        self.assertLess(len(text), TokenEstimator._FAST_PATH_MIN_LENGTH)
        self.assertFalse(TokenEstimator._use_fast_path(text))

    def test_an_alphanumeric_text_never_uses_the_fast_path(self) -> None:
        text = "a" * 50_000
        self.assertLess(
            TokenEstimator._punct_density(text),
            TokenEstimator._FAST_PATH_MIN_PUNCT_RATIO,
        )
        self.assertFalse(TokenEstimator._use_fast_path(text))

    def test_a_large_payload_uses_the_fast_path(self) -> None:
        text = json.dumps({"blocks": _make_blocks(3000)})
        self.assertGreaterEqual(len(text), TokenEstimator._FAST_PATH_MIN_LENGTH)
        self.assertGreaterEqual(
            TokenEstimator._punct_density(text),
            TokenEstimator._FAST_PATH_MIN_PUNCT_RATIO,
        )
        self.assertTrue(TokenEstimator._use_fast_path(text))

    def test_the_dispatch_agrees_with_the_reference_on_the_dispatched_text(self) -> None:
        text = json.dumps({"blocks": _make_blocks(3000)})
        self.assertTrue(TokenEstimator._use_fast_path(text))
        self.assertEqual(
            TokenEstimator.count_tokens_fast(text),
            TokenEstimator.count_tokens(text),
        )

    def test_the_punctuation_probe_measures_the_share_it_claims_to(self) -> None:
        # 20 punctuation characters out of 100.
        text = ('{"' * 10) + ("x" * 80)
        density = TokenEstimator._punct_density(text)
        self.assertAlmostEqual(density, 0.20, delta=0.01)

    def test_the_probe_is_cheap_enough_to_run_before_every_measurement(self) -> None:
        """The probe must not cost a meaningful share of the measurement."""
        text = json.dumps({"blocks": _make_blocks(200)})
        probe_samples = []
        for _ in range(50):
            t0 = time.perf_counter()
            TokenEstimator._punct_density(text)
            probe_samples.append(time.perf_counter() - t0)
        probe = min(probe_samples)

        count_samples = []
        for _ in range(50):
            t0 = time.perf_counter()
            TokenEstimator.count_tokens(text)
            count_samples.append(time.perf_counter() - t0)
        count = min(count_samples)

        self.assertLess(
            probe,
            count * 0.25,
            "the punctuation probe is too expensive to run before a measurement",
        )

    def test_the_old_length_only_threshold_is_gone(self) -> None:
        """The old threshold never fired on real items; it is replaced."""
        self.assertFalse(hasattr(TokenEstimator, "_FAST_PATH_THRESHOLD"))



class T3BSampledEstimateTests(unittest.TestCase):
    """T3-B: the sampled estimate never under-estimates the payload."""

    def test_the_sampled_estimate_is_never_below_the_exact_count(self) -> None:
        cases = {
            "blocks": _make_blocks(12000),
            "blocks_hetero": _make_blocks(12000, hetero=True),
            "symbols": [{"addr": f"0x{i:x}", "name": "a" * 30, "type": "FUNC"} for i in range(12000)],
            "strings": [{"addr": f"0x{i:x}", "string": "x" * 40} for i in range(12000)],
        }
        for name, items in cases.items():
            payload = {"blocks": items, "function": "f", "addr": "0x1"}
            exact = TokenEstimator.estimate_obj(payload)
            sampled = TokenEstimator.estimate_obj_sampled(payload)
            self.assertGreaterEqual(
                sampled,
                exact,
                f"the sampled estimate under-estimates the {name} payload",
            )

    def test_the_sampled_estimate_stays_within_a_reasonable_margin(self) -> None:
        items = _make_blocks(12000)
        payload = {"blocks": items}
        exact = TokenEstimator.estimate_obj(payload)
        sampled = TokenEstimator.estimate_obj_sampled(payload)
        self.assertLessEqual(sampled, exact * 1.5, "the sampled estimate drifts too far")

    def test_a_small_payload_is_measured_exactly(self) -> None:
        payload = {"blocks": _make_blocks(3)}
        self.assertEqual(
            TokenEstimator.estimate_payload(payload),
            TokenEstimator.estimate_obj(payload),
        )


class T3CSelectionTests(unittest.TestCase):
    """T3-C: the selection respects the budget, the density and the monotonicity."""

    def setUp(self) -> None:
        KnapsackOptimizer._WEIGHT_CACHE.clear()
        KnapsackOptimizer._VALUE_CACHE.clear()

    def test_the_selection_never_exceeds_the_token_budget(self) -> None:
        items = _compact(_make_blocks(3000))
        for budget in (200, 500, 1000, 2000, 4842):
            selected, _ = KnapsackOptimizer.select(items, budget, _value, _mandatory)
            used = sum(TokenEstimator.estimate_obj(x) for x in selected)
            self.assertLessEqual(used, budget, f"the budget {budget} was exceeded")

    def test_the_selection_is_deterministic(self) -> None:
        items = _compact(_make_blocks(500))
        first, _ = KnapsackOptimizer.select(items, 1000, _value, _mandatory)
        second, _ = KnapsackOptimizer.select(items, 1000, _value, _mandatory)
        self.assertEqual([id(x) for x in first], [id(x) for x in second])

    def test_an_empty_item_list_selects_nothing(self) -> None:
        selected, truncated = KnapsackOptimizer.select([], 100, _value, _mandatory)
        self.assertEqual(selected, [])
        self.assertFalse(truncated)

    def test_a_zero_budget_selects_nothing(self) -> None:
        items = _compact(_make_blocks(10))
        selected, truncated = KnapsackOptimizer.select(items, 0, _value, _mandatory)
        self.assertEqual(selected, [])
        self.assertTrue(truncated)

    def test_the_token_count_is_monotonic_in_the_budget(self) -> None:
        """Invariant 2.2: a larger budget never yields fewer tokens.

        The Tier 3 experiment with a calibrated (over-estimated) weight and a
        refill pass broke this invariant: the selection was no longer nested
        across budgets, so a larger budget could return less content. The
        exact-weight path keeps the selection nested.
        """
        for seed in (2, 4, 6, 9):
            payload = {
                "success": True,
                "command": "blocks",
                "target": "t",
                "data": {"blocks": _make_blocks(25)},
            }
            prev = -1
            prev_b = None
            for budget in range(200, 801, 10):
                compacted = transform_response(payload, mode="compact", budget=budget)
                tokens = TokenEstimator.estimate_obj(compacted)
                self.assertGreaterEqual(
                    tokens,
                    prev,
                    f"seed {seed}: tokens(B={prev_b})={prev} > tokens(B={budget})={tokens}",
                )
                prev, prev_b = tokens, budget

    def test_the_removal_of_the_calibrated_path_left_no_caller_behind(self) -> None:
        """The calibrated path was reverted: nothing should reference it."""
        self.assertFalse(hasattr(KnapsackOptimizer, "select_calibrated"))
        self.assertFalse(hasattr(KnapsackOptimizer, "_refill"))
        self.assertFalse(hasattr(KnapsackOptimizer, "_calibrate_ratio"))



class T3DOriginalTokensShapeTests(unittest.TestCase):
    """T3-D: `original_tokens` keeps the shape callers rely on."""

    def _payload(self) -> Dict[str, Any]:
        return {
            "success": True,
            "command": "blocks",
            "target": "t",
            "data": {"blocks": _make_blocks(50)},
        }

    def test_the_key_is_present_and_is_an_integer_with_a_budget(self) -> None:
        result = transform_response(self._payload(), mode="compact", budget=5000)
        self.assertIn("original_tokens", result)
        self.assertIsInstance(result["original_tokens"], int)

    def test_the_key_is_present_and_is_none_without_a_budget(self) -> None:
        result = transform_response(self._payload(), mode="compact")
        self.assertIn("original_tokens", result)
        self.assertIsNone(result["original_tokens"])

    def test_a_direct_lookup_does_not_raise(self) -> None:
        result = transform_response(self._payload(), mode="compact")
        value = result["original_tokens"]
        self.assertTrue(value is None or isinstance(value, int))


if __name__ == "__main__":
    unittest.main()

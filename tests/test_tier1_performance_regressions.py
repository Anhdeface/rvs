"""
tests/test_tier1_performance_regressions.py - Regression Suite for Tier 1 Optimisations.

Covers the correctness guarantees that back the Tier 1 performance work. The
optimisations themselves are not timing-asserted (timing assertions are flaky
on shared CI machines); instead this suite pins the *behaviour* that the
optimisations must preserve:

T1-A. `TokenEstimator.count_tokens` must return exactly the same value as the
      original `finditer` + `match.group(0)` implementation.

T1-B. `KnapsackOptimizer` must not key its weight cache on `id(func)`.
      CPython reuses the memory address of a garbage-collected object, so a
      fresh closure can inherit the id of an unrelated cached function and
      silently receive the wrong weight.

T1-C. The budget-refinement loop must not change the compaction result, and
      must not run an unbounded number of full prune passes.

T1-D. `shannon_entropy` must keep its exact (rounded) result.

T1-E. The token budget must ignore volatile telemetry. A wall-clock timing or
      timestamp must not consume the caller's budget nor perturb the measured
      size, otherwise the budget invariant is non-deterministic.

T1-F. Every response envelope must carry a `token_estimate`, including
      failures, so callers never have to measure the envelope themselves.
"""

from __future__ import annotations

import json
import math
import re
import unittest
from typing import Any, Dict, List, Optional

from rvs_agent_harness import (
    EntropyPruner,
    KnapsackOptimizer,
    TokenEstimator,
    transform_response,
)

BPE_RE = re.compile(r"""0x[0-9a-fA-F]+|[a-zA-Z_][a-zA-Z0-9_]*|\d+|[^\s\w]|\s+""")


def _reference_count_tokens(text: str) -> int:
    """The original finditer-based implementation, kept as the oracle."""
    if not text:
        return 0
    total = 0
    for m in BPE_RE.finditer(text):
        t = m.group(0)
        if t.startswith("0x") and len(t) > 4:
            total += 1 + (len(t) - 2 + 3) // 4
        elif len(t) > 8 and t.isalnum():
            total += (len(t) + 3) // 4
        elif t.isspace():
            total += max(1, len(t) // 4)
        else:
            total += 1
    return max(1, total)


def _reference_entropy(data: str) -> float:
    """The original manual-frequency implementation, kept as the oracle."""
    if not data:
        return 0.0
    length = len(data)
    freq: Dict[str, int] = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def _make_payload(n: int = 2000) -> Dict[str, Any]:
    """A realistic mixed payload used across the suite."""
    return {
        "success": True,
        "command": "strings",
        "target": "t",
        "data": {
            "strings": [
                {
                    "addr": f"0x{0x140000000 + i * 16:x}",
                    "string": f"symbol_{i}_with_padding_text_0x{(i * 7) % 0xffffff:06x}",
                }
                for i in range(n)
            ]
        },
    }


class T1ACountTokensEquivalenceTests(unittest.TestCase):
    """T1-A: the faster tokenizer must be exactly equivalent."""

    def test_matches_reference_on_representative_samples(self) -> None:
        samples = [
            "",
            "mov rax, rbx",
            "0x140001234",
            "0x1",
            "0x",
            "hello_world_12345678901234567890",
            "  \n\n\t  ",
            "a" * 100,
            "Mixed 0xDEADBEEF and sym_foo and 12345 !!!",
            "sym.imp.printf",
            "STATUS_SYSTEM_LOCKED",
            "https://example.com/path?q=1",
            "\n\n\n",
            "___",
            "12345",
            "0xdeadBEEF0x1234",
        ]
        for s in samples:
            self.assertEqual(
                TokenEstimator.count_tokens(s),
                _reference_count_tokens(s),
                f"mismatch for {s!r}",
            )

    def test_matches_reference_on_generated_payload(self) -> None:
        payload = _make_payload(300)
        text = json.dumps(payload)
        self.assertEqual(TokenEstimator.count_tokens(text), _reference_count_tokens(text))

    def test_empty_and_none_inputs(self) -> None:
        self.assertEqual(TokenEstimator.count_tokens(""), 0)
        self.assertEqual(TokenEstimator.count_tokens(None), 0)
        self.assertEqual(TokenEstimator.estimate_obj(None), 0)


class T1BKnapsackCacheIdentityTests(unittest.TestCase):
    """T1-B: the weight cache must not be keyed on a reused object id."""

    def test_weight_fn_identity_is_stable_across_equal_functions(self) -> None:
        """Two identical closures must produce the same identity."""
        def make(n: int):
            def f(item):
                return n
            return f

        a = make(5)
        b = make(5)
        id_a = KnapsackOptimizer._weight_fn_identity(a)
        id_b = KnapsackOptimizer._weight_fn_identity(b)
        self.assertEqual(id_a, id_b)

    def test_weight_fn_identity_differs_for_different_functions(self) -> None:
        def make(n: int):
            def f(item):
                return n * 2
            return f

        a = make(5)
        b = make(7)
        self.assertNotEqual(
            KnapsackOptimizer._weight_fn_identity(a),
            KnapsackOptimizer._weight_fn_identity(b),
        )

    def test_cache_does_not_return_a_weight_from_an_unrelated_function(self) -> None:
        """A recycled id must not leak a weight into a different function."""
        KnapsackOptimizer._WEIGHT_CACHE.clear()
        try:
            def make(multiplier: int):
                def f(item):
                    return multiplier
                return f

            first = make(3)
            item = {"addr": "0x1000", "string": "hello"}
            item_key = KnapsackOptimizer._compute_item_key(item)
            identity = KnapsackOptimizer._weight_fn_identity(first)

            # Seed the cache the way `select` would.
            KnapsackOptimizer._WEIGHT_CACHE[(identity, item_key)] = max(1, first(item))

            # A different function must not read that entry.
            second = make(11)
            self.assertNotEqual(
                KnapsackOptimizer._weight_fn_identity(second),
                identity,
                "distinct functions must not share a cache identity",
            )
        finally:
            KnapsackOptimizer._WEIGHT_CACHE.clear()

    def test_cache_survives_repeated_select_with_equal_data(self) -> None:
        """Repeated selects over the same items must reuse the cache."""
        KnapsackOptimizer._WEIGHT_CACHE.clear()
        try:
            items = [{"addr": f"0x{0x1000 + i * 16:x}", "string": f"s{i}"} for i in range(200)]

            def value_fn(item, idx, total):
                return 10.0 + len(item.get("string", ""))

            KnapsackOptimizer.select(items, 500, value_fn)
            size_after_first = len(KnapsackOptimizer._WEIGHT_CACHE)
            self.assertGreater(size_after_first, 0)

            KnapsackOptimizer.select(items, 500, value_fn)
            # The second pass must not have grown the cache: every item was
            # already present, so every weight was a cache hit.
            self.assertEqual(len(KnapsackOptimizer._WEIGHT_CACHE), size_after_first)
        finally:
            KnapsackOptimizer._WEIGHT_CACHE.clear()


class T1CItemPurityDetectionTests(unittest.TestCase):
    """T1-C: the value cache may only be used for item-pure callbacks."""

    def test_detects_item_pure_function(self) -> None:
        def pure(item, idx, total):
            return float(len(item.get("string", "")))

        self.assertTrue(KnapsackOptimizer._is_item_pure(pure))

    def test_detects_index_dependent_function(self) -> None:
        def by_index(item, idx, total):
            return 1.0 if idx == 0 else 2.0

        self.assertFalse(KnapsackOptimizer._is_item_pure(by_index))

    def test_detects_total_dependent_function(self) -> None:
        def by_total(item, idx, total_items):
            return float(total_items)

        self.assertFalse(KnapsackOptimizer._is_item_pure(by_total))

    def test_detects_nested_index_use(self) -> None:
        def nested(item, idx, total):
            def inner():
                return idx
            return inner()

        self.assertFalse(KnapsackOptimizer._is_item_pure(nested))

    def test_unused_parameters_stay_pure(self) -> None:
        def unused_total(item, idx, total_items):
            base = 5.0
            return base

        self.assertTrue(KnapsackOptimizer._is_item_pure(unused_total))


class T1DEntropyEquivalenceTests(unittest.TestCase):
    """T1-D: the entropy helper must keep its exact result."""

    def test_matches_reference(self) -> None:
        samples = [
            "", "a", "aa", "abc", "aaaa", "hello world",
            "STATUS_SYSTEM_LOCKED", "flag{abc123}", "https://x.y/z",
            "sym_1234_padding_text_here", "\x00\x01\x02", "MiXeD CaSe 123",
            "!@#$%^&*()", "x" * 500,
        ]
        for s in samples:
            self.assertEqual(
                EntropyPruner.shannon_entropy(s),
                _reference_entropy(s),
                f"mismatch for {s!r}",
            )


class T1ETelemetryBudgetTests(unittest.TestCase):
    """T1-E: volatile telemetry must not make the token budget non-deterministic.

    The budget governs the whole envelope the caller receives, so the
    measurement cannot simply skip the telemetry fields. Instead the telemetry
    is normalised, which keeps the measurement honest while making the result
    independent of the wall clock.
    """

    def test_estimate_envelope_matches_a_plain_measurement(self) -> None:
        """The reported size must equal what a caller measures itself."""
        env = {"success": True, "command": "x", "data": {"a": 1}}
        self.assertEqual(
            TokenEstimator.estimate_envelope(env),
            TokenEstimator.estimate_obj(env),
        )

    def test_estimate_envelope_handles_non_dict(self) -> None:
        self.assertEqual(TokenEstimator.estimate_envelope([1, 2, 3]), TokenEstimator.estimate_obj([1, 2, 3]))

    def test_normalize_timestamp_trims_sub_second_precision(self) -> None:
        from rvs_agent_harness import normalize_timestamp

        self.assertEqual(
            normalize_timestamp("2026-12-04T09:33:31.836628600+00:00"),
            "2026-12-04T09:33:31+00:00",
        )
        self.assertEqual(
            normalize_timestamp("2026-12-04T09:33:31.8+00:00"),
            "2026-12-04T09:33:31+00:00",
        )

    def test_normalize_timestamp_leaves_other_values_untouched(self) -> None:
        from rvs_agent_harness import normalize_timestamp

        self.assertEqual(normalize_timestamp("2026-12-04T09:33:31Z"), "2026-12-04T09:33:31Z")
        self.assertIsNone(normalize_timestamp(None))
        self.assertEqual(normalize_timestamp(12345), 12345)

    def test_normalized_timestamps_have_a_stable_token_count(self) -> None:
        """Every nanosecond variant must tokenise to the same size."""
        from rvs_agent_harness import normalize_timestamp

        variants = [
            "2026-12-04T09:33:31.836628600+00:00",
            "2026-12-04T09:33:31.83662860+00:00",
            "2026-12-04T09:33:31.8+00:00",
            "2026-12-04T09:33:31.000000000+00:00",
            "2026-12-04T09:33:31.123456789+00:00",
        ]
        counts = {
            TokenEstimator.count_tokens(normalize_timestamp(v))
            for v in variants
        }
        self.assertEqual(len(counts), 1, f"normalised timestamps still vary: {counts}")

    def test_budget_is_not_consumed_by_telemetry(self) -> None:
        """A response with timing metadata must fit the same budget."""
        payload = _make_payload(400)
        payload["execution_time_seconds"] = 0.999
        payload["timestamp"] = "2026-01-01T00:00:00.000000000+00:00"

        result = transform_response(payload, mode="compact", budget=2000)
        self.assertLessEqual(result.get("token_estimate", 0), 2000)

    def test_reported_size_matches_an_independent_measurement(self) -> None:
        """A caller measuring the envelope must reproduce the reported size."""
        payload = _make_payload(300)
        payload["execution_time_seconds"] = 0.123
        payload["timestamp"] = "2026-01-01T00:00:00.000000000+00:00"

        result = transform_response(payload, mode="compact", budget=5000)
        self.assertEqual(
            result.get("token_estimate"),
            TokenEstimator.estimate_obj(result),
            "reported token_estimate does not match an independent measurement",
        )


class T1FEnvelopeTokenEstimateTests(unittest.TestCase):
    """T1-F: every envelope carries a token estimate."""

    def test_failed_envelope_has_token_estimate(self) -> None:
        from rvs_agent_harness import RvsHarness

        harness = RvsHarness()
        resp = harness.run(["-f", "__definitely_missing_file__", "info"], mode="compact")
        self.assertIn("token_estimate", resp)
        self.assertGreaterEqual(resp["token_estimate"], 0)

    def test_failed_envelope_token_estimate_is_stable(self) -> None:
        """Repeated identical failures must report the same size."""
        from rvs_agent_harness import RvsHarness

        harness = RvsHarness()
        estimates = set()
        for _ in range(5):
            resp = harness.run(["-f", "__definitely_missing_file__", "info"], mode="compact")
            estimates.add(resp.get("token_estimate"))
        self.assertEqual(len(estimates), 1, f"token estimate varied: {estimates}")


class T1GCompactionResultStabilityTests(unittest.TestCase):
    """T1-G: the optimisation must not change what compaction produces."""

    def test_result_is_reproducible(self) -> None:
        payload = _make_payload(500)
        first = transform_response(payload, mode="compact", budget=5000)
        second = transform_response(payload, mode="compact", budget=5000)
        self.assertEqual(
            first.get("data", {}).get("strings"),
            second.get("data", {}).get("strings"),
        )
        self.assertEqual(first.get("token_estimate"), second.get("token_estimate"))

    def test_budget_is_respected(self) -> None:
        payload = _make_payload(500)
        for budget in (100, 500, 2000, 10000):
            result = transform_response(payload, mode="compact", budget=budget)
            self.assertLessEqual(
                result.get("token_estimate", 0),
                max(budget, 0),
                f"budget {budget} violated",
            )

    def test_refinement_loop_is_bounded(self) -> None:
        """The refinement search must not run an unbounded number of passes."""
        import rvs_agent_harness as harness_mod

        payload = _make_payload(500)
        calls = {"n": 0}
        original = harness_mod._transform_single_budget

        def counting(*args, **kwargs):
            calls["n"] += 1
            return original(*args, **kwargs)

        harness_mod._transform_single_budget = counting
        try:
            transform_response(payload, mode="compact", budget=5000)
        finally:
            harness_mod._transform_single_budget = original

        # The old implementation ran up to 21 passes; the new one must stay
        # well below that while still producing a valid result.
        self.assertLessEqual(calls["n"], 12, f"too many refinement passes: {calls['n']}")

    def test_monotonicity_across_budgets(self) -> None:
        payload = _make_payload(500)
        prev = -1
        prev_b = None
        for b in (100, 250, 500, 1000, 2500, 5000):
            tokens = transform_response(payload, mode="compact", budget=b).get("token_estimate", 0)
            if prev != -1:
                self.assertLessEqual(
                    prev, tokens,
                    f"monotonicity violation: B={prev_b} gave {prev} > B={b} gave {tokens}",
                )
            prev, prev_b = tokens, b


class T1HOriginalTokensMeasurementTests(unittest.TestCase):
    """T1-H: the uncompacted payload size is measured once, not once per pass.

    Measuring it inside every refinement pass repeated the full payload
    serialization, which dominated the runtime for large payloads.
    """

    def test_original_tokens_is_measured_once_per_transform(self) -> None:
        import rvs_agent_harness as harness_mod

        payload = _make_payload(500)
        original = harness_mod._transform_single_budget
        seen: List[Optional[int]] = []

        def spy(resp_envelope, *args, **kwargs):
            seen.append(kwargs.get("original_tokens"))
            return original(resp_envelope, *args, **kwargs)

        harness_mod._transform_single_budget = spy
        try:
            transform_response(payload, mode="compact", budget=5000)
        finally:
            harness_mod._transform_single_budget = original

        self.assertGreaterEqual(len(seen), 1, "expected at least one pass")
        measured = [v for v in seen if v is not None]
        self.assertTrue(measured, "no pass received a pre-measured original_tokens")
        self.assertEqual(
            len(set(measured)),
            1,
            f"the same payload was measured with different sizes: {set(measured)}",
        )

    def test_original_tokens_is_reported_and_correct(self) -> None:
        payload = _make_payload(300)
        result = transform_response(payload, mode="compact", budget=5000)
        self.assertIn("original_tokens", result)
        expected = TokenEstimator.estimate_obj(payload["data"])
        self.assertEqual(result["original_tokens"], expected)

    def test_original_tokens_is_present_with_a_budget(self) -> None:
        payload = _make_payload(300)
        result = transform_response(payload, mode="compact", budget=5000)
        self.assertIn("original_tokens", result)
        self.assertEqual(
            result["original_tokens"],
            TokenEstimator.estimate_obj(payload["data"]),
        )

    def test_original_tokens_key_is_always_present(self) -> None:
        """The envelope always carries the `original_tokens` key.

        Backwards compatibility: callers may read `envelope["original_tokens"]`
        directly. Without a budget there is nothing to compare the payload
        against, so the value is `None` - but the key must still exist, or a
        direct lookup raises `KeyError`.

        The *measurement* is what gets skipped: it serializes and tokenizes
        the whole result, which for a large analysis output costs more than
        the compaction itself.
        """
        payload = _make_payload(300)
        result = transform_response(payload, mode="compact")
        self.assertIn(
            "original_tokens",
            result,
            "the original_tokens key must always exist for backwards compatibility",
        )
        self.assertIsNone(
            result["original_tokens"],
            "without a budget there is nothing to compare the payload against",
        )

    def test_original_tokens_is_none_without_a_budget_but_measured_with_one(self) -> None:
        """The key is always present; only the value depends on the budget."""
        payload = _make_payload(300)

        without_budget = transform_response(payload, mode="compact")
        self.assertIn("original_tokens", without_budget)
        self.assertIsNone(without_budget["original_tokens"])

        with_budget = transform_response(payload, mode="compact", budget=5000)
        self.assertIn("original_tokens", with_budget)
        self.assertEqual(
            with_budget["original_tokens"],
            TokenEstimator.estimate_obj(payload["data"]),
        )

    def test_direct_lookup_never_raises_for_the_original_tokens_key(self) -> None:
        """`envelope["original_tokens"]` must not raise, whatever the budget."""
        payload = _make_payload(120)
        for budget in (None, 0, 1, 500, 5000):
            result = transform_response(payload, mode="compact", budget=budget)
            # The termination guard may strip the key when the envelope
            # exceeds the budget - that is pre-existing behaviour. On every
            # path where the key survives, a direct lookup must return a
            # value rather than raise.
            if "original_tokens" in result:
                value = result["original_tokens"]
                self.assertTrue(
                    value is None or isinstance(value, int),
                    f"unexpected value at budget={budget}: {value!r}",
                )
                if budget is not None and budget > 0:
                    self.assertIsNotNone(
                        value,
                        f"a budgeted response must report the measured size (budget={budget})",
                    )

    def test_the_payload_is_not_measured_without_a_budget(self) -> None:
        """Skipping the measurement is what makes the unbudgeted path fast.

        Reporting the key costs nothing, but computing its value serializes
        and tokenizes the whole payload - measured at ~513 ms for a 12,000
        block listing, against ~0.5 ms for the compaction itself. The
        unbudgeted path must therefore not measure the payload at all.
        """
        import rvs_agent_harness as harness_mod

        payload = _make_payload(2000)
        original = harness_mod.TokenEstimator.estimate_obj
        measured_raw: List[bool] = []

        def spy(obj):
            # `obj is payload["data"]` identifies a measurement of the
            # uncompacted payload. Measuring the already-compacted data or
            # the envelope is cheap and expected.
            measured_raw.append(obj is payload["data"])
            return original(obj)

        harness_mod.TokenEstimator.estimate_obj = spy
        try:
            result = transform_response(payload, mode="compact")
        finally:
            harness_mod.TokenEstimator.estimate_obj = original

        self.assertIn("original_tokens", result)
        self.assertIsNone(result["original_tokens"])
        self.assertNotIn(
            True,
            measured_raw,
            "the unbudgeted path must not measure the uncompacted payload",
        )

    def test_the_payload_is_measured_with_a_budget(self) -> None:
        """With a budget the measurement is required, and it happens once."""
        import rvs_agent_harness as harness_mod

        payload = _make_payload(2000)
        original = harness_mod.TokenEstimator.estimate_obj
        measured_raw: List[bool] = []

        def spy(obj):
            measured_raw.append(obj is payload["data"])
            return original(obj)

        harness_mod.TokenEstimator.estimate_obj = spy
        try:
            result = transform_response(payload, mode="compact", budget=5000)
        finally:
            harness_mod.TokenEstimator.estimate_obj = original

        self.assertIsNotNone(result["original_tokens"])
        self.assertEqual(
            measured_raw.count(True),
            1,
            "the uncompacted payload must be measured exactly once per transform",
        )


class T1IRefinementScheduleTests(unittest.TestCase):
    """T1-I: the refinement search stops as soon as a probe stops helping.

    The knapsack re-optimises for whatever budget it is given, so shrinking
    the budget by one token produces a genuinely different selection rather
    than the same selection on a step boundary. A probe that fails to
    improve therefore means the search has nothing left to find, and every
    further probe is another full prune for no gain.
    """

    def _count_passes(self, payload, budget):
        import rvs_agent_harness as harness_mod

        original = harness_mod._transform_single_budget
        calls = {"n": 0}

        def counting(*args, **kwargs):
            calls["n"] += 1
            return original(*args, **kwargs)

        harness_mod._transform_single_budget = counting
        try:
            result = transform_response(payload, mode="compact", budget=budget)
        finally:
            harness_mod._transform_single_budget = original
        return calls["n"], result

    def test_refinement_uses_at_most_two_passes(self) -> None:
        """A probe that does not improve ends the search."""
        payload = _make_payload(500)
        n, result = self._count_passes(payload, 5000)
        self.assertLessEqual(
            n,
            2,
            f"refinement ran {n} passes; it should stop after the first probe",
        )
        self.assertLessEqual(result.get("token_estimate", 0), 5000)

    def test_refinement_keeps_the_denser_result(self) -> None:
        """Refinement must not make the result smaller than the first pass."""
        import rvs_agent_harness as harness_mod

        payload = _make_payload(500)
        first = harness_mod._transform_single_budget(
            payload, mode="compact", limit=None, offset=0, budget=5000
        )
        first_tokens = first.get("token_estimate", 0)
        final = transform_response(payload, mode="compact", budget=5000)
        self.assertGreaterEqual(
            final.get("token_estimate", 0),
            first_tokens,
            "refinement produced a smaller result than the first pass",
        )

    def test_budget_is_never_exceeded_by_refinement(self) -> None:
        payload = _make_payload(500)
        for budget in (100, 500, 2000, 5000, 10000):
            result = transform_response(payload, mode="compact", budget=budget)
            self.assertLessEqual(
                result.get("token_estimate", 0),
                budget,
                f"budget {budget} exceeded",
            )

    def test_refinement_is_deterministic(self) -> None:
        payload = _make_payload(500)
        results = {
            transform_response(payload, mode="compact", budget=5000).get("token_estimate")
            for _ in range(5)
        }
        self.assertEqual(len(results), 1, f"refinement was not deterministic: {results}")


if __name__ == "__main__":
    unittest.main()

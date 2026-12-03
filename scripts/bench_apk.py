"""Benchmark harness for the rvs APK CLI.

Runs each command N times against the local fixtures and reports the mean
wall-clock time in milliseconds. Usage:

    python scripts/bench_apk.py [--reps N] [--exe PATH]
"""
from __future__ import annotations

import argparse
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"

CASES = [
    ("apk inspect", ["apk", "inspect", str(FIXTURES / "sample_raw.apk")]),
    ("apk dex", ["apk", "dex", str(FIXTURES / "sample_raw.apk")]),
    ("apk manifest", ["apk", "manifest", str(FIXTURES / "sample_raw.apk")]),
    ("apk resources", ["apk", "resources", str(FIXTURES / "sample_raw.apk")]),
    ("apk signature", ["apk", "signature", str(FIXTURES / "sample_raw.apk")]),
    ("apk inspect (multidex)", ["apk", "inspect", str(FIXTURES / "sample_multi_dex.apk")]),
    ("apk dex (multidex)", ["apk", "dex", str(FIXTURES / "sample_multi_dex.apk")]),
]


def bench(exe: Path, args: list[str], reps: int) -> tuple[float, float]:
    # Warm-up run so the binary is in the OS page cache.
    subprocess.run([str(exe), *args], capture_output=True, check=False)
    samples: list[float] = []
    for _ in range(reps):
        start = time.perf_counter()
        subprocess.run([str(exe), *args], capture_output=True, check=False)
        samples.append((time.perf_counter() - start) * 1000.0)
    return statistics.mean(samples), min(samples)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reps", type=int, default=10)
    parser.add_argument("--exe", default=str(ROOT / "target" / "release" / "rvs.exe"))
    args = parser.parse_args()

    exe = Path(args.exe)
    if not exe.exists():
        print(f"executable not found: {exe}", file=sys.stderr)
        return 1

    print(f"executable: {exe}")
    print(f"reps per case: {args.reps}\n")
    print(f"{'case':<26} {'mean (ms)':>12} {'min (ms)':>12}")
    print("-" * 52)

    for name, cmd in CASES:
        if not Path(cmd[-1]).exists():
            print(f"{name:<26} {'SKIP (fixture missing)':>12}")
            continue
        mean, best = bench(exe, cmd, args.reps)
        print(f"{name:<26} {mean:>12.1f} {best:>12.1f}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

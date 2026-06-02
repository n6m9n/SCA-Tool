"""
run_all.py
----------
End-to-end driver: rebuild fixtures → ground truth → run benchmark → metrics → report.
"""
from __future__ import annotations

from benchmark import build_fixtures, ground_truth, run_benchmark, compare, report


def main() -> None:
    print("=" * 60)
    print("[1/5] Building fixtures...")
    print("=" * 60)
    res = build_fixtures.build_all(clean=True)
    print(f"  Built {len(res)} fixtures.")

    print("\n" + "=" * 60)
    print("[2/5] Building ground truth from OSV index...")
    print("=" * 60)
    ground_truth.build()

    print("\n" + "=" * 60)
    print("[3/5] Running Trivy + Ours over fixtures...")
    print("=" * 60)
    run_benchmark.main()

    print("\n" + "=" * 60)
    print("[4/5] Computing metrics...")
    print("=" * 60)
    compare.main()

    print("\n" + "=" * 60)
    print("[5/5] Rendering report...")
    print("=" * 60)
    report.main()


if __name__ == "__main__":
    main()

"""How long does a revocation take to take effect, and what never notices it at all?

The measurement the systematic review found nobody had made. Seven configurations of the same system,
each differing only in how aggressively a store caches its consent decisions and how often a downstream
consumer re-checks — both ordinary engineering choices that no consent architecture specifies.

Run: `python scripts/03_propagation.py`
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.propagation import run_all

RESULTS = Path(__file__).resolve().parents[1] / "results"


def human(seconds: float) -> str:
    """Compact and fixed-width enough to line up in a table, which rules out 'immediate' and 'instant'."""
    if math.isinf(seconds):
        return "never"
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f}m"
    if seconds <= 86400:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"


def main() -> None:
    outcomes = run_all()
    rows = [outcome.as_row() for outcome in outcomes]

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "propagation.json").write_text(json.dumps(rows, indent=2) + "\n")

    def pair(observed: float, bound: float) -> str:
        """Observed latency and its worst case. They differ because a cache expires from when the
        decision was taken and a consumer re-checks from its last check, neither counted from the
        revocation — so where in that interval the revocation lands decides the observed figure."""
        return f"{human(observed)} / {human(bound)}"

    width = max(len(row["scenario"]) for row in rows) + 2
    print(f"{'configuration':<{width}}{'ledger':>8}{'store obs/max':>16}"
          f"{'consumer obs/max':>18}{'served':>8}{'still held':>12}{'artefacts':>11}")
    for row in rows:
        contaminated = ("unknown" if row["derived_unknown_lineage"]
                        else f"{row['derived_contaminated']} of {row['derived_total']}")
        print(f"{row['scenario']:<{width}}"
              f"{human(row['ledger_latency']):>8}"
              f"{pair(row['store_latency'], row['store_latency_bound']):>16}"
              f"{pair(row['consumer_latency'], row['consumer_latency_bound']):>18}"
              f"{row['reads_served_after_revocation']:>8}"
              f"{str(row['consumer_still_holds']):>12}"
              f"{contaminated:>11}")

    window = rows[0]["observation_window"]
    attempts = rows[0]["reads_attempted_after_revocation"]
    print(f"\n'served' counts releases of the record in the {human(window)} after the revocation, out of "
          f"{attempts} attempts.")
    print("'still held' is whether the consumer's own copy survived. 'artefacts' is how many derived")
    print("results were computed from the record and remain — a quantity with no latency at all.")
    print("obs/max: observed latency, and the worst case for that configuration. The two differ by how")
    print("long the cached decision or the last re-check had been standing when the revocation landed.")
    print(f"\nwritten to {RESULTS / 'propagation.json'}")


if __name__ == "__main__":
    main()

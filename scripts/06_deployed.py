"""How far do real consent-withdrawal mechanisms actually reach?

Nine mechanisms coded against the four distances: four deployed national-scale systems governing tens
of millions of people between them, the five blockchain studies a 2026 systematic review identified as
describing any propagation mechanism at all, and the remaining fifty as one row.

Run: `python scripts/06_deployed.py`
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.deployed import ALL, DAY, DISTANCE_MEANING, DISTANCES, REVIEW_COUNTS, summarise

RESULTS = Path(__file__).resolve().parents[1] / "results"


def cell(reach) -> str:
    if not reach.reaches:
        return "-"
    if reach.delay is None:
        return "yes"
    if reach.delay == 0:
        return "at once"
    days = reach.delay / DAY
    return f"{days:.0f}d" if days >= 1 else f"{reach.delay / 3600:.0f}h"


def main() -> None:
    summary = summarise()
    report = {
        "mechanisms": [m.as_row() for m in ALL],
        "summary": summary.as_row(),
        "distance_meaning": DISTANCE_MEANING,
        "review_counts": REVIEW_COUNTS,
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "deployed.json").write_text(json.dumps(report, indent=2) + "\n")

    width = max(len(m.name) for m in ALL) + 2
    headers = ["register", "custodian", "copies out", "derived"]
    print(f"{'mechanism':<{width}}{'tiers':>6}" + "".join(f"{h:>13}" for h in headers) + f"{'of 4':>7}")
    kind = None
    for mechanism in ALL:
        if mechanism.kind != kind:
            kind = mechanism.kind
            print(f"\n  {'deployed systems' if kind == 'deployed' else 'blockchain proposals'}")
        print(f"{mechanism.name:<{width}}{mechanism.tiers:>6}"
              + "".join(f"{cell(mechanism.reach(d)):>13}" for d in DISTANCES)
              + f"{mechanism.distances_reached:>7}")

    print(f"\n  reaching copies already distributed   {summary.reach_distributed_copies} "
          f"of {summary.mechanisms}")
    print(f"  reaching derived artefacts            {summary.reach_derived_artefacts} "
          f"of {summary.mechanisms}")
    print(f"  furthest distance anything reaches    {summary.furthest_distance_any_mechanism_reaches}")
    print(f"\n  deployed systems stating the limit to participants   "
          f"{summary.deployed_disclosing_the_limit} of {summary.deployed_total}")
    print("  (the proposals are coded from the review rather than from their own participant-facing")
    print("   documents, so this repository has no source on what any of them discloses to anyone.)")

    print("\nNHS National Data Opt-Out, the only mechanism here that publishes a full set of "
          "timescales:")
    print(f"  end to end                            {summary.nhs_total_delay_days:.0f} days")
    print(f"  of which the register                 {summary.nhs_register_delay_days:.0f} day "
          f"({summary.nhs_register_share_of_delay:.1%})")
    print(f"  of which the custodian's cache        "
          f"{summary.nhs_total_delay_days - summary.nhs_register_delay_days:.0f} days "
          f"({1 - summary.nhs_register_share_of_delay:.1%})")

    print(f"\nwritten to {RESULTS / 'deployed.json'}")


if __name__ == "__main__":
    main()

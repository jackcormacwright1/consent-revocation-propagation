"""Recomputing an artefact to honour a withdrawal is itself a disclosure. How much of one?

The only remedy anyone proposes at the last distance is to recompute without the withdrawn record and
republish. Anyone holding both versions — which distance three guarantees there is — recovers the
withdrawn record by subtraction.

Measured against the baseline an adversary already has, which is to guess the published cohort mean.
An attack that returns the cohort mean has recovered nothing, however close it lands when the withdrawn
record happens to be typical.

Run: `python scripts/07_differencing.py`
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.differencing import (
    COHORTS,
    DRAWS,
    ROUNDINGS,
    USEFUL_WITHIN,
    measured_threshold,
    predicted_threshold,
    regression_leak,
    sweep,
)

RESULTS = Path(__file__).resolve().parents[1] / "results"


def label(decimals: int | None) -> str:
    return "unrounded" if decimals is None else f"{decimals} d.p."


def main() -> None:
    attempts = [a.as_row() for a in sweep()]
    thresholds = {
        str(decimals): {
            "predicted": predicted_threshold(decimals),
            "measured": measured_threshold(decimals),
        }
        for decimals in ROUNDINGS if decimals is not None
    }
    regression = regression_leak()

    report = {
        "draws_per_configuration": DRAWS,
        "useful_within_mmhg": USEFUL_WITHIN,
        "cohorts": list(COHORTS),
        "attempts": attempts,
        "thresholds": thresholds,
        "regression": regression,
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "differencing.json").write_text(json.dumps(report, indent=2) + "\n")

    print(f"{'published as':>13}{'cohort':>8}{'median error':>14}{'baseline':>10}"
          f"{'advantage':>11}{'attack works':>14}")
    previous = object()
    for row in attempts:
        if row["decimals"] != previous:
            previous = row["decimals"]
            print()
        print(f"{label(row['decimals']):>13}{row['cohort_size']:>8}{row['median_error']:>14.4g}"
              f"{row['median_baseline_error']:>10.1f}{row['advantage']:>11.3g}"
              f"{row['success_rate']:>13.0%}")

    print("\n'baseline' is the error from guessing the published cohort mean — free to any reader of")
    print("the table. 'advantage' is baseline / error: at 1 the attack has recovered nothing beyond")
    print(f"the mean. 'attack works' is the share of {DRAWS} draws recovering the record to within")
    print(f"{USEFUL_WITHIN:.0f} mmHg *and* beating the baseline twofold, so a lucky hit on a typical")
    print("record is not counted as a success. The baseline alone succeeds in about a quarter of")
    print("draws throughout, which is simply how often a record lies near the mean.")

    print("\nrounding defeats the attack above a cohort size, and the algebra predicts where:")
    for decimals, pair in thresholds.items():
        measured = pair["measured"]
        print(f"  {label(int(decimals)):>9}:  predicted n ~ {pair['predicted']:.0f},"
              f"  measured {measured if measured is not None else 'not reached'}")
    print("  (predicted from sd/n ~ the rounding unit; measured is the first cohort on the grid")
    print("   whose success rate falls below one in ten, so it lands one grid step above.)")

    print(f"\na fitted model republished without one record, n = {regression['cohort_size']}:")
    print(f"  withdrawn outcome                         {regression['withdrawn_outcome']:.3f}")
    print(f"  recovered, sufficient statistics shown    "
          f"{regression['sufficient_statistics_recovered']:.3f}"
          f"   (error {regression['sufficient_statistics_error']:.2g})")
    print(f"  best guess, coefficients alone            "
          f"{regression['coefficients_only_prediction']:.3f}"
          f"   (error {regression['coefficients_only_error']:.2f})")
    print(f"\nwritten to {RESULTS / 'differencing.json'}")


if __name__ == "__main__":
    main()

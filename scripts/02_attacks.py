"""What does the chain buy over a signed list? Five attacks against both.

This is the test of the prediction recorded before the repository was written — that the chain gives
tamper-evidence a signed append-only log also gives, and that consensus adds no security property the
simpler thing lacks. Rather than argue it, both structures are built over the same consent history and
the same five attacks are run against each.

Run: `python scripts/02_attacks.py`
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.attacks import replica_disagreement, run_all

RESULTS = Path(__file__).resolve().parents[1] / "results"

COLUMNS = [
    ("log_detects_alone", "log"),
    ("chain_detects_alone", "chain"),
    ("log_detects_with_keys", "log+keys"),
    ("log_detects_with_anchor", "log+anchor"),
    ("chain_detects_with_anchor", "chain+anchor"),
    ("answer_flipped", "flips answer"),
]


def main() -> None:
    rows = [result.as_row() for result in run_all()]
    replicas = replica_disagreement()

    totals = {key: sum(1 for row in rows if row[key]) for key, _ in COLUMNS}
    report = {
        "attacks": rows,
        "detected_of_total": {key: [totals[key], len(rows)] for key, _ in COLUMNS},
        "replica_disagreement": replicas,
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "attacks.json").write_text(json.dumps(report, indent=2) + "\n")

    def cell(row: dict, key: str) -> str:
        if key == "answer_flipped":
            return "yes" if row[key] else "no"
        return "detected" if row[key] else "-"

    width = max(len(row["attack"]) for row in rows) + 2
    history_width = max(len(row["history"]) for row in rows) + 2
    print(f"{'attack':<{width}}{'history':<{history_width}}"
          + "".join(f"{label:>14}" for _, label in COLUMNS))
    for row in rows:
        print(f"{row['attack']:<{width}}{row['history']:<{history_width}}"
              + "".join(f"{cell(row, key):>14}" for key, _ in COLUMNS))
    print()
    for key, label in COLUMNS:
        note = "  (by construction: every attack was chosen to)" if key == "answer_flipped" else ""
        print(f"  {label:<14} {totals[key]:>2} of {len(rows)}{note}")
    print()
    print("two replicas, one served a withheld history")
    print(f"  both verify on their own terms   {replicas['both_verify_alone']}")
    print(f"  heads differ                     {replicas['heads_differ']}")
    print(f"  honest answer / withheld answer  "
          f"{replicas['honest_answer']} / {replicas['withheld_answer']}")
    print(f"\nwritten to {RESULTS / 'attacks.json'}")


if __name__ == "__main__":
    main()

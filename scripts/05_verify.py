"""Every number the README asserts, checked against the committed results.

A README is a claim about what the code produced. This script is the check that it still is. Each
assertion below quotes the sentence it is defending, so a failure says which sentence has gone stale
rather than which array index disagreed.

Run: `python scripts/05_verify.py` (after 01, 02 and 03).
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parents[1] / "results"

checks: list[tuple[str, bool]] = []


def claim(sentence: str, condition: bool) -> None:
    checks.append((sentence, bool(condition)))


def main() -> None:
    erasure = json.loads((RESULTS / "erasure.json").read_text())
    attacks = json.loads((RESULTS / "attacks.json").read_text())
    propagation = json.loads((RESULTS / "propagation.json").read_text())
    by_scenario = {row["scenario"]: row for row in propagation}
    totals = attacks["detected_of_total"]

    # --- erasure ---
    claim("Redacting a payload leaves every block hash unchanged.",
          erasure["head_unchanged_after_redaction"])
    claim("A redacted chain still verifies against the head recorded before the redaction.",
          erasure["verifies_after_redaction"]
          and erasure["verify_reason_after_redaction"] == "chain intact")
    claim("Erasing a revocation while the grant stands reinstates consent.",
          erasure["erasure_reinstated_consent"]
          and erasure["consent_before_erasing_the_revocation"] is False
          and erasure["consent_after_erasing_the_revocation"] is True)
    claim("Every integrity check still passes after that erasure.",
          erasure["verifies_after_erasing_the_revocation"])
    claim("Erasing the whole history is safe: no decision survives, so the answer defaults to deny.",
          erasure["surviving_decisions_after_erasing_everything"] == 0
          and erasure["consent_after_erasing_everything"] is False)

    # --- attacks ---
    claim("Ten attack/history combinations are run.", len(attacks["attacks"]) == 10)
    claim("A bare signed list detects none of the ten.", totals["log_detects_alone"] == [0, 10])
    claim("An unanchored hash chain detects four of the ten.",
          totals["chain_detects_alone"] == [4, 10])
    claim("Knowing the patient's public key also detects four of the ten.",
          totals["log_detects_with_keys"] == [4, 10])
    claim("With one remembered hash, the signed list detects all ten.",
          totals["log_detects_with_anchor"] == [10, 10])
    claim("With one remembered hash, the chain detects all ten — the same ten.",
          totals["chain_detects_with_anchor"] == [10, 10])
    claim("Every attack flips the consent answer from no to yes.",
          totals["answer_flipped"] == [10, 10])

    rows = {(row["attack"], row["history"]): row for row in attacks["attacks"]}
    later = "revocation followed by a later decision"
    latest = "revocation is the latest decision"
    claim("The chain catches deletion of an earlier decision without an anchor.",
          rows[("delete a past decision", later)]["chain_detects_alone"])
    claim("The chain does not catch deletion of the most recent decision without an anchor.",
          not rows[("delete a past decision", latest)]["chain_detects_alone"])
    claim("The chain does not catch an appended forgery without knowing whose key should have signed.",
          not rows[("forge a new decision", later)]["chain_detects_alone"])
    claim("Neither structure catches a withheld history on its own.",
          not rows[("withhold recent history", later)]["chain_detects_alone"]
          and not rows[("withhold recent history", later)]["log_detects_alone"])

    replicas = attacks["replica_disagreement"]
    claim("Two replicas each verify, disagree on the head, and disagree on the answer.",
          replicas["both_verify_alone"] and replicas["heads_differ"]
          and replicas["honest_answer"] is False and replicas["withheld_answer"] is True)

    # --- propagation ---
    claim("Seven configurations are measured.", len(propagation) == 7)
    claim("The ledger records the withdrawal immediately in all seven.",
          all(row["ledger_latency"] == 0.0 for row in propagation))
    claim("Store latency never exceeds the store's consent cache lifetime.",
          all(row["store_latency"] <= row["store_latency_bound"] + 1e-9 for row in propagation))
    claim("Consumer latency never exceeds the consumer's poll interval.",
          all(row["consumer_latency"] <= row["consumer_latency_bound"] + 1e-9
              for row in propagation))

    cached = by_scenario["cached store, silent consumer"]
    claim("A five-minute consent cache delays the store by 290 seconds in the measured case.",
          math.isclose(cached["store_latency"], 290.0))
    claim("Its worst case is the full 300-second lifetime.",
          math.isclose(cached["store_latency_bound"], 300.0))
    claim("Four releases of the record occur after the revocation, out of 1440 attempts in 24 hours.",
          cached["reads_served_after_revocation"] == 4
          and cached["reads_attempted_after_revocation"] == 1440
          and math.isclose(cached["observation_window"], 86400.0))
    claim("In that configuration the consumer's copy is never purged.",
          math.isinf(cached["consumer_latency"]) and cached["consumer_still_holds"])

    nightly = by_scenario["consumer re-checks nightly"]
    claim("A nightly re-check leaves the copy in place for 86,390 seconds.",
          math.isclose(nightly["consumer_latency"], 86390.0))

    erased = by_scenario["erased at source"]
    claim("Deleting the record at source stops the store immediately and serves nothing.",
          erased["store_latency"] == 0.0 and erased["reads_served_after_revocation"] == 0)
    claim("It still leaves the consumer holding its copy and the derived artefact intact.",
          erased["consumer_still_holds"] and erased["derived_contaminated"] == 1)

    claim("The derived artefact survives in all seven configurations.",
          all(row["derived_total"] == 1 for row in propagation)
          and all(row["derived_contaminated"] == 1 for row in propagation
                  if not row["derived_unknown_lineage"]))
    claim("Without lineage tracking, contamination is unanswerable rather than absent.",
          by_scenario["no lineage tracking"]["derived_unknown_lineage"]
          and by_scenario["no lineage tracking"]["derived_contaminated"] == 0
          and by_scenario["no lineage tracking"]["derived_total"] == 1)

    clean = [row["scenario"] for row in propagation
             if row["reads_served_after_revocation"] == 0
             and not row["consumer_still_holds"]
             and row["consumer_latency"] <= 60.0]
    claim("Exactly one configuration propagates fully within a minute: the one nobody deploys.",
          clean == ["as specified"])

    failures = [sentence for sentence, ok in checks if not ok]
    for sentence, ok in checks:
        print(f"  {'ok  ' if ok else 'FAIL'}  {sentence}")
    print(f"\n{len(checks) - len(failures)} of {len(checks)} claims hold.")
    if failures:
        print("\nThe README asserts the following, and the results do not support it:")
        for sentence in failures:
            print(f"  - {sentence}")
        sys.exit(1)


if __name__ == "__main__":
    main()

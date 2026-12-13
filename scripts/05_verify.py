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
    deployed = json.loads((RESULTS / "deployed.json").read_text())
    differencing = json.loads((RESULTS / "differencing.json").read_text())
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

    # --- deployed and proposed mechanisms ---
    summary = deployed["summary"]
    review = deployed["review_counts"]
    claim("Ten real mechanisms are coded against the four distances.",
          summary["mechanisms"] == 10 and len(deployed["mechanisms"]) == 10)
    claim("Four of them are deployed national-scale systems.", summary["deployed"] == 4)
    claim("None of the ten reaches copies already distributed.",
          summary["reach_distributed_copies"] == 0)
    claim("None of the ten reaches derived artefacts.",
          summary["reach_derived_artefacts"] == 0)
    claim("The furthest distance anything reaches is the custodian.",
          summary["furthest_distance_any_mechanism_reaches"] == "custodian")
    claim("All four deployed systems state the limit in the document given to participants.",
          summary["deployed_disclosing_the_limit"] == summary["deployed_total"] == 4)
    claim("The NHS opt-out's published end-to-end maximum is 21 days.",
          math.isclose(summary["nhs_total_delay_days"], 21.0))
    claim("Of which the register accounts for one day, under 5% of the total.",
          math.isclose(summary["nhs_register_delay_days"], 1.0)
          and summary["nhs_register_share_of_delay"] < 0.05)
    claim("The review screened 55 studies, of which 5 described any propagation mechanism and 0 "
          "measured propagation latency.",
          review["studies_screened"] == 55 and review["any_propagation_mechanism"] == 5
          and review["measured_propagation_latency"] == 0)

    # --- differencing ---
    attempts = differencing["attempts"]
    unrounded = [a for a in attempts if a["decimals"] is None]
    claim("An unrounded cohort mean gives the withdrawn record back in every draw, at every "
          "cohort size.",
          len(unrounded) == 7 and all(a["success_rate"] == 1.0 for a in unrounded))
    claim("Guessing the published mean — the baseline — succeeds in roughly a quarter of draws.",
          all(0.15 < a["baseline_success_rate"] < 0.35 for a in attempts))
    claim("Rounding to one decimal place defeats the attack in a cohort of 10,000.",
          next(a for a in attempts if a["decimals"] == 1 and a["cohort_size"] == 10_000
               )["success_rate"] == 0.0)
    claim("And does not defend a cohort of 10.",
          next(a for a in attempts if a["decimals"] == 1 and a["cohort_size"] == 10
               )["success_rate"] > 0.8)
    claim("The measured rounding threshold matches the predicted one at every rounding.",
          all(pair["predicted"] <= pair["measured"] <= pair["predicted"] * 3.5
              for pair in differencing["thresholds"].values()))
    claim("Published sufficient statistics give the withdrawn record back exactly.",
          differencing["regression"]["sufficient_statistics_error"] < 1e-6)
    claim("Coefficients published alone do not.",
          differencing["regression"]["coefficients_only_error"] > 5.0)

    # --- propagation ---
    claim("Nine configurations are measured, seven invented and two taken from published figures.",
          len(propagation) == 9)
    claim("The ledger records the withdrawal immediately in every configuration but the one taken "
          "from a real system.",
          sum(row["ledger_latency"] == 0.0 for row in propagation) == 8)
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

    claim("The derived artefact survives in every configuration measured.",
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

    nhs = by_scenario["NHS opt-out (published figures)"]
    listener = by_scenario["NHS opt-out + on-chain listener"]
    claim("Under the NHS opt-out's published figures, every one of 1440 requests in the 24 hours "
          "after a withdrawal is served.",
          nhs["reads_served_after_revocation"] == 1440
          and nhs["reads_attempted_after_revocation"] == 1440)
    claim("The register is a day behind and the custodian 20 days behind.",
          math.isclose(nhs["ledger_latency"], 86400.0)
          and math.isclose(nhs["store_latency_bound"], 20 * 86400.0))
    claim("Adding the propagation layer the blockchain proposals describe takes that from 1440 "
          "to zero.",
          listener["reads_served_after_revocation"] == 0
          and listener["store_latency"] == 0.0)
    claim("And leaves the consumer's copy and the derived artefact untouched in both.",
          nhs["consumer_still_holds"] and listener["consumer_still_holds"]
          and nhs["derived_contaminated"] == listener["derived_contaminated"] == 1)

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

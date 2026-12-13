"""Can a consent ledger be tamper-evident and erasable at the same time?

The literature's standing objection to putting consent on a blockchain is that immutability collides
with the GDPR right to erasure (Article 17): you cannot delete from an append-only chain, so either the
chain is not really immutable or the patient's right is not really honoured. A [2026 systematic
review](https://pmc.ncbi.nlm.nih.gov/articles/PMC13287375/) of 55 studies found nine addressing erasure
at all.

This script tests the objection directly, and then tests something the objection does not anticipate.

Run: `python scripts/01_erasure.py`
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crp.ledger import Consent, Ledger, sign

RESULTS = Path(__file__).resolve().parents[1] / "results"


def main() -> None:
    key = Ed25519PrivateKey.generate()
    ledger = Ledger()

    granted = Consent("patient-1", "rec-1", "research", "grant", issued_at=0.0, nonce="g1")
    revoked = Consent("patient-1", "rec-1", "research", "revoke", issued_at=1.0, nonce="r1")
    ledger.append([sign(granted, key)], timestamp=0.0)
    ledger.append([sign(revoked, key)], timestamp=1.0)
    anchor = ledger.head

    report: dict = {
        "blocks": len(ledger.blocks),
        "verifies_before": ledger.verify()[0],
        "consent_before": ledger.effective("patient-1", "rec-1", "research"),
    }

    # --- the claim under test: erase a payload, keep tamper-evidence ---
    head_before = ledger.head
    report["grant_redacted"] = ledger.redact(granted.digest())
    report["head_unchanged_after_redaction"] = ledger.head == head_before
    verified, reason = ledger.verify(anchor=anchor)
    report["verifies_after_redaction"] = verified
    report["verify_reason_after_redaction"] = reason
    report["surviving_decisions_after_redaction"] = [
        [c.action, c.purpose] for c in ledger.decisions()]
    report["consent_after_redacting_the_grant"] = ledger.effective("patient-1", "rec-1", "research")

    # --- and the part the objection does not anticipate ---
    # Erasure is usually discussed as though every erasure removes something a patient wanted removed.
    # But "last surviving decision wins" is not neutral about *which* decision is erased.
    #
    # This needs a fresh ledger rather than the one above: having already erased the grant, erasing the
    # revocation too would leave no decisions at all, and no decisions means deny by default — which is
    # safe. The dangerous case is the selective one, where the grant is still standing.
    second = Ledger()
    second.append([sign(granted, key)], timestamp=0.0)
    second.append([sign(revoked, key)], timestamp=1.0)
    second_anchor = second.head

    before = second.effective("patient-1", "rec-1", "research")
    report["revocation_redacted"] = second.redact(revoked.digest())
    after = second.effective("patient-1", "rec-1", "research")
    verified, reason = second.verify(anchor=second_anchor)
    report["verifies_after_erasing_the_revocation"] = verified
    report["verify_reason_after_erasing_the_revocation"] = reason
    report["consent_before_erasing_the_revocation"] = before
    report["consent_after_erasing_the_revocation"] = after
    report["erasure_reinstated_consent"] = (not before) and after

    # And the safe case, for contrast: erase everything and the answer defaults to deny.
    third = Ledger()
    third.append([sign(granted, key)], timestamp=0.0)
    third.append([sign(revoked, key)], timestamp=1.0)
    third.redact(granted.digest())
    third.redact(revoked.digest())
    report["consent_after_erasing_everything"] = third.effective("patient-1", "rec-1", "research")
    report["surviving_decisions_after_erasing_everything"] = len(third.decisions())

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "erasure.json").write_text(json.dumps(report, indent=2) + "\n")

    print("tamper-evidence and erasure")
    print(f"  chain verifies before redaction      {report['verifies_before']}")
    print(f"  redacting a payload keeps the head   {report['head_unchanged_after_redaction']}")
    print(f"  chain verifies against its anchor    {report['verifies_after_redaction']}"
          f"  ({report['verify_reason_after_redaction']})")
    print()
    print("erasing a revocation, with the grant left standing")
    print(f"  consent before                       {before}")
    print(f"  consent after                        {after}")
    print(f"  every integrity check still passes   {report['verifies_after_erasing_the_revocation']}")
    if report["erasure_reinstated_consent"]:
        print("  -> erasure silently reinstated consent the patient had withdrawn")
    print()
    print("erasing the whole history, for contrast")
    print(f"  surviving decisions                  "
          f"{report['surviving_decisions_after_erasing_everything']}")
    print(f"  consent                              {report['consent_after_erasing_everything']}"
          "  (no decision speaks, so deny by default)")
    print(f"\nwritten to {RESULTS / 'erasure.json'}")


if __name__ == "__main__":
    main()

"""The store, the consumer, and the measurement that runs across them.

These tests assert the mechanism rather than the headline numbers — that a cached decision really does
outlive the revocation, that a consumer that does not poll really does keep its copy, that a derived
artefact really does survive the deletion of everything it was derived from. The numbers themselves are
checked against the README by `scripts/04_verify.py`.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.consumer import Consumer
from crp.ledger import Consent, Ledger, sign
from crp.propagation import SCENARIOS, run, run_all
from crp.store import Clock, RecordStore


@pytest.fixture
def wired() -> tuple[Ledger, RecordStore, Clock, Ed25519PrivateKey]:
    clock = Clock()
    ledger = Ledger()
    key = Ed25519PrivateKey.generate()
    store = RecordStore(ledger, clock)
    store.put("rec-1", "patient-1", "payload")
    return ledger, store, clock, key


def grant(ledger: Ledger, key: Ed25519PrivateKey, clock: Clock, action: str = "grant") -> None:
    consent = Consent("patient-1", "rec-1", "research", action,  # type: ignore[arg-type]
                      issued_at=clock.now, nonce=f"{action}-{clock.now}")
    ledger.append([sign(consent, key)], timestamp=clock.now)


# --------------------------------------------------------------------------------------------------
# The store
# --------------------------------------------------------------------------------------------------


def test_no_consent_no_record(wired) -> None:
    _, store, _, _ = wired
    assert store.fetch("rec-1", "research", "someone") is None


def test_consent_releases_the_record(wired) -> None:
    ledger, store, clock, key = wired
    grant(ledger, key, clock)
    assert store.fetch("rec-1", "research", "someone") == "payload"


def test_revocation_is_honoured_immediately_without_a_cache(wired) -> None:
    ledger, store, clock, key = wired
    grant(ledger, key, clock)
    clock.advance(1.0)
    grant(ledger, key, clock, "revoke")
    assert store.fetch("rec-1", "research", "someone") is None


def test_consent_granted_for_one_purpose_does_not_release_for_another(wired) -> None:
    ledger, store, clock, key = wired
    grant(ledger, key, clock)
    assert store.fetch("rec-1", "direct-care", "someone") is None


def test_every_attempt_is_logged_whether_allowed_or_not(wired) -> None:
    ledger, store, clock, key = wired
    store.fetch("rec-1", "research", "someone")
    grant(ledger, key, clock)
    store.fetch("rec-1", "research", "someone")
    assert len(store.accesses) == 2
    assert [a.allowed for a in store.accesses] == [False, True]
    assert len(store.served_after(0.0)) == 1


def test_a_cached_decision_outlives_the_revocation() -> None:
    """The entire mechanism of store-side propagation delay, in one test.

    Nothing here is a bug. The store checked consent, the answer was yes, it cached the answer for its
    configured lifetime, and the patient withdrew consent inside that window.
    """
    clock = Clock()
    ledger = Ledger()
    key = Ed25519PrivateKey.generate()
    store = RecordStore(ledger, clock, consent_cache_ttl=300.0)
    store.put("rec-1", "patient-1", "payload")

    grant(ledger, key, clock)
    assert store.fetch("rec-1", "research", "someone") == "payload"

    clock.advance(10.0)
    grant(ledger, key, clock, "revoke")
    assert not ledger.effective("patient-1", "rec-1", "research"), "the ledger knows at once"
    assert store.fetch("rec-1", "research", "someone") == "payload", "the store does not"

    clock.advance(289.0)  # cache was taken at t=0 and lives 300s; now t=299
    assert store.fetch("rec-1", "research", "someone") == "payload"
    clock.advance(1.0)  # t=300
    assert store.fetch("rec-1", "research", "someone") is None


def test_the_authorisation_probe_does_not_appear_in_the_access_log(wired) -> None:
    """The probe is a measuring instrument; if it logged, it would inflate the count of data served."""
    ledger, store, clock, key = wired
    grant(ledger, key, clock)
    allowed, _ = store.authorised("rec-1", "research")
    assert allowed
    assert store.accesses == []


def test_erasing_a_record_is_reported_honestly(wired) -> None:
    _, store, _, _ = wired
    assert store.erase("rec-1") is True
    assert store.erase("rec-1") is False


# --------------------------------------------------------------------------------------------------
# The consumer
# --------------------------------------------------------------------------------------------------


def test_a_consumer_that_never_polls_keeps_its_copy(wired) -> None:
    ledger, store, clock, key = wired
    consumer = Consumer("platform", store, ledger, clock, poll_interval=None)
    grant(ledger, key, clock)
    assert consumer.pull("rec-1")

    clock.advance(1.0)
    grant(ledger, key, clock, "revoke")
    clock.advance(10_000_000.0)

    assert consumer.poll() == [], "it is not that the purge fails; it is that nothing runs"
    assert consumer.holds("rec-1"), "the copy is still there a hundred days later"


def test_a_polling_consumer_purges_after_its_interval(wired) -> None:
    ledger, store, clock, key = wired
    consumer = Consumer("platform", store, ledger, clock, poll_interval=60.0)
    grant(ledger, key, clock)
    assert consumer.pull("rec-1")
    consumer.poll()  # establishes the last-checked time

    grant(ledger, key, clock, "revoke")
    clock.advance(59.0)
    assert consumer.poll() == [], "not yet due"
    assert consumer.holds("rec-1")

    clock.advance(1.0)
    assert consumer.poll() == ["rec-1"]
    assert not consumer.holds("rec-1")


def test_a_derived_artefact_survives_everything(wired) -> None:
    """The part with no latency.

    The record is revoked, purged from the consumer, and erased from the store. The artefact computed
    from it remains, and there is no operation in this architecture — or any other — that removes one
    record's contribution to it.
    """
    ledger, store, clock, key = wired
    consumer = Consumer("platform", store, ledger, clock, poll_interval=1.0)
    grant(ledger, key, clock)
    consumer.pull("rec-1")
    artefact = consumer.derive("cohort-mean")
    assert artefact.sources == ("rec-1",)

    grant(ledger, key, clock, "revoke")
    clock.advance(2.0)
    assert consumer.poll() == ["rec-1"]
    assert store.erase("rec-1")

    assert not consumer.holds("rec-1")
    assert store.fetch("rec-1", "research", "someone") is None
    assert consumer.contaminated("rec-1") == [artefact]


def test_without_lineage_contamination_is_unanswerable_rather_than_absent(wired) -> None:
    """Two empty lists that mean opposite things.

    A consumer that tracks lineage and reports no contamination is telling you something. One that does
    not track lineage reports the same empty list and is telling you nothing, and the two are
    indistinguishable from outside.
    """
    ledger, store, clock, key = wired
    tracking = Consumer("tracks", store, ledger, clock, tracks_lineage=True)
    blind = Consumer("blind", store, ledger, clock, tracks_lineage=False)
    grant(ledger, key, clock)
    for consumer in (tracking, blind):
        consumer.pull("rec-1")
        consumer.derive("cohort-mean")

    assert len(tracking.contaminated("rec-1")) == 1
    assert blind.contaminated("rec-1") == []
    assert blind.derived[0].sources == (), "the artefact exists; its provenance does not"


# --------------------------------------------------------------------------------------------------
# The measurement
# --------------------------------------------------------------------------------------------------


def test_the_ledger_is_instant_wherever_it_is_a_chain() -> None:
    """True of every configuration except the one taken from a real system's published figures."""
    assert all(outcome.ledger_latency == 0.0 for outcome in run_all(include_calibrated=False))


def test_the_register_is_a_small_share_of_the_delay_even_where_it_is_not_instant() -> None:
    """The claim the invented scenarios could not test, because I had set their register delay to zero.

    The NHS National Data Opt-Out's checking service is refreshed every 24 hours, so its register
    really is a day behind — and that day is a twentieth of the delay the same policy publishes. A
    consent ledger replaces the register. This is the size of the thing it replaces.
    """
    nhs = next(o for o in run_all() if o.scenario == "NHS opt-out (published figures)")
    assert nhs.ledger_latency == 24 * 3600.0
    assert nhs.store_latency > 0.0
    assert nhs.ledger_latency / (nhs.ledger_latency + nhs.store_latency) < 0.06


def test_store_latency_never_exceeds_its_cache_lifetime() -> None:
    for outcome in run_all():
        assert outcome.store_latency <= outcome.store_latency_bound + 1e-9, outcome.scenario


def test_consumer_latency_never_exceeds_its_poll_interval() -> None:
    for outcome in run_all():
        assert outcome.consumer_latency <= outcome.consumer_latency_bound + 1e-9, outcome.scenario


def test_a_silent_consumer_never_purges() -> None:
    outcome = run("silent", consumer_poll_interval=None)
    assert math.isinf(outcome.consumer_latency)
    assert outcome.consumer_still_holds


def test_erasing_at_source_changes_nothing_downstream() -> None:
    """The strongest action the architecture offers, measured rather than assumed."""
    outcome = run("erased", erase_at_source=True, consumer_poll_interval=None)
    assert outcome.store_latency == 0.0
    assert outcome.reads_served_after_revocation == 0
    assert outcome.consumer_still_holds
    assert outcome.derived_contaminated == 1


def test_a_derived_artefact_remains_in_every_configuration() -> None:
    """Across all seven configurations, including the one where everything else works."""
    for outcome in run_all():
        if outcome.derived_unknown_lineage:
            continue
        assert outcome.derived_contaminated == 1, outcome.scenario


def test_the_only_configuration_that_fully_propagates_is_the_unrealistic_one() -> None:
    """Exactly one scenario purges the consumer's copy within a minute and serves nothing. It is the one
    with no caching and a consumer re-checking every second — which is the diagram, not a deployment."""
    clean = [o for o in run_all()
             if o.reads_served_after_revocation == 0 and not o.consumer_still_holds
             and o.consumer_latency <= 60.0]
    assert [o.scenario for o in clean] == ["as specified"]


def test_every_scenario_is_distinct() -> None:
    assert len({s["scenario"] for s in SCENARIOS}) == len(SCENARIOS)

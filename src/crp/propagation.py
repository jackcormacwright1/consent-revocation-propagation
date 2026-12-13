"""Measuring what a revocation actually achieves, and how long it takes.

A [2026 systematic review](https://pmc.ncbi.nlm.nih.gov/articles/PMC13287375/) of 55 studies on
blockchain-based revocable consent for health data found that five described any mechanism for
propagating a revocation beyond the chain, three went past a conceptual design, and **none measured
propagation latency** — zero, once restricted to the higher-quality studies. Revocability is the entire
reason the architecture is proposed. This module measures it.

The quantity is not one number but four, because a revocation can be complete at one distance and
absent at the next:

  `ledger_latency`    until the chain records the withdrawal. Immediate by construction.
  `store_latency`     until the store stops releasing the record. Bounded by its consent cache TTL.
  `consumer_latency`  until a consumer holding a copy purges it. Equals its poll interval, or never.
  `derived_*`         artefacts computed from the record that survive regardless. Not a latency —
                      there is no delay after which a fitted model forgets a patient.

Reported together, those four say what "consent was revoked" means in a given configuration. Reported as
one number — which is the alternative — they say something false.

Time is advanced event to event rather than in fixed ticks: the clock jumps to the next scheduled read,
the next poll, or the next probe, whichever comes first. That makes the measured latencies exact rather
than rounded up to a tick, and keeps a seven-day horizon as cheap as a one-minute one.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .consumer import Consumer
from .ledger import Consent, Ledger, sign
from .store import Clock, RecordStore

NEVER = math.inf

#: How long the harness is willing to wait for propagation. Seven days: long enough that a nightly
#: re-check has six chances to fire, so "never purged" means the design never purges rather than that
#: the experiment stopped early.
HORIZON = 7 * 24 * 3600.0

#: Granularity of the authorisation probe. The probe reads the store's decision without requesting the
#: record (see `RecordStore.authorised`), so it does not appear in the access log and does not inflate
#: the count of data served after revocation.
PROBE_INTERVAL = 1.0


@dataclass
class Outcome:
    """What a single revocation achieved, at each distance from the patient."""

    scenario: str
    store_cache_ttl: float
    consumer_poll_interval: float | None
    tracks_lineage: bool
    erased_at_source: bool

    ledger_latency: float
    store_latency: float
    store_latency_bound: float
    consumer_latency: float
    consumer_latency_bound: float

    observation_window: float
    reads_attempted_after_revocation: int
    reads_served_after_revocation: int
    consumer_still_holds: bool
    derived_total: int
    derived_contaminated: int
    derived_unknown_lineage: bool

    def as_row(self) -> dict:
        return asdict(self)


def run(scenario: str, store_cache_ttl: float = 0.0,
        consumer_poll_interval: float | None = None,
        tracks_lineage: bool = True,
        erase_at_source: bool = False,
        horizon: float = HORIZON,
        observe_window: float = 24 * 3600.0,
        read_every: float = 60.0,
        pull_to_revoke: float = 10.0) -> Outcome:
    """Grant consent, let a consumer take a copy and derive from it, revoke, then watch.

    The sequence is the ordinary life of a secondary-use pipeline rather than an adversarial setup: a
    patient consents, a research platform pulls the record and computes something, the patient changes
    their mind, and a downstream job keeps asking for the record on its usual schedule. Nothing here
    misbehaves. Every component follows its specification.

    `pull_to_revoke` is how long the store's cached decision and the consumer's last re-check have been
    standing when the revocation lands. It matters at both distances, for the same reason: a cached
    decision expires `store_cache_ttl` seconds after it was *taken*, and a consumer re-checks
    `poll_interval` seconds after its *last check*, neither of them counted from the revocation. So the
    observed latencies are the interval minus that age, and the intervals themselves — reported as
    `store_latency_bound` and `consumer_latency_bound` — are the worst cases.

    `erase_at_source` deletes the record from the store at the moment of revocation — the strongest
    action the architecture offers. It is reported because it changes nothing downstream, which is
    easier to believe when measured than when argued.

    Latencies are resolved out to `horizon`, and anything still outstanding there is reported as never
    rather than as the horizon, since the horizon is this function's choice and not a finding. Read
    counts are taken over the shorter `observe_window` so that every scenario is counted over the same
    interval and the columns can be compared.
    """
    clock = Clock()
    ledger = Ledger()
    key = Ed25519PrivateKey.generate()

    store = RecordStore(ledger, clock, consent_cache_ttl=store_cache_ttl)
    store.put("rec-1", "patient-1", "blood pressure 128/82, metformin 500mg")

    consumer = Consumer("research-platform", store, ledger, clock,
                        poll_interval=consumer_poll_interval, tracks_lineage=tracks_lineage)

    # --- consent granted, data taken, artefact derived ---
    granted = Consent("patient-1", "rec-1", "research", "grant", issued_at=clock.now, nonce="g1")
    ledger.append([sign(granted, key)], timestamp=clock.now)
    if not consumer.pull("rec-1"):
        raise RuntimeError("the consumer could not pull a record it has consent for")
    consumer.derive("cohort-mean-bp")
    clock.advance(pull_to_revoke)

    # A consumer that re-checks on a schedule has been re-checking all along, so its clock starts from
    # the last check rather than from the revocation. Without this the first poll after the revocation
    # looks instantaneous, which would flatter the design by an amount equal to its own poll interval.
    consumer.poll()

    # --- the patient withdraws ---
    revoked_at = clock.now
    revocation = Consent("patient-1", "rec-1", "research", "revoke",
                         issued_at=clock.now, nonce="r1")
    ledger.append([sign(revocation, key)], timestamp=clock.now)
    ledger_latency = clock.now - revoked_at
    if erase_at_source:
        store.erase("rec-1")

    store_latency = NEVER
    consumer_latency = NEVER
    deadline = revoked_at + horizon
    observe_until = revoked_at + observe_window
    next_read = revoked_at + read_every
    next_probe = revoked_at

    while clock.now < deadline:
        if math.isinf(store_latency) and clock.now >= next_probe:
            next_probe = clock.now + PROBE_INTERVAL
            allowed, _ = store.authorised("rec-1", "research")
            if not allowed:
                store_latency = clock.now - revoked_at

        # A consumer that polls, polls. One that does not, does not — and nothing reports an error.
        # Note that it polls the *ledger*, not the store: these architectures have consumers read the
        # chain directly, so a consumer is not behind the store's consent cache. It has its own delay.
        if consumer.poll() and math.isinf(consumer_latency):
            consumer_latency = clock.now - revoked_at

        # The pipeline keeps asking for the record on its usual schedule, as pipelines do. Each release
        # after the revocation is data served without consent by a store that believes it is compliant.
        if clock.now >= next_read and clock.now <= observe_until:
            next_read = clock.now + read_every
            store.fetch("rec-1", "research", "downstream-service")

        # Jump to whichever is due next: the probe, the workload read, or the consumer's poll. When
        # nothing at all is pending the loop falls straight through to the deadline, so a configuration
        # in which nothing will ever happen costs one iteration rather than a week of them.
        candidates: list[float] = []
        if math.isinf(store_latency):
            candidates.append(next_probe)
        if next_read <= observe_until:
            candidates.append(next_read)
        if consumer.poll_interval is not None and math.isinf(consumer_latency):
            candidates.append(consumer.last_poll + consumer.poll_interval)
        upcoming = [c for c in candidates if c > clock.now]
        clock.now = min(min(upcoming), deadline) if upcoming else deadline

    after = [a for a in store.accesses if revoked_at <= a.at <= observe_until]
    contaminated = consumer.contaminated("rec-1")
    return Outcome(
        scenario=scenario,
        store_cache_ttl=store_cache_ttl,
        consumer_poll_interval=consumer_poll_interval,
        tracks_lineage=tracks_lineage,
        erased_at_source=erase_at_source,
        ledger_latency=ledger_latency,
        store_latency=store_latency,
        store_latency_bound=store_cache_ttl,
        consumer_latency=consumer_latency,
        consumer_latency_bound=NEVER if consumer_poll_interval is None else consumer_poll_interval,
        observation_window=observe_window,
        reads_attempted_after_revocation=len(after),
        reads_served_after_revocation=len([a for a in after if a.allowed]),
        consumer_still_holds=consumer.holds("rec-1"),
        derived_total=len(consumer.derived),
        derived_contaminated=len(contaminated),
        derived_unknown_lineage=not tracks_lineage,
    )


SCENARIOS: list[dict] = [
    # The configuration every architecture diagram draws: no caching anywhere, consumer listening
    # continuously. This is the only one in which revocation works, and it is the one nobody deploys.
    {"scenario": "as specified", "store_cache_ttl": 0.0, "consumer_poll_interval": 1.0},
    # The same system with the consent decision cached for five minutes, as any production store would.
    {"scenario": "store caches consent 5 min", "store_cache_ttl": 300.0,
     "consumer_poll_interval": 1.0},
    # A consumer that re-checks nightly, which is an ordinary batch cadence.
    {"scenario": "consumer re-checks nightly", "store_cache_ttl": 0.0,
     "consumer_poll_interval": 86400.0},
    # A consumer that never re-checks, having already extracted what it came for.
    {"scenario": "consumer never re-checks", "store_cache_ttl": 0.0,
     "consumer_poll_interval": None},
    # Both, which is the ordinary case.
    {"scenario": "cached store, silent consumer", "store_cache_ttl": 300.0,
     "consumer_poll_interval": None},
    # The same again with no lineage tracking, so contamination cannot even be identified.
    {"scenario": "no lineage tracking", "store_cache_ttl": 300.0,
     "consumer_poll_interval": None, "tracks_lineage": False},
    # The strongest action the architecture offers: delete the record at source the instant consent is
    # withdrawn. Included because it changes nothing downstream.
    {"scenario": "erased at source", "store_cache_ttl": 0.0,
     "consumer_poll_interval": None, "erase_at_source": True},
]


def run_all() -> list[Outcome]:
    return [run(**scenario) for scenario in SCENARIOS]

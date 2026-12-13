"""The off-chain record store: where the health data actually lives, and the first place revocation
has to reach.

Every serious proposal in this literature keeps records off the chain and puts only hashes and consent
decisions on it. That is the right call — replicating patient records across nodes would be a
catastrophe — but it has a consequence that the architecture diagrams tend to render as a single arrow:
**the chain cannot enforce anything.** It records a decision. Something else has to honour it.

This module is that something else, with the two behaviours a real deployment has and a prototype
usually omits.

**Consent caching.** Consulting the ledger on every read is correct and slow. Production systems cache
the authorisation decision, exactly as they cache everything else, and a cached decision outlives the
revocation that should have invalidated it. The TTL is a parameter here rather than an oversight,
because its value *is* the propagation delay: a store with a 300-second consent cache serves revoked
data for up to five minutes while every component reports itself compliant.

**Erasure of the payload.** The ledger can redact a consent decision (`ledger.redact`), but the record
itself is here, and an Article 17 request is about the record. Whether `erase` is ever called is a
policy question that lives outside the architecture entirely, which is part of the point.

A simulated clock is used throughout rather than wall-clock sleeps. The quantity being measured is
delay in the protocol, not the speed of this laptop, and a simulated clock makes the measurement exact
and the tests instant.
"""

from __future__ import annotations

from dataclasses import dataclass

from .ledger import Ledger


class Clock:
    """A clock the experiment controls.

    Real timing would make every measurement a property of the machine it ran on. Here the quantity of
    interest is how long a revocation takes to become effective *in protocol terms* — cache lifetimes,
    poll intervals — so time is advanced explicitly and the numbers are exactly reproducible.
    """

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


@dataclass
class Access:
    at: float
    record_id: str
    requester: str
    purpose: str
    allowed: bool
    reason: str


@dataclass
class Record:
    record_id: str
    patient: str
    payload: str


class RecordStore:
    """Holds records off-chain and consults the ledger before releasing them.

    `consent_cache_ttl` is the lifetime of a cached authorisation decision, in seconds. Zero means every
    read re-reads the ledger, which is the behaviour prototypes implement and production does not.
    """

    def __init__(self, ledger: Ledger, clock: Clock, consent_cache_ttl: float = 0.0) -> None:
        self.ledger = ledger
        self.clock = clock
        self.consent_cache_ttl = consent_cache_ttl
        self.records: dict[str, Record] = {}
        self.accesses: list[Access] = []
        # (patient, record_id, purpose) -> (decision, decided_at)
        self._consent_cache: dict[tuple[str, str, str], tuple[bool, float]] = {}

    def put(self, record_id: str, patient: str, payload: str) -> None:
        self.records[record_id] = Record(record_id, patient, payload)

    def _consent(self, patient: str, record_id: str, purpose: str) -> tuple[bool, str]:
        """Authorisation decision, from cache when it is still warm.

        Returns the reason alongside the verdict so an experiment can distinguish "the ledger says no"
        from "the ledger says no but this store has not noticed yet" — a distinction invisible from
        outside, and the entire mechanism of delayed propagation.
        """
        key = (patient, record_id, purpose)
        cached = self._consent_cache.get(key)
        if cached is not None and self.clock.now - cached[1] < self.consent_cache_ttl:
            return cached[0], "cached decision" if cached[0] else "cached denial"
        decision = self.ledger.effective(patient, record_id, purpose)
        self._consent_cache[key] = (decision, self.clock.now)
        return decision, "ledger" if decision else "ledger denial"

    def authorised(self, record_id: str, purpose: str) -> tuple[bool, str]:
        """Would this record be released right now? Does not log, and does not release.

        Separated from `fetch` so that an experiment can observe the moment the store's answer changes
        without the observation itself entering the access log as data served. It consults the same cache
        and the same ledger as a real read, so it measures the decision that governs release rather than
        a parallel reimplementation of it.
        """
        record = self.records.get(record_id)
        if record is None:
            return False, "no such record"
        return self._consent(record.patient, record_id, purpose)

    def fetch(self, record_id: str, purpose: str, requester: str) -> str | None:
        """Release a record if consent is in force. Every attempt is logged, allowed or not."""
        allowed, reason = self.authorised(record_id, purpose)
        self.accesses.append(Access(self.clock.now, record_id, requester, purpose, allowed, reason))
        if not allowed:
            return None
        return self.records[record_id].payload

    def erase(self, record_id: str) -> bool:
        """Delete the record itself. Returns False if it was not there to delete."""
        return self.records.pop(record_id, None) is not None

    def served_after(self, moment: float) -> list[Access]:
        """Successful releases after a given time — used to count data served post-revocation."""
        return [a for a in self.accesses if a.at >= moment and a.allowed]

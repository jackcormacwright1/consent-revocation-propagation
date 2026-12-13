"""The downstream consumer: the component revocation has to reach, and the reason it usually cannot.

A consent ledger plus a store that honours it is a closed system, and in a closed system revocation
works. Health data is not a closed system. Records are pulled by research platforms, registries,
analytics pipelines and secondary-use consumers, and each of those **keeps a copy** — that is what
pulling means.

So a revocation has three distances to travel, and the literature's attention falls off sharply with
each one:

  1. To the ledger. Solved, and well solved — see `ledger.py`.
  2. To the store. Solvable, with a delay equal to whatever the store caches. See `store.py`.
  3. **To every consumer that already holds a copy, and to everything each has derived from it.**

The third is where it breaks, and the break has two distinct parts worth separating because they have
different remedies.

**Cached copies** can in principle be purged, if the consumer is listening. Whether it is listening, and
how often, is this module's `poll_interval` — and a consumer that never polls never purges, while
reporting no error of any kind.

**Derived artefacts cannot be purged at all.** A cohort count, a summary statistic, a fitted model: each
was computed from the record and none of them contains it. Deleting the record does not un-compute them.
There is no operation that removes one patient's contribution to a trained model, short of retraining
without them — and nothing in this architecture knows which artefacts a given record touched unless
something tracked it, which `derive()` below does precisely so the experiment can show what an
untracked system would have lost.

This is the part a systematic review of 55 consent-ledger studies found nobody had measured. Not
measured imperfectly — not measured.
"""

from __future__ import annotations

from dataclasses import dataclass

from .ledger import Ledger
from .store import Clock, RecordStore


@dataclass
class Derived:
    """An artefact computed from records: a statistic, a cohort, a model.

    `sources` is the lineage — which records contributed. Real pipelines very often do not keep it,
    which is why an honest implementation makes it explicit: without lineage, nothing downstream can
    even identify which artefacts a revocation should affect, and the question "is this artefact
    contaminated?" has no answer rather than a bad one.
    """

    name: str
    created_at: float
    sources: tuple[str, ...]
    value: float


class Consumer:
    """A secondary-use consumer that pulls records, caches them, and derives things from them.

    `poll_interval` is how often it re-checks consent for what it holds. `None` means never — not an
    adversarial choice but the common one, since a pipeline that has already extracted its data has no
    reason of its own to go back and ask.
    """

    def __init__(self, name: str, store: RecordStore, ledger: Ledger, clock: Clock,
                 purpose: str = "research", poll_interval: float | None = None,
                 tracks_lineage: bool = True) -> None:
        self.name = name
        self.store = store
        self.ledger = ledger
        self.clock = clock
        self.purpose = purpose
        self.poll_interval = poll_interval
        self.tracks_lineage = tracks_lineage

        self.cache: dict[str, str] = {}
        self.cache_patient: dict[str, str] = {}
        self.derived: list[Derived] = []
        self.purged: list[tuple[float, str]] = []
        self.last_poll: float = 0.0

    def pull(self, record_id: str) -> bool:
        """Request a record from the store and keep a copy if released."""
        payload = self.store.fetch(record_id, self.purpose, self.name)
        if payload is None:
            return False
        self.cache[record_id] = payload
        record = self.store.records.get(record_id)
        if record is not None:
            self.cache_patient[record_id] = record.patient
        return True

    def derive(self, name: str) -> Derived:
        """Compute an artefact from everything currently cached.

        The value is a stand-in for whatever a real consumer would compute — a cohort mean, a model
        coefficient. What matters for the experiment is not the arithmetic but that the artefact exists,
        was built from identifiable sources, and will outlive their deletion.
        """
        sources = tuple(sorted(self.cache)) if self.tracks_lineage else ()
        value = float(sum(len(payload) for payload in self.cache.values()))
        artefact = Derived(name=name, created_at=self.clock.now, sources=sources, value=value)
        self.derived.append(artefact)
        return artefact

    def poll(self) -> list[str]:
        """Re-check consent for everything held, and purge what is no longer permitted.

        Returns the records purged. A consumer with `poll_interval` of None never calls this, and that
        is the default failure: not a bug, not an error, simply nothing happening.
        """
        if self.poll_interval is None:
            return []
        if self.clock.now - self.last_poll < self.poll_interval:
            return []
        self.last_poll = self.clock.now

        dropped = []
        for record_id in list(self.cache):
            patient = self.cache_patient.get(record_id)
            if patient is None:
                continue
            if not self.ledger.effective(patient, record_id, self.purpose):
                del self.cache[record_id]
                self.purged.append((self.clock.now, record_id))
                dropped.append(record_id)
        return dropped

    def contaminated(self, record_id: str) -> list[Derived]:
        """Derived artefacts built from a record that has since been revoked.

        With lineage, this is the list of things a revocation should have invalidated and cannot remove.
        Without lineage it returns nothing — not because nothing is contaminated, but because the system
        has no way to tell. Those two empty lists mean opposite things and look identical, which is the
        failure mode worth naming.
        """
        if not self.tracks_lineage:
            return []
        return [artefact for artefact in self.derived if record_id in artefact.sources]

    def holds(self, record_id: str) -> bool:
        return record_id in self.cache

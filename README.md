# Consent revocation propagation

**When a patient withdraws consent on a blockchain consent ledger, what actually stops?**

The ledger stops immediately. That is the easy part, and it is the part the literature measures. This
repository implements the standard architecture faithfully and then measures the other three distances
a revocation has to travel — to the record store, to a downstream consumer's own copy, and to whatever
was computed from it. Under ordinary engineering choices that no consent architecture specifies, the
answer at the last distance is **never**, and nothing in the system reports an error.

![How far a revocation travels](figures/fig1_distance.png)

---

## Why this, and not a 56th prototype

A 2026 systematic review of blockchain-based dynamic and revocable consent for secondary health data
use (Phuyal et al., [PMC13287375](https://pmc.ncbi.nlm.nih.gov/articles/PMC13287375/)) screened 55
studies. Of those:

| | |
|---:|:---|
| **9 / 55** | addressed the GDPR right to erasure |
| **11 / 55** | did any usability or acceptance testing |
| **5 / 55** | described *any* mechanism for propagating a revocation beyond the chain |
| **3** | took that past a conceptual design |
| **0** | measured how long a revocation takes to take effect downstream |

Revocability is the whole reason the architecture is proposed. The number of studies that measured
whether it works is zero. So this is not another prototype demonstrating that consent can be written to
a chain — that has been demonstrated 55 times. It is the measurement.

Three questions, three answers, one of which the project did not go looking for.

---

## 1. Erasure and tamper-evidence are separable

The standing objection is that immutability collides with the right to erasure: you cannot delete from
an append-only chain, so either the chain is not immutable or the patient's right is not honoured.

The objection conflates two properties. **Tamper-evidence** comes from hash-linking. **Payload
immutability** is a separate guarantee, and only the second one collides with Article 17. Computing the
Merkle root over event *digests* rather than event *bodies* separates them: remove a body, keep its
digest, and the root — and therefore every block hash after it — is unchanged.

```
redacting a payload keeps the head   True
chain verifies against its anchor    True  (chain intact)
```

So a consent ledger can be tamper-evident and erasable at once. `src/crp/ledger.py:redact`.

### The part that was not expected

Erasure is argued about as a rights question. It is also a soundness question, because consent is
computed from the decisions that *survive*. Erase a revocation while the grant it overrode is still
standing, and:

```
erasing a revocation, with the grant left standing
  consent before                       False
  consent after                        True
  every integrity check still passes   True
  -> erasure silently reinstated consent the patient had withdrawn
```

Nothing was tampered with. The chain verifies against an anchor taken before the erasure. A patient's
withdrawal became a permission because an erasure request was honoured, and no check in the system is
capable of noticing. The contrast locates it precisely: erasing the *whole* history is safe, because no
decision survives and the default is deny. It is **selective** erasure that is unsound — which is
exactly what an Article 17 request produces.

---

## 2. The chain's advantage is not the chain

Five attacks, each something a custodian with write access to its own storage can do in an afternoon,
each chosen so that it flips the answer to *"does this patient consent to research use?"* from no to
yes. Run against the hash chain and against a flat signed list, in two histories: one where something
was appended after the revocation, one where the revocation is the most recent decision.

![Which tampering is detected](figures/fig2_detection.png)

| | detected |
|:---|---:|
| signed list, on its own | 0 / 10 |
| hash chain, on its own | 4 / 10 |
| signed list + the patient's public key | 4 / 10 |
| signed list + one remembered hash | **10 / 10** |
| hash chain + one remembered hash | **10 / 10** |

Three things fall out.

**The chain genuinely adds something over an unanchored signed list.** A signed list commits to each
decision individually and to nothing about the collection — not how many there are, not what order they
came in, not that any particular one is still present. Deleting a revocation from a signed list leaves
every remaining signature valid. The chain catches that.

**But only for decisions that are not the most recent one.** A chain detects a change to an earlier
block because the *next* block no longer links to it. There is no next block for the latest decision —
and in a consent ledger the latest decision is the revocation, which is precisely the one worth
suppressing. Delete the most recent decision and an unanchored chain verifies perfectly.

**The discriminating variable is the anchor, not the data structure.** Given one remembered hash — a
chain head, or equally a Merkle root over a flat list, which is three lines — both structures catch all
ten. The chain is one way to make a single hash cover a whole history. It is not the only one, and it is
not the expensive part.

### Where the prediction was wrong

Recorded before any of this was written:

> The hash chain gives you tamper-evidence, which a signed append-only log also gives you, and the
> consensus layer buys no security property the simpler thing lacks while making erasure structurally
> impossible.

The last clause is wrong — §1. The first clause is right only with a qualifier I had not thought of: an
*unanchored* signed log gives you nothing, 0/10, and an unanchored chain gives you 4/10. Both need an
anchor, and with one they are equivalent.

The middle clause is wrong too, and in an interesting way. Replication does buy a property a single copy
cannot have:

```
two replicas, one served a withheld history
  both verify on their own terms   True
  heads differ                     True
  honest answer / withheld answer  False / True
```

A custodian that serves one reader the full history and another a truncated one is equivocating, and no
single copy can detect it. But what fixes this is a *second observer*, not consensus: two parties who
each remember a head and occasionally compare them get the property in one line of code. Replication is
one way to obtain an anchor. Proof of work is not required and never was.

---

## 3. The measurement: what a revocation reaches

Seven configurations of the same system, differing only in how long the store caches a consent decision
and how often a downstream consumer re-checks. Both are ordinary engineering choices. Neither is
specified by any consent architecture, which is the point: the architecture does not determine its own
most important property.

| configuration | ledger | store | consumer | records served | copy survives | artefacts left |
|:---|---:|---:|---:|---:|:---:|:---:|
| as specified | 0s | 0s | 1s | 0 | no | 1 of 1 |
| store caches consent 5 min | 0s | 4.8 min | 1s | **4** | no | 1 of 1 |
| consumer re-checks nightly | 0s | 0s | **24.0 h** | 0 | no | 1 of 1 |
| consumer never re-checks | 0s | 0s | **never** | 0 | **yes** | 1 of 1 |
| cached store, silent consumer | 0s | 4.8 min | **never** | **4** | **yes** | 1 of 1 |
| no lineage tracking | 0s | 4.8 min | **never** | **4** | **yes** | **unknown** |
| erased at source | 0s | 0s | **never** | 0 | **yes** | 1 of 1 |

*Records served* counts releases of the record in the 24 hours after the revocation, out of 1440
attempts by a downstream service polling every minute.

**The ledger is never the bottleneck.** Zero in all seven. Every delay in the system is somewhere the
chain cannot see.

**A five-minute consent cache is a five-minute propagation delay.** Four releases of a revoked record,
by a store that is behaving exactly as designed. The observed figure is 290 seconds rather than 300
because a cached decision expires from when it was *taken*, not when the revocation arrived; 300 is the
worst case.

**A consumer that does not re-check never purges.** Not a failure — nothing runs. A pipeline that has
already extracted what it came for has no reason of its own to go back and ask, and `poll()` returns an
empty list that is indistinguishable from "nothing to purge".

**Deleting the record at source changes nothing downstream.** The strongest action the architecture
offers. The store stops at once, serves nothing — and the consumer still holds its copy and the derived
artefact is still there.

**The artefact survives in all seven.** This is not a latency. There is no delay after which a cohort
statistic, a summary table or a fitted model forgets a patient. Removing one record's contribution means
recomputing without it, and nothing in the architecture knows which artefacts to recompute unless
something tracked the lineage — which brings us to the last row.

**Without lineage, contamination is unanswerable rather than absent.** A consumer that tracks lineage
and reports nothing contaminated is telling you something. One that does not track it returns the same
empty list and is telling you nothing. From outside, the two are identical.

**Exactly one configuration propagates fully within a minute: the first.** No caching anywhere and a
consumer re-checking every second. That is the architecture diagram, not a deployment.

---

## What this is, and is not, evidence for

This is a simulation of one architecture under configurations I chose. The cache lifetimes and poll
intervals are plausible rather than measured from a real deployment, and a different set would give
different numbers. What the simulation establishes is not *how long* revocation takes in the field — no
one knows that, which is the finding from the review — but **where the latency lives, and that the
component everyone measures is the only one that is fast**. The four-distance decomposition is the
contribution; the specific seconds are an illustration of it.

The ledger deliberately has no consensus, no network and no proof of work. Those are what a blockchain
adds when mutually distrusting parties must agree on an ordering without a coordinator. A health system
has a coordinator. Leaving consensus out makes §2 honest rather than rigged: everything the chain is
shown to contribute, it contributes on its own merits.

The attacks assume a custodian who can write to its own storage. That is the threat model the
tamper-evidence claim is *about*; an attacker who cannot do this has nothing to tamper with.

---

## What would change the conclusion

- A real deployment's measured cache TTLs and consumer poll intervals, in place of plausible ones.
  If production stores do not cache authorisation decisions, the store row collapses to zero.
- A consumer architecture where copies are not kept — streaming queries against the custodian rather
  than extraction. This would move the hard part, not solve it, since a result computed from a stream
  is still a derived artefact.
- A mechanism for removing one record's contribution to a fitted artefact without retraining. Machine
  unlearning is an active field; if it works at acceptable cost, the last column changes.
- Any evidence that patients, regulators or data controllers understand "revoked" to mean what the
  first row of the table means rather than the fifth.

---

## Running it

```bash
pip install -e ".[dev]"

python scripts/01_erasure.py       # can a ledger be tamper-evident and erasable?
python scripts/02_attacks.py       # five attacks against a chain and against a signed list
python scripts/03_propagation.py   # seven configurations, four distances
python scripts/04_figures.py       # the two figures above
python scripts/05_verify.py        # every number in this README, checked

pytest -q                          # 54 tests
ruff check .
```

Everything runs in under a second. There is no data to download and nothing to fit: time is simulated
with an explicit clock, advanced event to event, so the latencies are exact rather than properties of
the machine that ran them.

## Layout

```
src/crp/
  ledger.py        hash-linked, signed consent ledger; Merkle root over digests; redact()
  store.py         off-chain record store with a consent cache — the first distance
  consumer.py      a downstream consumer that caches copies and derives artefacts — the last two
  attacks.py       a flat signed log, five attacks, and the comparison between the two structures
  propagation.py   the measurement harness and the seven configurations
scripts/           01 erasure · 02 attacks · 03 propagation · 04 figures · 05 verify
tests/             54 tests: the mechanism, not the headline numbers
results/           committed JSON; what 05_verify checks the README against
```

## Design notes

**Merkle root over digests, not bodies.** This is what makes redaction possible, and it is the whole of
§1. An odd node at any level is promoted rather than duplicated — duplicating it is the more common
implementation and admits a known malleability bug where two different entry lists share a root.

**A redacted entry's signature check returns true.** There is nothing left to verify, and reporting it
as a signature failure would conflate erasure with tampering — the exact confusion this repository is
about. `tests/test_ledger.py` asserts both halves: a redacted entry passes, and an entry with its
signature removed but its body intact fails.

**Purpose is not a boolean.** A patient may permit direct care and refuse secondary research use, and a
revocation names the purpose it withdraws. A model with one consent flag per patient cannot express
this, and it is the ordinary case rather than an edge case.

**A simulated clock, not wall-clock sleeps.** The quantity of interest is delay in the protocol — cache
lifetimes, poll intervals — not the speed of this laptop. Time is advanced explicitly, so the numbers
are exactly reproducible and the tests take 0.4 seconds.

**The authorisation probe does not log.** Measuring when the store's answer changes has to not count as
data served, or the measurement inflates the thing it measures. `RecordStore.authorised` consults the
same cache and the same ledger as a real read without appending to the access log.

## Licence

MIT.

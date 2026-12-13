# Consent revocation propagation

**When a patient withdraws consent, what actually stops?**

A revocation has four distances to travel: to the register that records it, to the custodian holding
the records, to copies already in the hands of data users, and to whatever has been computed from them.
Ten real mechanisms are coded here against those four distances — four deployed national-scale consent
systems governing tens of millions of people, and the five blockchain studies that a 2026 systematic
review identified as describing any propagation mechanism at all.

**None of the ten reaches the last two distances.** The deployed systems say so in the consent form.
The proposals describe themselves as revocable consent.

![How far a withdrawal reaches](figures/fig3_reach.png)

And the only remedy anyone offers at the fourth distance — recompute the artefact without the withdrawn
record and republish it — turns out to be a disclosure of exactly the record that was withdrawn, to
exactly the adversary the third distance guarantees exists.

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
a chain — that has been demonstrated 55 times.

---

## 1. Ten mechanisms, four distances

Coded from each mechanism's own documents: the deployed systems from the consent form or policy given
to the people they govern, the proposals from the review's characterisation of each.

| | tiers | register | custodian | copies out | derived | of 4 |
|:---|---:|---:|---:|---:|---:|---:|
| **NHS National Data Opt-Out** | 1 | 1 day | 20 days | – | – | 2 |
| **UK Biobank** | 3 | yes | yes | – | – | 2 |
| **NIHR BioResource** | 2 | yes | yes | – | – | 2 |
| **Genomics England** | 2 | yes | yes | – | – | 2 |
| DynamiChain (Kim 2021) | 1 | at once | – | – | – | 1 |
| BEST (Dong 2023) | 1 | at once | at once | – | – | 2 |
| METORY (Huh 2022) | 1 | at once | at once | – | – | 2 |
| Roman-Martinez (2023) | 1 | at once | yes | – | – | 2 |
| Can (2024) | 1 | at once | yes | – | – | 2 |
| the other 50 of 55 studies | 1 | at once | – | – | – | 1 |

**Three of the four deployed systems offer tiered withdrawal.** UK Biobank's consent form has three
levels, NIHR BioResource and Genomics England two. They are tiered because twenty years of running one
taught them that revocation is not a single event — the same decomposition this repository reached from
the other direction. Every one of the ten proposals offers exactly one.

**All four deployed systems tell participants where it stops.** UK Biobank's strongest tier destroys
samples but says distributed remnants may not be traceable, and that a participant's data cannot be
removed from analyses already performed. NIHR BioResource says data already shared with researchers
cannot be recalled. Genomics England says full withdrawal cannot remove data from research already
started or completed. The NHS National Data Opt-Out is explicitly not retrospective.

**The one mechanism that publishes a full set of timescales says where the time goes.** NHS Digital's
operational policy guidance §8.4: the central checking service is refreshed every 24 hours; a local
cache of opt-out status must be refreshed at least every 7 days, after which the organisation has 13
days to process and disclose from it; the stated end-to-end maximum is 21 days.

| | | |
|:---|---:|---:|
| end to end | 21 days | |
| of which the register | 1 day | **4.8%** |
| of which the custodian's cache | 20 days | **95.2%** |

A consent ledger replaces the register. That is the size of the thing it replaces.

### Putting the real figures through the harness

The simulation in `src/crp/propagation.py` decomposes a revocation and measures each distance against a
simulated clock. Seven configurations are chosen; the last two are the NHS's own published figures.

| configuration | register | custodian | consumer | served | copy survives | artefacts |
|:---|---:|---:|---:|---:|:---:|:---:|
| as specified | 0s | 0s | 1s | 0 | no | 1 of 1 |
| store caches consent 5 min | 0s | 4.8 min | 1s | 4 | no | 1 of 1 |
| consumer re-checks nightly | 0s | 0s | 24.0 h | 0 | no | 1 of 1 |
| consumer never re-checks | 0s | 0s | never | 0 | **yes** | 1 of 1 |
| cached store, silent consumer | 0s | 4.8 min | never | 4 | **yes** | 1 of 1 |
| no lineage tracking | 0s | 4.8 min | never | 4 | **yes** | **unknown** |
| erased at source | 0s | 0s | never | 0 | **yes** | 1 of 1 |
| **NHS opt-out (published figures)** | **24.0 h** | **20.0 d** | never | **1440** | **yes** | 1 of 1 |
| **NHS opt-out + on-chain listener** | 0s | 0s | never | **0** | **yes** | 1 of 1 |

*Served* counts releases of the record in the 24 hours after the withdrawal, out of 1440 requests by a
downstream service polling every minute.

![How far a revocation travels](figures/fig1_distance.png)

Three things to take from the last two rows, and the second is a point in the proposals' favour.

**1440 of 1440.** Under the national mechanism's own published timescales, a withdrawal registered
today does not stop a single request made tomorrow.

**The propagation layer the blockchain proposals describe is worth twenty days.** An event listener that
tells the custodian at once takes that 1440 to zero. This is a real contribution and the field
undersells it: 50 of 55 studies do not even attempt it. The criticism is not that the five are useless.

**It changes nothing at the last two distances.** Both rows still say the consumer keeps its copy and
the derived artefact stands. So does every other row, including *erased at source* — deleting the record
outright, the strongest action available.

**Without lineage tracking, contamination is unanswerable rather than absent.** A consumer that tracks
lineage and reports nothing contaminated is telling you something; one that does not returns the same
empty list and is telling you nothing. From outside, the two are identical.

---

## 2. Honouring a withdrawal at the last distance is a disclosure

The derived artefact is not reached at any delay, and the only remedy anyone proposes is to recompute
without the withdrawn record and republish. Two published aggregates differing by exactly one record
give that record back by subtraction. The differencing attack is not new. What the decomposition makes
visible is the part that is:

**The two distances compose.** The attack needs an adversary holding the earlier version. Distance
three — copies already distributed are not recalled — guarantees there is one. The failure at distance
three is what makes the attempt to comply at distance four exploitable, so a mechanism that fixed only
the later one would make things worse.

**The attack is targeted for free.** Ordinarily an adversary must engineer two overlapping queries and
does not know whose record the difference isolates. Here the compliance mechanism engineers them, and
the republication announces that someone withdrew. They learn a named person's value *and* that that
person asked to be removed, which is itself information about them.

Measured over 400 draws per configuration against the baseline an adversary already has — guessing the
published cohort mean — because a recovery that returns the cohort mean has recovered nothing:

| published as | cohort | median error | baseline | advantage | attack works |
|:---|---:|---:|---:|---:|---:|
| unrounded | 10 | 1.1e-13 | 11.3 | 10¹⁴ | **100%** |
| unrounded | 10,000 | 1.2e-10 | 11.5 | 10¹¹ | **100%** |
| 1 d.p. | 10 | 0.28 | 11.1 | 40 | **95%** |
| 1 d.p. | 100 | 3.1 | 10.5 | 3.4 | 49% |
| 1 d.p. | 300 | 8.9 | 9.9 | 1.1 | 9% |
| 1 d.p. | 10,000 | 12.7 | 11.8 | 0.93 | **0%** |

A mean published in full gives the withdrawn record back exactly, at every cohort size, in every draw.
Rounding defends, and the algebra says where: removing one record moves the mean by about sd/*n*, so
once that is smaller than the rounding unit both figures round to the same value, their rounding errors
cancel in the subtraction rather than accumulating, and the recovery collapses to the cohort mean.
Predicted threshold *n* ≈ sd × 10^decimals; measured, on a half-decade grid:

| rounding | predicted | measured |
|:---|---:|---:|
| 2 d.p. | 1,600 | 3,000 |
| 1 d.p. | 160 | 300 |
| 0 d.p. | 16 | 30 |

The measured threshold is the first grid point above the prediction in all three cases.

**And a fitted model is worse than a table.** A regression republished with its sufficient statistics —
which is what any table reporting *n*, means and standard errors amounts to — gives the withdrawn
record back to 7e-12 at *n* = 1000. Published as coefficients alone it gives nothing: the best guess is
the fitted line, off by 9.5. That distinction is the honest half, and it is the actionable one.

---

## 3. Erasure and tamper-evidence are separable

The standing objection to a consent ledger is that immutability collides with the right to erasure.
The objection conflates two properties. **Tamper-evidence** comes from hash-linking; **payload
immutability** is a separate guarantee, and only the second collides with Article 17. Computing the
Merkle root over event *digests* rather than *bodies* separates them: remove a body, keep its digest,
and every block hash after it is unchanged.

```
redacting a payload keeps the head   True
chain verifies against its anchor    True  (chain intact)
```

### The part that was not expected

Consent is computed from the decisions that *survive*. Erase a revocation while the grant it overrode
is still standing:

```
consent before                       False
consent after                        True
every integrity check still passes   True
```

Nothing was tampered with; the chain verifies against an anchor taken beforehand. A withdrawal became a
permission because an erasure request was honoured, and no check in the system can notice. The contrast
locates it: erasing the *whole* history is safe, because no decision survives and the default is deny.
It is **selective** erasure that is unsound — which is what an Article 17 request produces.

---

## 4. What the chain buys over a signed list

Five attacks, each something a custodian with write access to its own storage can do in an afternoon,
each chosen so that it flips the answer to *"does this patient consent to research use?"* from no to
yes. Run against the hash chain and against a flat signed list, in two histories.

![Which tampering is detected](figures/fig2_detection.png)

| | detected |
|:---|---:|
| signed list, on its own | 0 / 10 |
| hash chain, on its own | 4 / 10 |
| signed list + the patient's public key | 4 / 10 |
| signed list + one remembered hash | **10 / 10** |
| hash chain + one remembered hash | **10 / 10** |

The chain genuinely adds something over an *unanchored* signed list: a signed list commits to each
decision and to nothing about the collection, so deleting a revocation from one leaves every remaining
signature valid. But a chain detects a change to an earlier block because the *next* block no longer
links to it — and there is no next block for the most recent decision, which in a consent ledger is the
revocation. Given one remembered hash, a chain head or equally a Merkle root over a flat list, both
structures catch all ten. **The discriminating variable is the anchor, not the data structure.**

---

## Where I was wrong

Three times, and they are all in the repository.

**The prediction, recorded before any of it was written:** *"the consensus layer buys no security
property the simpler thing lacks while making erasure structurally impossible."* Erasure is not
structurally impossible — §3. And replication does buy a property a single copy cannot have: a
custodian serving one reader the full history and another a truncated one is equivocating, which no
single copy detects. Two replicas disagree on the head and reveal it. What is *not* needed is
consensus — two parties who each remember a head and compare them get it in one line.

**The first version of §2 had no baseline and reported single draws**, and concluded that rounding
never defends. It does. The error was reading a degenerate recovery — the arithmetic returning the
cohort mean — as a successful one, because the withdrawn record in that draw happened to be typical.
`tests/test_differencing.py` now asserts the degeneracy explicitly so it cannot recur silently.

**The first version of this project was a thought experiment.** The latencies were the cache TTL and
poll interval I had chosen, read back out — arithmetic presented as measurement. What makes the
present version a finding is that the numbers are now someone else's: §8.4 of an NHS policy document
and four consent forms.

---

## What this is, and is not, evidence for

The coding in `src/crp/deployed.py` is a reading of published documents, and a reading is a judgement.
Each row carries its source so the judgement can be checked; the five proposals are coded from the
review's characterisation rather than from the papers, which is why this repository makes no claim
about what any of them discloses to participants.

The simulation is a simulation. Where its parameters are mine they illustrate the decomposition and
nothing more; where they are the NHS's they illustrate what that mechanism's own published timescales
imply. Neither is a field measurement of a live system, and the review's finding is precisely that no
such measurement exists.

The ledger deliberately has no consensus, no network and no proof of work. Those are what a blockchain
adds when mutually distrusting parties must agree on an ordering without a coordinator; a health system
has a coordinator. Leaving them out makes §4 honest rather than rigged.

The attacks in §4 assume a custodian who can write to its own storage — the threat model the
tamper-evidence claim is *about*.

---

## What would change the conclusion

- A deployed system that reaches the third distance. Contractual recall obligations on data users exist
  on paper; evidence that one has ever been exercised and verified would move the row.
- Machine unlearning at acceptable cost, which would make the fourth distance reachable without the
  republication that §2 shows is a disclosure.
- Streaming query architectures in place of extraction, so that no copy leaves the custodian. This
  relocates the problem rather than solving it — a result computed from a stream is still a derived
  artefact — but it would collapse the third distance into the second.
- Evidence that participants, regulators or data controllers read "withdrawn" as meaning what the
  deployed systems' consent forms actually say rather than what the word implies.

---

## Running it

```bash
pip install -e ".[dev]"

python scripts/01_erasure.py        # can a ledger be tamper-evident and erasable?
python scripts/02_attacks.py        # five attacks against a chain and against a signed list
python scripts/03_propagation.py    # nine configurations, four distances
python scripts/06_deployed.py       # ten real mechanisms, coded against the same four
python scripts/07_differencing.py   # what republishing a corrected aggregate discloses
python scripts/04_figures.py        # the three figures above
python scripts/05_verify.py         # every number in this README, checked

pytest -q                           # 106 tests
ruff check .
```

Everything runs in a few seconds. There is no data to download: the propagation harness advances a
simulated clock event to event, so its latencies are exact rather than properties of the machine.

## Layout

```
src/crp/
  ledger.py        hash-linked, signed consent ledger; Merkle root over digests; redact()
  store.py         off-chain record store with a consent cache — the second distance
  consumer.py      a consumer that caches copies and derives artefacts — the third and fourth
  attacks.py       a flat signed log, five attacks, and the comparison between the two structures
  propagation.py   the measurement harness and its nine configurations
  deployed.py      ten real mechanisms coded against the four distances, each with its source
  differencing.py  what recomputing an artefact to honour a withdrawal discloses
scripts/           01 erasure · 02 attacks · 03 propagation · 04 figures · 05 verify ·
                   06 deployed · 07 differencing
tests/             106 tests: the mechanism, not the headline numbers
results/           committed JSON; what 05_verify checks the README against
```

## Design notes

**Merkle root over digests, not bodies.** This is what makes redaction possible. An odd node at any
level is promoted rather than duplicated — duplicating it is the more common implementation and admits
a known malleability bug where two different entry lists share a root.

**A redacted entry's signature check returns true.** There is nothing left to verify, and reporting it
as a signature failure would conflate erasure with tampering. `tests/test_ledger.py` asserts both
halves: a redacted entry passes, and an entry with its signature removed but its body intact fails.

**Purpose is not a boolean.** A patient may permit direct care and refuse secondary research use, and a
revocation names the purpose it withdraws.

**A simulated clock, not wall-clock sleeps.** The quantity of interest is delay in the protocol. Time is
advanced event to event, so a seven-day horizon costs the same as a one-minute one and the figures are
exactly reproducible.

**The authorisation probe does not log.** Measuring when the store's answer changes must not itself count
as data served. `RecordStore.authorised` consults the same cache and ledger as a real read without
appending to the access log.

**Distances are coded as nested.** A custodian cannot stop releasing a record on the strength of a
decision its register does not hold, so a mechanism reaching a further distance while failing a nearer
one would be a coding error rather than a finding. `tests/test_deployed.py` asserts it.

## Sources

- Phuyal et al., *Blockchain-Based Dynamic and Revocable Consent for Secondary Health Data Use:
  Systematic Review*, 2026 — [PMC13287375](https://pmc.ncbi.nlm.nih.gov/articles/PMC13287375/)
- NHS Digital, *National Data Opt-Out Operational Policy Guidance*, §8.4 —
  [digital.nhs.uk](https://digital.nhs.uk/services/national-data-opt-out/operational-policy-guidance-document/applying-the-national-data-opt-out)
- UK Biobank participant consent form —
  [biobank.ndph.ox.ac.uk](https://biobank.ndph.ox.ac.uk/ukb/ukb/docs/Consent.pdf)
- NIHR BioResource, *Leaving the BioResource* —
  [bioresource.nihr.ac.uk](https://www.bioresource.nihr.ac.uk/participants/members/leave-us/)
- Genomics England, *Continuation in the 100,000 Genomes Project* consent form —
  [genomicsengland.co.uk](https://www.genomicsengland.co.uk/assets/forms/Continuation-in-the-100K-Genomes-Project-consent-form_2023-04-11-145009_grnv.pdf)

## Licence

MIT.

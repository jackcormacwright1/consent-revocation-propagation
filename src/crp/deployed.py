"""What real consent-withdrawal mechanisms actually reach, coded from their own documents.

The simulation in `propagation.py` decomposes a revocation into four distances. That decomposition is
only worth having if it describes something. This module is the test: every mechanism below is a real
one, coded from the document it publishes to the people it governs, against the same four distances.

Two kinds of mechanism are coded.

**Deployed** — national-scale consent systems with hundreds of thousands to tens of millions of
participants, running for years, governed by documents written for participants rather than reviewers.
These have had every incentive and every opportunity to solve revocation, and their consent forms say
in plain language where it stops.

**Proposed** — the five studies that a 2026 systematic review of 55 blockchain consent papers
identified as describing *any* mechanism for propagating a revocation beyond the chain. Coded from the
review's characterisation of each, since the claim being tested is about the field rather than about
any one paper.

The finding is not that the proposals are worse than the incumbents. At one distance they are plainly
better, and the review's own numbers show how few of them get even that far. The finding is that
**every mechanism in both groups stops at the same place**, and that the incumbents say so in the
consent form while the proposals describe themselves as revocable consent.

All claims below carry their source. `scripts/06_deployed.py` prints them with the citations attached.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal

DAY = 24 * 3600.0

#: The four distances a revocation has to travel, in order. The names match `propagation.py`.
DISTANCES = ("register", "custodian", "distributed_copies", "derived_artefacts")

DISTANCE_MEANING = {
    "register": "the consent decision is recorded where the system looks it up",
    "custodian": "the holder of the records stops releasing them",
    "distributed_copies": "copies already in the hands of data users are withdrawn",
    "derived_artefacts": "results already computed from the record cease to embody it",
}


@dataclass(frozen=True)
class Reach:
    """Whether a mechanism reaches one distance, and what it says about it.

    `delay` is a published figure in seconds, or None where the mechanism reaches the distance but
    publishes no timescale — which is most of them. The distinction matters: "immediately" and "we do
    not say" are different claims, and collapsing them would flatter every mechanism here.
    """

    reaches: bool
    delay: float | None = None
    note: str = ""

    def as_row(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Mechanism:
    name: str
    kind: Literal["deployed", "proposed"]
    scale: str
    #: How many distinct withdrawal options the mechanism offers its participants. More than one is
    #: itself evidence: a system offers tiers because it has discovered that revocation is not one
    #: thing, which is the decomposition this repository arrived at from the other direction.
    tiers: int
    #: The name of the strongest tier — the one coded below. Weaker tiers reach strictly less.
    strongest_tier: str
    register: Reach
    custodian: Reach
    distributed_copies: Reach
    derived_artefacts: Reach
    source: str
    source_url: str

    def reach(self, distance: str) -> Reach:
        return getattr(self, distance)

    @property
    def distances_reached(self) -> int:
        return sum(self.reach(distance).reaches for distance in DISTANCES)

    @property
    def published_total_delay(self) -> float | None:
        """Sum of published delays, or None if any reached distance publishes no figure."""
        total = 0.0
        for distance in DISTANCES:
            step = self.reach(distance)
            if not step.reaches:
                continue
            if step.delay is None:
                return None
            total += step.delay
        return total

    def as_row(self) -> dict:
        row = {k: v for k, v in asdict(self).items() if k not in DISTANCES}
        row["distances"] = {d: self.reach(d).as_row() for d in DISTANCES}
        row["distances_reached"] = self.distances_reached
        row["published_total_delay"] = self.published_total_delay
        return row


# ----------------------------------------------------------------------------------------------
# Deployed mechanisms
# ----------------------------------------------------------------------------------------------

DEPLOYED: list[Mechanism] = [
    Mechanism(
        name="NHS National Data Opt-Out",
        kind="deployed",
        scale="~60 million people in England",
        tiers=1,
        strongest_tier="opt-out set",
        # §8.4 of the operational policy guidance: the checking service is refreshed every 24 hours.
        register=Reach(True, DAY, "checking service refreshed every 24 hours"),
        # And the same section: a local cache of opt-out status must be refreshed at least every 7
        # days, after which the organisation has 13 days to process and disclose from it — so a
        # disclosure may be made on a decision up to 20 days stale. An organisation querying directly
        # gets 20 days. Both routes give the same published maximum of 21 days end to end.
        custodian=Reach(True, 20 * DAY,
                        "7-day cache refresh plus 13 days to disclose; 21 days end to end"),
        # The policy is explicit that opt-outs are not retrospective: data already disclosed is not
        # recalled.
        distributed_copies=Reach(False, None, "not retrospective; disclosed data is not recalled"),
        derived_artefacts=Reach(False, None, "not addressed"),
        source="NHS Digital, National Data Opt-Out Operational Policy Guidance, §8.4",
        source_url=("https://digital.nhs.uk/services/national-data-opt-out/"
                    "operational-policy-guidance-document/applying-the-national-data-opt-out"),
    ),
    Mechanism(
        name="UK Biobank",
        kind="deployed",
        scale="~500,000 participants",
        tiers=3,  # no further contact / no further access / no further use
        strongest_tier="no further use",
        register=Reach(True, None, "withdrawal recorded; no timescale published"),
        custodian=Reach(True, None,
                        "data and samples no longer made available to researchers"),
        # The consent form tells participants that distributed sample remnants may not be traceable.
        distributed_copies=Reach(False, None,
                                 "distributed sample remnants may not be traceable"),
        # And that their data cannot be removed from analyses that have already been done.
        derived_artefacts=Reach(False, None,
                                "data cannot be removed from analyses already performed"),
        source="UK Biobank participant consent form",
        source_url="https://biobank.ndph.ox.ac.uk/ukb/ukb/docs/Consent.pdf",
    ),
    Mechanism(
        name="NIHR BioResource",
        kind="deployed",
        scale="~250,000 volunteers",
        tiers=2,  # no further contact / no further use
        strongest_tier="no further use",
        register=Reach(True, None, "withdrawal recorded; no timescale published"),
        custodian=Reach(True, None, "central samples destroyed; new sharing stopped"),
        distributed_copies=Reach(False, None,
                                 "data already shared with researchers cannot be recalled"),
        derived_artefacts=Reach(False, None, "not addressed"),
        source="NIHR BioResource, Leaving the BioResource",
        source_url="https://www.bioresource.nihr.ac.uk/participants/members/leave-us/",
    ),
    Mechanism(
        name="Genomics England (100,000 Genomes)",
        kind="deployed",
        scale="~85,000 participants",
        tiers=2,  # partial withdrawal / full withdrawal
        strongest_tier="full withdrawal",
        register=Reach(True, None, "withdrawal recorded; no timescale published"),
        custodian=Reach(True, None,
                        "data and samples removed from the research library; no new research"),
        distributed_copies=Reach(False, None, "not addressed"),
        derived_artefacts=Reach(False, None,
                                "cannot remove data from research already started or completed"),
        source="Genomics England, Continuation in the 100,000 Genomes Project consent form",
        source_url=("https://www.genomicsengland.co.uk/assets/forms/"
                    "Continuation-in-the-100K-Genomes-Project-consent-form"
                    "_2023-04-11-145009_grnv.pdf"),
    ),
]


# ----------------------------------------------------------------------------------------------
# Proposed mechanisms: the five the review identified, out of fifty-five
# ----------------------------------------------------------------------------------------------

REVIEW = ("Phuyal et al., Blockchain-Based Dynamic and Revocable Consent for Secondary Health Data "
          "Use: Systematic Review, 2026")
REVIEW_URL = "https://pmc.ncbi.nlm.nih.gov/articles/PMC13287375/"

#: The review's own counts, which this repository takes as given rather than re-deriving.
REVIEW_COUNTS = {
    "studies_screened": 55,
    "addressed_right_to_erasure": 9,
    "any_usability_testing": 11,
    "any_propagation_mechanism": 5,
    "beyond_conceptual_design": 3,
    "measured_propagation_latency": 0,
}

PROPOSED: list[Mechanism] = [
    Mechanism(
        name="DynamiChain (Kim et al., 2021)",
        kind="proposed",
        scale="conceptual",
        tiers=1,
        strongest_tier="consent expiry",
        register=Reach(True, 0.0, "on-chain timestamp checks"),
        custodian=Reach(False, None, "no listener or API described"),
        distributed_copies=Reach(False, None, "not addressed"),
        derived_artefacts=Reach(False, None, "not addressed"),
        source=REVIEW, source_url=REVIEW_URL,
    ),
    Mechanism(
        name="BEST (Dong et al., 2023)",
        kind="proposed",
        scale="single-site laboratory prototype",
        tiers=1,
        strongest_tier="revoke",
        register=Reach(True, 0.0, "on-chain"),
        custodian=Reach(True, 0.0, "event listener to off-chain access controllers"),
        distributed_copies=Reach(False, None, "cross-institution behaviour not reported"),
        derived_artefacts=Reach(False, None, "not addressed"),
        source=REVIEW, source_url=REVIEW_URL,
    ),
    Mechanism(
        name="METORY (Huh et al., 2022)",
        kind="proposed",
        scale="multicentre clinical trial pilot",
        tiers=1,
        strongest_tier="revoke",
        register=Reach(True, 0.0, "on-chain"),
        custodian=Reach(True, 0.0, "contract status passed to site controllers"),
        distributed_copies=Reach(False, None, "not addressed"),
        derived_artefacts=Reach(False, None, "not addressed"),
        source=REVIEW, source_url=REVIEW_URL,
    ),
    Mechanism(
        name="Roman-Martinez et al. (2023)",
        kind="proposed",
        scale="architecture description, not benchmarked",
        tiers=1,
        strongest_tier="withdrawal",
        register=Reach(True, 0.0, "on-chain"),
        custodian=Reach(True, None, "API gateway to cross-institution services; no figure"),
        distributed_copies=Reach(False, None, "not addressed"),
        derived_artefacts=Reach(False, None, "not addressed"),
        source=REVIEW, source_url=REVIEW_URL,
    ),
    Mechanism(
        name="Can et al. (2024)",
        kind="proposed",
        scale="prototype, no deployment reported",
        tiers=1,
        strongest_tier="withdrawal",
        register=Reach(True, 0.0, "on-chain"),
        custodian=Reach(True, None, "listeners cascade withdrawal to custodians; no figure"),
        distributed_copies=Reach(False, None, "not addressed"),
        derived_artefacts=Reach(False, None, "not addressed"),
        source=REVIEW, source_url=REVIEW_URL,
    ),
]

#: The remaining fifty studies, which the review found described no propagation mechanism at all.
#: Coded as a single row because that is how the review reports them, and because the claim being
#: made about them is only that they stop at distance one.
NO_MECHANISM = Mechanism(
    name="the other 50 of 55 studies",
    kind="proposed",
    scale="varies",
    tiers=1,
    strongest_tier="revoke",
    register=Reach(True, 0.0, "on-chain"),
    custodian=Reach(False, None, "no propagation mechanism described"),
    distributed_copies=Reach(False, None, "not addressed"),
    derived_artefacts=Reach(False, None, "not addressed"),
    source=REVIEW, source_url=REVIEW_URL,
)

ALL: list[Mechanism] = [*DEPLOYED, *PROPOSED, NO_MECHANISM]


# ----------------------------------------------------------------------------------------------
# What falls out of the coding
# ----------------------------------------------------------------------------------------------


@dataclass
class Summary:
    mechanisms: int
    deployed: int
    proposed: int
    #: The claim the whole repository turns on.
    reach_distributed_copies: int
    reach_derived_artefacts: int
    furthest_distance_any_mechanism_reaches: str
    #: Of the deployed systems, how many state the limit in the document given to participants. Only
    #: the deployed systems are counted: they are coded from their own participant-facing documents,
    #: whereas the proposals are coded from the review's characterisation of them, which is not a
    #: source on what any of those papers tells anybody. Counting both would be comparing a reading of
    #: a consent form against a reading of a summary of a paper.
    deployed_disclosing_the_limit: int
    deployed_total: int
    #: The NHS opt-out is the only mechanism here that publishes a full set of timescales, which makes
    #: it the only one where the question "how much of the delay is the register?" has an answer.
    nhs_total_delay_days: float
    nhs_register_delay_days: float
    nhs_register_share_of_delay: float
    extra: dict = field(default_factory=dict)

    def as_row(self) -> dict:
        return asdict(self)


def summarise() -> Summary:
    nhs = next(m for m in ALL if m.name == "NHS National Data Opt-Out")
    register = nhs.register.delay or 0.0
    custodian = nhs.custodian.delay or 0.0
    total = register + custodian

    reached = [d for d in DISTANCES if any(m.reach(d).reaches for m in ALL)]
    disclosing = [m for m in DEPLOYED
                  if any(m.reach(d).note not in ("", "not addressed")
                         for d in ("distributed_copies", "derived_artefacts"))]

    return Summary(
        mechanisms=len(ALL),
        deployed=len(DEPLOYED),
        proposed=len(PROPOSED) + 1,
        reach_distributed_copies=sum(m.distributed_copies.reaches for m in ALL),
        reach_derived_artefacts=sum(m.derived_artefacts.reaches for m in ALL),
        furthest_distance_any_mechanism_reaches=reached[-1],
        deployed_disclosing_the_limit=len(disclosing),
        deployed_total=len(DEPLOYED),
        nhs_total_delay_days=total / DAY,
        nhs_register_delay_days=register / DAY,
        nhs_register_share_of_delay=register / total,
        extra={"review_counts": REVIEW_COUNTS},
    )

"""The coding of real mechanisms against the four distances.

These tests are not about arithmetic — the module is mostly data. They are about the integrity of the
coding: that every claim carries a source, that the distances are coded consistently, and above all
that the headline claim is what the data says rather than what the README says.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.deployed import (
    ALL,
    DAY,
    DEPLOYED,
    DISTANCE_MEANING,
    DISTANCES,
    PROPOSED,
    REVIEW_COUNTS,
    summarise,
)


@pytest.mark.parametrize("mechanism", ALL, ids=lambda m: m.name)
def test_every_mechanism_carries_a_source(mechanism) -> None:
    assert mechanism.source
    assert mechanism.source_url.startswith("http")


@pytest.mark.parametrize("mechanism", ALL, ids=lambda m: m.name)
def test_every_distance_is_coded(mechanism) -> None:
    for distance in DISTANCES:
        reach = mechanism.reach(distance)
        assert isinstance(reach.reaches, bool)
        if not reach.reaches:
            assert reach.delay is None, "an unreached distance cannot have a delay"


@pytest.mark.parametrize("mechanism", ALL, ids=lambda m: m.name)
def test_distances_are_nested(mechanism) -> None:
    """A mechanism cannot reach a further distance while failing a nearer one.

    This is a property of what the distances mean — a custodian cannot stop releasing a record on the
    strength of a decision its register does not hold — so a coding that violated it would be a coding
    error rather than a finding.
    """
    reached = [mechanism.reach(d).reaches for d in DISTANCES]
    assert reached == sorted(reached, reverse=True), mechanism.name


def test_every_distance_has_a_stated_meaning() -> None:
    assert set(DISTANCE_MEANING) == set(DISTANCES)


# --------------------------------------------------------------------------------------------------
# The claim
# --------------------------------------------------------------------------------------------------


def test_nothing_reaches_distributed_copies_or_derived_artefacts() -> None:
    """The finding, asserted against the coding rather than against the prose."""
    summary = summarise()
    assert summary.reach_distributed_copies == 0
    assert summary.reach_derived_artefacts == 0
    assert summary.furthest_distance_any_mechanism_reaches == "custodian"


def test_deployed_systems_offer_tiers_and_proposals_do_not() -> None:
    """Independent evidence for the decomposition.

    Three of the four deployed systems offer more than one withdrawal option, because twenty years of
    running one taught them that revocation is not a single thing. Every proposal offers exactly one.
    """
    assert sum(m.tiers > 1 for m in DEPLOYED) == 3
    assert all(m.tiers == 1 for m in PROPOSED)


def test_every_deployed_system_states_the_limit_to_participants() -> None:
    summary = summarise()
    assert summary.deployed_disclosing_the_limit == summary.deployed_total == len(DEPLOYED)


def test_the_nhs_register_is_a_small_share_of_the_delay() -> None:
    """The only mechanism that publishes a full set of timescales, so the only place the question
    'how much of this does a consent ledger address?' has an arithmetic answer."""
    summary = summarise()
    assert summary.nhs_total_delay_days == pytest.approx(21.0)
    assert summary.nhs_register_delay_days == pytest.approx(1.0)
    assert summary.nhs_register_share_of_delay == pytest.approx(1 / 21, rel=1e-6)
    assert summary.nhs_register_share_of_delay < 0.05


def test_the_nhs_figures_match_the_policy_sections_they_cite() -> None:
    """7-day cache refresh plus 13 days to disclose is the 20-day custodian window; the checking
    service's own 24-hour refresh is the register. They sum to the policy's stated 21 days."""
    nhs = next(m for m in DEPLOYED if m.name == "NHS National Data Opt-Out")
    assert nhs.register.delay == pytest.approx(DAY)
    assert nhs.custodian.delay == pytest.approx(20 * DAY)
    assert pytest.approx(nhs.custodian.delay) == (7 + 13) * DAY
    assert nhs.published_total_delay == pytest.approx(21 * DAY)


def test_published_total_delay_is_none_where_a_figure_is_missing() -> None:
    """Three of the four deployed systems publish no timescale at all. Reporting them as instant would
    be inventing a number; reporting them as unknown is the finding."""
    biobank = next(m for m in DEPLOYED if m.name == "UK Biobank")
    assert biobank.published_total_delay is None


def test_review_counts_are_internally_consistent() -> None:
    assert REVIEW_COUNTS["beyond_conceptual_design"] <= REVIEW_COUNTS["any_propagation_mechanism"]
    assert REVIEW_COUNTS["any_propagation_mechanism"] == len(PROPOSED)
    assert REVIEW_COUNTS["measured_propagation_latency"] == 0
    assert all(count <= REVIEW_COUNTS["studies_screened"] for count in REVIEW_COUNTS.values())


def test_the_fifty_studies_without_a_mechanism_are_accounted_for() -> None:
    assert (REVIEW_COUNTS["studies_screened"] - REVIEW_COUNTS["any_propagation_mechanism"]) == 50
    remainder = next(m for m in ALL if "50 of 55" in m.name)
    assert remainder.distances_reached == 1

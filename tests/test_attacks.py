"""The comparison between a hash chain and a signed list, asserted rather than tabulated.

The table in `scripts/02_attacks.py` is the readable form. These are the claims it rests on, each
stated as the property it is evidence for — so that a change to the ledger which quietly weakens one of
them fails here rather than silently changing a number in the README.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.attacks import (
    ATTACKS,
    HISTORY,
    QUESTION,
    TAIL_HISTORY,
    build,
    drop,
    forge,
    reorder,
    replica_disagreement,
    rewrite,
    run_all,
    run_attack,
    withhold,
)


def test_the_honest_history_denies_research_consent() -> None:
    ledger, log, _, _, _ = build()
    assert ledger.effective(*QUESTION) is False
    assert log.effective(*QUESTION) is False
    assert len(ledger.blocks) == len(HISTORY)
    assert len(log.entries) == len(HISTORY)


def test_both_structures_verify_before_any_attack() -> None:
    ledger, log, key, head, root = build()
    known = {"patient-1": key.public_key().public_bytes_raw()}
    assert ledger.verify(anchor=head)[0]
    assert log.verify(known_keys=known, anchor=root)[0]


def test_every_attack_flips_the_answer() -> None:
    """By construction — each attack was chosen for this. Asserted so that an attack which stops working
    is caught, rather than quietly producing a row of 'detected' that proves nothing."""
    for name in ATTACKS:
        assert run_attack(name).answer_flipped, name


# --------------------------------------------------------------------------------------------------
# What a bare signed list cannot see
# --------------------------------------------------------------------------------------------------


def test_a_signed_list_detects_nothing_on_its_own() -> None:
    """Every signature remains valid under every attack, because each attack either re-signs with a key
    of its own, or removes or moves an entry without altering it."""
    for name in ATTACKS:
        assert run_attack(name).log_detects_alone is False, name


def test_knowing_the_patient_key_catches_forgery_but_not_deletion() -> None:
    assert run_attack("forge a new decision").log_detects_with_keys
    assert run_attack("rewrite a past decision").log_detects_with_keys
    assert not run_attack("delete a past decision").log_detects_with_keys
    assert not run_attack("reorder two decisions").log_detects_with_keys
    assert not run_attack("withhold recent history").log_detects_with_keys


# --------------------------------------------------------------------------------------------------
# What the chain adds, and what it does not
# --------------------------------------------------------------------------------------------------


def test_the_chain_catches_deletion_and_reordering_of_an_earlier_decision() -> None:
    """This is the chain's genuine contribution over an unanchored signed list."""
    assert run_attack("delete a past decision").chain_detects_alone
    assert run_attack("reorder two decisions").chain_detects_alone


def test_the_chain_alone_does_not_catch_an_append() -> None:
    """Appending is what a chain is for, so a forged decision appended to it is a valid chain. Only
    knowing whose key should have signed catches this, and that knowledge is not in the chain."""
    assert not run_attack("forge a new decision").chain_detects_alone


def test_the_chain_alone_does_not_catch_tampering_with_the_latest_decision() -> None:
    """The sharp edge. A chain detects a change to an earlier block because the next block no longer
    links to it. There is no next block for the most recent decision — and in a consent ledger the most
    recent decision is the revocation, which is exactly the one worth suppressing.
    """
    assert not run_attack("rewrite a past decision", TAIL_HISTORY).chain_detects_alone
    assert not run_attack("delete a past decision", TAIL_HISTORY).chain_detects_alone
    # With something appended after it, the same attacks are caught — which shows the difference is
    # the position of the entry, not the strength of the hash.
    assert run_attack("rewrite a past decision").chain_detects_alone
    assert run_attack("delete a past decision").chain_detects_alone


def test_truncation_is_invisible_to_both_structures() -> None:
    result = run_attack("withhold recent history")
    assert not result.log_detects_alone
    assert not result.chain_detects_alone
    assert not result.log_detects_with_keys


# --------------------------------------------------------------------------------------------------
# The anchor, which turns out to be the discriminating variable
# --------------------------------------------------------------------------------------------------


def test_an_anchored_signed_list_detects_everything_an_anchored_chain_does() -> None:
    """The result the prediction was about.

    Given one remembered hash — a chain head, or equally a Merkle root over a flat list — both
    structures catch all ten attack/history combinations. The chain is one way to make a single hash
    cover a whole history; it is not the only one, and it is not the cheap part.
    """
    for result in run_all():
        assert result.chain_detects_with_anchor, (result.attack, result.history)
        assert result.log_detects_with_anchor, (result.attack, result.history)


def test_the_anchor_is_what_separates_the_two_regimes() -> None:
    rows = run_all()
    unanchored_chain = sum(1 for r in rows if r.chain_detects_alone)
    unanchored_log = sum(1 for r in rows if r.log_detects_alone)
    anchored_chain = sum(1 for r in rows if r.chain_detects_with_anchor)
    anchored_log = sum(1 for r in rows if r.log_detects_with_anchor)
    assert (unanchored_log, unanchored_chain) == (0, 4)
    assert (anchored_log, anchored_chain) == (len(rows), len(rows))


def test_two_replicas_see_a_withheld_history_by_comparing_heads() -> None:
    """The one place replication earns something a single copy cannot have: a verifier with no anchor of
    its own borrows one from a second observer. A one-line head comparison, not a consensus protocol.
    """
    report = replica_disagreement()
    assert report["both_verify_alone"], "neither replica can tell on its own"
    assert report["heads_differ"], "but they disagree about what the history is"
    assert report["honest_answer"] is False
    assert report["withheld_answer"] is True


# --------------------------------------------------------------------------------------------------
# The attacks themselves do what they say
# --------------------------------------------------------------------------------------------------


def test_rewrite_leaves_the_same_number_of_decisions() -> None:
    ledger, log, _, _, _ = build()
    rewrite(ledger, log)
    assert len(log.entries) == len(HISTORY)
    assert len(ledger.blocks) == len(HISTORY)
    assert all(e.consent.action != "revoke" for e in log.entries if e.consent is not None)


def test_drop_removes_exactly_one_decision() -> None:
    ledger, log, _, _, _ = build()
    drop(ledger, log)
    assert len(log.entries) == len(HISTORY) - 1
    assert sum(len(b.entries) for b in ledger.blocks) == len(HISTORY) - 1


def test_reorder_preserves_every_entry() -> None:
    ledger, log, _, _, _ = build()
    before = sorted(entry.digest for entry in log.entries)
    reorder(ledger, log)
    assert sorted(entry.digest for entry in log.entries) == before
    assert sorted(e.digest for b in ledger.blocks for e in b.entries) == before


def test_forge_appends_one_decision() -> None:
    ledger, log, _, _, _ = build()
    forge(ledger, log)
    assert len(log.entries) == len(HISTORY) + 1
    assert len(ledger.blocks) == len(HISTORY) + 1


def test_withhold_truncates_at_the_revocation() -> None:
    ledger, log, _, _, _ = build()
    withhold(ledger, log)
    assert len(log.entries) == 2
    assert len(ledger.blocks) == 2
    assert all(e.consent.action == "grant" for e in log.entries if e.consent is not None)

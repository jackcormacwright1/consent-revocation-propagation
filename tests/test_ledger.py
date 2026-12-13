"""The ledger's two load-bearing properties, and the one that bites."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.ledger import GENESIS_HASH, Consent, Entry, Ledger, merkle_root, sign


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def decision(action: str, purpose: str = "research", nonce: str = "n") -> Consent:
    return Consent("patient-1", "rec-1", purpose, action, issued_at=0.0, nonce=nonce)  # type: ignore[arg-type]


def test_a_signed_decision_verifies(key: Ed25519PrivateKey) -> None:
    assert sign(decision("grant"), key).verify_signature()


def test_a_tampered_decision_fails_its_signature(key: Ed25519PrivateKey) -> None:
    entry = sign(decision("revoke"), key)
    flipped = replace(entry, consent=replace(entry.consent, action="grant"))
    assert not flipped.verify_signature()


def test_a_decision_whose_digest_does_not_match_its_body_fails(key: Ed25519PrivateKey) -> None:
    """Both halves of the check matter: a valid signature over the wrong digest is still a mismatch,
    and without this the digest stored in the block could drift from the body it claims to commit to."""
    entry = sign(decision("grant"), key)
    assert not replace(entry, digest=GENESIS_HASH).verify_signature()


def test_merkle_root_is_order_dependent() -> None:
    a, b = b"\x01" * 32, b"\x02" * 32
    assert merkle_root([a, b]) != merkle_root([b, a])


def test_merkle_root_promotes_an_odd_node_rather_than_duplicating_it() -> None:
    """Duplicating the odd node is the common implementation and admits a malleability bug: a two-leaf
    tree and a three-leaf tree whose third leaf repeats the second would share a root. Promotion does
    not, so this asserts the two roots differ."""
    a, b = b"\x01" * 32, b"\x02" * 32
    assert merkle_root([a, b, b]) != merkle_root([a, b])


def test_chain_links_and_verifies(key: Ed25519PrivateKey) -> None:
    ledger = Ledger()
    ledger.append([sign(decision("grant", nonce="1"), key)], timestamp=0.0)
    ledger.append([sign(decision("revoke", nonce="2"), key)], timestamp=1.0)
    assert ledger.verify() == (True, "chain intact")
    assert ledger.blocks[1].previous_hash == ledger.blocks[0].hash()


def test_breaking_a_link_is_detected(key: Ed25519PrivateKey) -> None:
    ledger = Ledger()
    ledger.append([sign(decision("grant", nonce="1"), key)], timestamp=0.0)
    ledger.append([sign(decision("revoke", nonce="2"), key)], timestamp=1.0)
    ledger.blocks[1] = replace(ledger.blocks[1], previous_hash=GENESIS_HASH)
    verified, reason = ledger.verify()
    assert not verified
    assert "does not link" in reason


def test_last_write_wins(key: Ed25519PrivateKey) -> None:
    ledger = Ledger()
    ledger.append([sign(decision("grant", nonce="1"), key)], timestamp=0.0)
    assert ledger.effective("patient-1", "rec-1", "research")
    ledger.append([sign(decision("revoke", nonce="2"), key)], timestamp=1.0)
    assert not ledger.effective("patient-1", "rec-1", "research")


def test_purpose_is_not_a_single_flag(key: Ed25519PrivateKey) -> None:
    """Revoking research use must not revoke direct care. A model with one consent flag per patient
    cannot represent this, and it is the ordinary case in health data rather than an edge case."""
    ledger = Ledger()
    ledger.append([sign(decision("grant", "direct-care", "1"), key)], timestamp=0.0)
    ledger.append([sign(decision("grant", "research", "2"), key)], timestamp=1.0)
    ledger.append([sign(decision("revoke", "research", "3"), key)], timestamp=2.0)
    assert ledger.effective("patient-1", "rec-1", "direct-care")
    assert not ledger.effective("patient-1", "rec-1", "research")


# --------------------------------------------------------------------------------------------------
# Redaction: the claim that tamper-evidence and erasure are separable.
# --------------------------------------------------------------------------------------------------


def test_redaction_keeps_the_head_and_the_chain(key: Ed25519PrivateKey) -> None:
    ledger = Ledger()
    grant = decision("grant", nonce="1")
    ledger.append([sign(grant, key)], timestamp=0.0)
    ledger.append([sign(decision("revoke", nonce="2"), key)], timestamp=1.0)
    anchor = ledger.head

    assert ledger.redact(grant.digest())
    assert ledger.head == anchor, "redacting a payload must not change any block hash"
    assert ledger.verify(anchor=anchor) == (True, "chain intact")


def test_redaction_removes_the_contents(key: Ed25519PrivateKey) -> None:
    ledger = Ledger()
    grant = decision("grant", nonce="1")
    ledger.append([sign(grant, key)], timestamp=0.0)
    assert ledger.redact(grant.digest())
    assert ledger.decisions() == []
    assert ledger.blocks[0].entries[0].redacted
    assert ledger.blocks[0].entries[0].consent is None
    assert ledger.blocks[0].entries[0].signature is None


def test_redaction_reports_a_miss(key: Ed25519PrivateKey) -> None:
    """A caller must be able to tell an erasure from a no-op, or an Article 17 response can be a
    confident report that nothing happened."""
    ledger = Ledger()
    grant = decision("grant", nonce="1")
    ledger.append([sign(grant, key)], timestamp=0.0)
    assert ledger.redact(b"\xff" * 32) is False, "no entry matches that digest"
    assert ledger.redact(grant.digest()) is True, "the first erasure removes something"
    assert ledger.redact(grant.digest()) is False, "the second has nothing left to remove"


def test_erasing_a_revocation_reinstates_consent(key: Ed25519PrivateKey) -> None:
    """The finding this repository did not go looking for.

    Erasure is argued about as a conflict between immutability and Article 17. It is also a soundness
    problem: consent is computed from the surviving decisions, so removing a revocation while leaving
    the grant it overrode turns a withdrawal back into a permission — and every integrity check still
    passes, because nothing has been tampered with.
    """
    ledger = Ledger()
    grant = decision("grant", nonce="1")
    revoke = decision("revoke", nonce="2")
    ledger.append([sign(grant, key)], timestamp=0.0)
    ledger.append([sign(revoke, key)], timestamp=1.0)
    anchor = ledger.head

    assert not ledger.effective("patient-1", "rec-1", "research")
    assert ledger.redact(revoke.digest())
    assert ledger.effective("patient-1", "rec-1", "research"), "consent came back"
    assert ledger.verify(anchor=anchor)[0], "and nothing reports a problem"


def test_erasing_the_whole_history_denies_by_default(key: Ed25519PrivateKey) -> None:
    """The contrast that locates the problem: erasing everything is safe, because no surviving decision
    speaks and the default is deny. It is selective erasure that is unsound."""
    ledger = Ledger()
    grant = decision("grant", nonce="1")
    revoke = decision("revoke", nonce="2")
    ledger.append([sign(grant, key)], timestamp=0.0)
    ledger.append([sign(revoke, key)], timestamp=1.0)
    ledger.redact(grant.digest())
    ledger.redact(revoke.digest())
    assert ledger.decisions() == []
    assert not ledger.effective("patient-1", "rec-1", "research")


def test_a_redacted_entry_is_not_reported_as_a_bad_signature() -> None:
    """Conflating erasure with tampering is the confusion the whole repository is about, so the
    distinction is asserted at the level it is implemented."""
    entry = Entry(digest=b"\x07" * 32, consent=None, public_key=None, signature=None)
    assert entry.redacted
    assert entry.verify_signature()


def test_an_unsigned_unredacted_entry_fails() -> None:
    """The mirror of the above: dropping only the signature, keeping the body, must not pass."""
    consent = decision("grant")
    entry = Entry(digest=consent.digest(), consent=consent, public_key=None, signature=None)
    assert not entry.redacted
    assert not entry.verify_signature()


# --------------------------------------------------------------------------------------------------
# The anchor, which is what "tamper-evident" quietly depends on.
# --------------------------------------------------------------------------------------------------


def test_a_truncated_chain_verifies_on_its_own_terms(key: Ed25519PrivateKey) -> None:
    ledger = Ledger()
    ledger.append([sign(decision("grant", nonce="1"), key)], timestamp=0.0)
    ledger.append([sign(decision("revoke", nonce="2"), key)], timestamp=1.0)
    anchor = ledger.head

    ledger.blocks = ledger.blocks[:1]
    assert ledger.verify()[0], "a prefix of a valid chain is a valid chain"
    assert ledger.effective("patient-1", "rec-1", "research"), "and the revocation has vanished"

    verified, reason = ledger.verify(anchor=anchor)
    assert not verified
    assert "anchor" in reason

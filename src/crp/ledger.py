"""A hash-linked, signed consent ledger — and the property that decides the whole question.

The architecture proposed across the blockchain-for-health-records literature puts consent decisions on
a chain and the records themselves off it. The chain's job is to make the consent history
*tamper-evident*: nobody can quietly rewrite who agreed to what.

This module implements that faithfully, and then separates two things the literature routinely conflates:

  **Tamper-evidence** comes from hash-linking. Each block commits to its predecessor's hash, so altering
  any earlier block changes every hash after it, and the change is detectable by anyone holding the
  current head. This is the property everybody actually wants.

  **Payload immutability** — the guarantee that the *contents* of a past event can never be removed — is
  a separate property, and it is the one that collides with the GDPR right to erasure. It is usually
  presented as inseparable from tamper-evidence. It is not.

The separation works because the Merkle root is computed over event *digests*, not event bodies. Remove a
body and keep its digest and the root is unchanged, so the chain still verifies — the history is still
tamper-evident, and the content is gone. `redact()` below does exactly that, and
`tests/test_ledger.py` asserts that a redacted chain still passes `verify()`.

So a ledger can be tamper-evident and erasable at the same time. Which raises the question this
repository exists to answer: if the hard part of revocation was never the ledger, where does it actually
fail?
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field, replace
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

Action = Literal["grant", "revoke"]

GENESIS_HASH = b"\x00" * 32


def _digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _canonical(payload: dict) -> bytes:
    """Deterministic bytes for a dictionary, so the same decision always hashes the same way.

    `sort_keys` fixes the field order and the separators strip insignificant whitespace. Without both,
    two serialisations of an identical decision could differ, every digest would be unstable, and the
    chain would fail to verify for reasons having nothing to do with tampering.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Consent:
    """One consent decision: this patient, this record, this purpose, granted or revoked.

    `purpose` matters more than it looks. Consent in health data is not a boolean — a patient may permit
    direct care and refuse secondary research use, and a revocation names the purpose it withdraws. A
    model that stores a single flag per patient cannot express the thing being revoked.

    `nonce` makes otherwise-identical decisions distinguishable, so that re-granting after a revocation
    is a new event rather than a replay of the old one.
    """

    patient: str
    record_id: str
    purpose: str
    action: Action
    issued_at: float = field(default_factory=time.time)
    nonce: str = ""

    def payload(self) -> bytes:
        return _canonical({
            "patient": self.patient,
            "record_id": self.record_id,
            "purpose": self.purpose,
            "action": self.action,
            "issued_at": self.issued_at,
            "nonce": self.nonce,
        })

    def digest(self) -> bytes:
        return _digest(self.payload())


@dataclass(frozen=True)
class Entry:
    """A consent decision plus the patient's signature over it, as stored in a block.

    `consent` is `None` for a redacted entry: the digest survives so the chain still verifies, and the
    decision's contents are gone. That is the whole trick, and it is why `digest` is stored separately
    rather than recomputed from the payload on demand.
    """

    digest: bytes
    consent: Consent | None
    public_key: bytes | None
    signature: bytes | None

    @property
    def redacted(self) -> bool:
        return self.consent is None

    def verify_signature(self) -> bool:
        """Was this decision really signed by the key it claims, over the bytes it claims?

        A redacted entry returns True: there is nothing left to check, and reporting it as a signature
        failure would conflate erasure with tampering, which is precisely the confusion this repository
        is about.
        """
        if self.redacted:
            return True
        if self.public_key is None or self.signature is None:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(self.public_key).verify(
                self.signature, self.consent.payload())
        except (InvalidSignature, ValueError):
            return False
        return self.consent.digest() == self.digest


def sign(consent: Consent, key: Ed25519PrivateKey) -> Entry:
    """Patient signs a consent decision. Ed25519: 32-byte keys, 64-byte signatures, no parameters."""
    public = key.public_key().public_bytes_raw()
    return Entry(digest=consent.digest(), consent=consent,
                 public_key=public, signature=key.sign(consent.payload()))


def merkle_root(digests: list[bytes]) -> bytes:
    """Root of a binary hash tree over the entry digests.

    Computed over digests rather than bodies, which is what makes redaction possible: removing a body
    leaves its digest, the tree is unchanged, and the root still matches.

    An odd node at any level is promoted unchanged rather than duplicated. Duplicating it is the more
    common implementation and it admits a known malleability bug, where two different entry lists can
    produce the same root.
    """
    if not digests:
        return GENESIS_HASH
    level = list(digests)
    while len(level) > 1:
        nxt = []
        for index in range(0, len(level) - 1, 2):
            nxt.append(_digest(level[index] + level[index + 1]))
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


@dataclass(frozen=True)
class Block:
    index: int
    previous_hash: bytes
    entries: tuple[Entry, ...]
    timestamp: float

    @property
    def merkle_root(self) -> bytes:
        return merkle_root([entry.digest for entry in self.entries])

    def hash(self) -> bytes:
        """The block's identity: its position, its parent, and a commitment to its contents.

        Note what is *not* hashed — the entry bodies. Only the Merkle root is, and the root is built
        from digests. A block's hash therefore survives the redaction of any entry inside it.
        """
        return _digest(_canonical({
            "index": self.index,
            "previous_hash": self.previous_hash.hex(),
            "merkle_root": self.merkle_root.hex(),
            "timestamp": self.timestamp,
        }))


class Ledger:
    """An append-only, hash-linked chain of consent decisions.

    No consensus, no network, no proof of work. Those are what a blockchain adds when mutually
    distrusting parties must agree on an ordering without a coordinator. A health system has a
    coordinator — the trust problem is whether the custodian can rewrite history unnoticed, and
    hash-linking answers that on its own. Leaving consensus out makes the comparison in this repository
    honest rather than rigged: everything below is what the chain genuinely contributes.
    """

    def __init__(self) -> None:
        self.blocks: list[Block] = []

    @property
    def head(self) -> bytes:
        return self.blocks[-1].hash() if self.blocks else GENESIS_HASH

    def append(self, entries: list[Entry], timestamp: float | None = None) -> Block:
        block = Block(index=len(self.blocks), previous_hash=self.head,
                      entries=tuple(entries),
                      timestamp=time.time() if timestamp is None else timestamp)
        self.blocks.append(block)
        return block

    def verify(self, anchor: bytes | None = None) -> tuple[bool, str]:
        """Walk the chain and check every link and every surviving signature.

        Returns a reason as well as a verdict, because "the chain is broken" is not actionable and
        "block 4's previous_hash does not match block 3" is.

        `anchor` is a head hash the verifier remembers from some earlier, independent observation. It is
        optional and it is the whole difference between two quite different guarantees. Without it, this
        checks only that the chain presented is *internally* consistent — which a chain with its last
        blocks removed also is. With it, the chain presented must be the same chain the verifier saw
        before. Every claim that a hash chain detects tampering is really a claim about an anchor, and
        the anchor has to come from somewhere outside the chain.
        """
        expected = GENESIS_HASH
        for block in self.blocks:
            if block.previous_hash != expected:
                return False, f"block {block.index} does not link to its predecessor"
            for position, entry in enumerate(block.entries):
                if not entry.verify_signature():
                    return False, f"block {block.index} entry {position} has an invalid signature"
            expected = block.hash()
        if anchor is not None and expected != anchor:
            return False, "head does not match the anchor"
        return True, "chain intact"

    def redact(self, digest: bytes) -> bool:
        """Erase one decision's contents, keeping the chain verifiable.

        This is the operation the literature treats as impossible. It is not impossible; it is simply
        not what "immutable" is usually taken to mean. The entry's digest stays, so the Merkle root and
        every block hash after it are unchanged and the history remains tamper-evident. What leaves is
        the decision itself: who, which record, which purpose.

        Returns False if no entry matches, so a caller cannot mistake a no-op for an erasure.

        What this does *not* do is reach any copy of the data outside the ledger. That is the subject of
        `store.py` and `consumer.py`, and it is where revocation actually fails.
        """
        for position, block in enumerate(self.blocks):
            for index, entry in enumerate(block.entries):
                if entry.digest == digest and not entry.redacted:
                    redacted = Entry(digest=entry.digest, consent=None,
                                     public_key=None, signature=None)
                    entries = list(block.entries)
                    entries[index] = redacted
                    self.blocks[position] = replace(block, entries=tuple(entries))
                    return True
        return False

    def decisions(self) -> list[Consent]:
        """Every surviving decision, oldest first. Redacted entries are absent, not blank."""
        return [entry.consent for block in self.blocks for entry in block.entries
                if entry.consent is not None]

    def effective(self, patient: str, record_id: str, purpose: str) -> bool:
        """Is consent currently in force, by the last surviving decision that speaks to this triple?

        Last-write-wins over the chain order. The qualifier *surviving* carries the sting: once a
        decision has been redacted it no longer speaks, so erasing a grant and erasing a revocation have
        opposite effects on the answer. An erasure policy that does not distinguish them can silently
        reinstate consent the patient withdrew.
        """
        state = False
        for consent in self.decisions():
            if (consent.patient, consent.record_id, consent.purpose) == (patient, record_id, purpose):
                state = consent.action == "grant"
        return state

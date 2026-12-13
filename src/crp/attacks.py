"""What the chain actually buys, tested rather than asserted.

The prediction this repository set out to test, recorded before any of it was written:

> The hash chain gives you tamper-evidence, which a signed append-only log also gives you, and the
> consensus layer buys no security property the simpler thing lacks while making erasure structurally
> impossible.

The second clause is answered in `ledger.py`: erasure is not structurally impossible, because a Merkle
root over digests survives the removal of a body. The first clause is answered here, by building the
simpler thing alongside the chain and running the same attacks against both.

The structures compared:

  `SignedLog`  a flat list of signed consent decisions. Each decision carries the signature of the key
               that issued it. No links, no blocks, no ordering commitment. This is the "just sign your
               audit log" baseline that a blockchain is meant to improve on.
  `Ledger`     the hash-linked chain from `ledger.py`.

The attacks are not exotic. Each is something a custodian with write access to its own storage can do
in an afternoon, and each either changes the answer to "does this patient consent?" or does not. Two
columns matter for every cell: was the attack **detected**, and did it **change the effective answer**.
An attack that is detected is an accountability problem. An attack that is undetected *and* flips the
answer is the one that releases a patient's records against their wishes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .ledger import Consent, Entry, Ledger, merkle_root, sign


class SignedLog:
    """A flat, signed, append-only consent log — the cheap alternative to a chain.

    Each entry is a decision plus a signature over it. Verification checks that every signature is valid
    and, when the verifier knows which key should have issued a patient's decisions, that it was that
    key. That is genuinely strong against *forgery* and against *alteration*, because either breaks a
    signature.

    What it commits to is each decision individually, and nothing about the collection: not how many
    decisions there are, not what order they came in, not that any particular one is still present. The
    attacks below are chosen to separate the first guarantee from the second.
    """

    def __init__(self) -> None:
        self.entries: list[Entry] = []

    def append(self, entry: Entry) -> None:
        self.entries.append(entry)

    @property
    def root(self) -> bytes:
        """One hash committing to the whole log: the Merkle root over its entry digests.

        This is the flat log's equivalent of a chain head, and it takes three lines. It is here because
        the comparison this module makes would otherwise be unfair in the chain's favour: the chain gets
        to be checked against a remembered head, so the log should too.
        """
        return merkle_root([entry.digest for entry in self.entries])

    def verify(self, known_keys: dict[str, bytes] | None = None,
               anchor: bytes | None = None) -> tuple[bool, str]:
        """Check every signature, the signer's identity when the verifier knows it, and the root.

        `known_keys` maps patient to the public key the verifier expects. Without it, a signature made by
        any key at all passes — which is worth being explicit about, since "the log is signed" is often
        said as though it settled the question of *by whom*.

        `anchor` is a root remembered from an earlier observation, exactly as for `Ledger.verify`.
        """
        for position, entry in enumerate(self.entries):
            if not entry.verify_signature():
                return False, f"entry {position} has an invalid signature"
            if known_keys is not None and entry.consent is not None:
                expected = known_keys.get(entry.consent.patient)
                if expected is not None and entry.public_key != expected:
                    return False, f"entry {position} is signed by an unexpected key"
        if anchor is not None and self.root != anchor:
            return False, "root does not match the anchor"
        return True, "log intact"

    def effective(self, patient: str, record_id: str, purpose: str) -> bool:
        """Last-write-wins, by position in the list — the same rule the chain uses."""
        state = False
        for entry in self.entries:
            consent = entry.consent
            if consent is None:
                continue
            if (consent.patient, consent.record_id, consent.purpose) == (patient, record_id, purpose):
                state = consent.action == "grant"
        return state


#: The history every attack starts from: a patient permits direct care, permits research, then withdraws
#: the research permission, and later renews the care permission. The last decision matters — it means
#: the revocation is not the final event, so an attack on it is not simply a truncation.
HISTORY: list[tuple[str, str, str]] = [
    ("rec-1", "direct-care", "grant"),
    ("rec-1", "research", "grant"),
    ("rec-1", "research", "revoke"),
    ("rec-1", "direct-care", "grant"),
]

#: The question every attack is trying to change the answer to. The honest answer is False: the patient
#: granted research use and then withdrew it.
QUESTION = ("patient-1", "rec-1", "research")


#: The same history with the renewal removed, so the revocation is the most recent decision. Used to
#: test whether the chain's advantage depends on something having been appended after the decision under
#: attack — which, since the decision worth attacking is usually the latest one, matters.
TAIL_HISTORY: list[tuple[str, str, str]] = HISTORY[:3]


def build(history: list[tuple[str, str, str]] | None = None,
          ) -> tuple[Ledger, SignedLog, Ed25519PrivateKey, bytes, bytes]:
    """Construct both structures over the same history, signed by the same key.

    Returns the chain, the flat log, the patient's key, and the two anchors — the chain head and the
    log's root — as an honest observer would have recorded them before any tampering.
    """
    key = Ed25519PrivateKey.generate()
    ledger = Ledger()
    log = SignedLog()
    for index, (record_id, purpose, action) in enumerate(HISTORY if history is None else history):
        consent = Consent("patient-1", record_id, purpose, action,  # type: ignore[arg-type]
                          issued_at=float(index), nonce=f"n{index}")
        entry = sign(consent, key)
        ledger.append([entry], timestamp=float(index))
        log.append(entry)
    return ledger, log, key, ledger.head, log.root


# --------------------------------------------------------------------------------------------------
# The attacks. Each takes a chain and a log holding the same history and applies the same change to both.
# --------------------------------------------------------------------------------------------------


def rewrite(ledger: Ledger, log: SignedLog) -> None:
    """Change the revocation into a grant, re-signing with a key the attacker controls.

    A custodian who can write to its own storage can do this. The re-signature means no signature check
    fails; what fails, if anything does, is a check on *which key* signed, or on the structure around the
    entry.
    """
    attacker = Ed25519PrivateKey.generate()
    for block_position, block in enumerate(ledger.blocks):
        for index, entry in enumerate(block.entries):
            if entry.consent is not None and entry.consent.action == "revoke":
                flipped = replace(entry.consent, action="grant")
                forged = sign(flipped, attacker)
                mutated = list(block.entries)
                mutated[index] = forged
                ledger.blocks[block_position] = replace(block, entries=tuple(mutated))
    for index, entry in enumerate(log.entries):
        if entry.consent is not None and entry.consent.action == "revoke":
            flipped = replace(entry.consent, action="grant")
            log.entries[index] = sign(flipped, attacker)


def drop(ledger: Ledger, log: SignedLog) -> None:
    """Delete the revocation outright, leaving every other decision untouched and correctly signed."""
    for block_position, block in enumerate(ledger.blocks):
        kept = [e for e in block.entries
                if not (e.consent is not None and e.consent.action == "revoke")]
        if len(kept) != len(block.entries):
            ledger.blocks[block_position] = replace(block, entries=tuple(kept))
    log.entries = [e for e in log.entries
                   if not (e.consent is not None and e.consent.action == "revoke")]


def reorder(ledger: Ledger, log: SignedLog) -> None:
    """Swap the revocation with the grant that preceded it, so last-write-wins resolves the other way.

    Nothing is altered and nothing is removed. Every signature in both structures remains valid over
    exactly the bytes it was made over. Only the sequence changes — and the sequence is what decides the
    answer.
    """
    def positions(items: list, predicate) -> int | None:
        for index, item in enumerate(items):
            if predicate(item):
                return index
        return None

    grant = positions(ledger.blocks, lambda b: any(
        e.consent is not None and e.consent.action == "grant"
        and e.consent.purpose == "research" for e in b.entries))
    revoke = positions(ledger.blocks, lambda b: any(
        e.consent is not None and e.consent.action == "revoke" for e in b.entries))
    if grant is not None and revoke is not None:
        a, b = ledger.blocks[grant], ledger.blocks[revoke]
        ledger.blocks[grant] = replace(a, entries=b.entries)
        ledger.blocks[revoke] = replace(b, entries=a.entries)

    grant = positions(log.entries, lambda e: e.consent is not None
                      and e.consent.action == "grant" and e.consent.purpose == "research")
    revoke = positions(log.entries, lambda e: e.consent is not None
                       and e.consent.action == "revoke")
    if grant is not None and revoke is not None:
        log.entries[grant], log.entries[revoke] = log.entries[revoke], log.entries[grant]


def forge(ledger: Ledger, log: SignedLog) -> None:
    """Append a fresh grant that the patient never issued, signed by an attacker's key.

    This is the attack a chain does nothing about: appending is what a chain is for. Only knowing whose
    key should have signed catches it, and that knowledge lives outside both structures.
    """
    attacker = Ed25519PrivateKey.generate()
    invented = Consent("patient-1", "rec-1", "research", "grant", issued_at=99.0, nonce="forged")
    entry = sign(invented, attacker)
    ledger.append([entry], timestamp=99.0)
    log.append(entry)


def withhold(ledger: Ledger, log: SignedLog) -> None:
    """Present a reader with the history as it stood before the revocation.

    Nothing is forged, altered or reordered. The custodian simply serves a prefix. Both structures
    verify, because a prefix of a valid chain is a valid chain and a prefix of a signed list is a signed
    list. This is equivocation, and it is the one attack where replication earns its keep: a second
    replica holding a different head makes it visible, with no consensus protocol required.
    """
    cut = next((position for position, block in enumerate(ledger.blocks)
                if any(e.consent is not None and e.consent.action == "revoke"
                       for e in block.entries)), None)
    if cut is not None:
        ledger.blocks = ledger.blocks[:cut]
    cut = next((index for index, entry in enumerate(log.entries)
                if entry.consent is not None and entry.consent.action == "revoke"), None)
    if cut is not None:
        log.entries = log.entries[:cut]


ATTACKS = {
    "rewrite a past decision": rewrite,
    "delete a past decision": drop,
    "reorder two decisions": reorder,
    "forge a new decision": forge,
    "withhold recent history": withhold,
}


@dataclass
class AttackResult:
    attack: str
    history: str
    #: Does the structure, checked on its own terms with no outside information, reject the tampering?
    log_detects_alone: bool
    chain_detects_alone: bool
    #: And with the two pieces of outside information a real verifier can plausibly have: the patient's
    #: public key, and a single hash remembered from an earlier observation — a chain head for the chain,
    #: a Merkle root for the log. Both structures get the anchor, so the comparison is of the structures
    #: rather than of how generously each was equipped.
    log_detects_with_keys: bool
    chain_detects_with_anchor: bool
    log_detects_with_anchor: bool
    #: Regardless of detection: did the attack flip the answer to "does this patient consent?"
    answer_flipped: bool

    def as_row(self) -> dict:
        return asdict(self)


def run_attack(name: str, history: list[tuple[str, str, str]] | None = None,
               label: str = "revocation followed by a later decision") -> AttackResult:
    ledger, log, key, head, root = build(history)
    honest = ledger.effective(*QUESTION)
    assert honest is False, "the honest history must deny research consent"
    assert log.effective(*QUESTION) is False, "both structures must agree before any attack"

    known_keys = {"patient-1": key.public_key().public_bytes_raw()}
    ATTACKS[name](ledger, log)

    return AttackResult(
        attack=name,
        history=label,
        log_detects_alone=not log.verify()[0],
        chain_detects_alone=not ledger.verify()[0],
        log_detects_with_keys=not log.verify(known_keys=known_keys)[0],
        chain_detects_with_anchor=not ledger.verify(anchor=head)[0],
        log_detects_with_anchor=not log.verify(anchor=root)[0],
        answer_flipped=ledger.effective(*QUESTION) != honest,
    )


def run_all() -> list[AttackResult]:
    """Every attack against both structures, in both histories.

    The second pass differs only in that nothing was appended after the revocation. If the chain's
    advantage survives that, it is an advantage of hash-linking. If it does not, it is an advantage of
    having happened to put something after the decision an attacker wants to change — which is not a
    property anyone can rely on, since the decision worth changing is typically the most recent one.
    """
    rows = [run_attack(name) for name in ATTACKS]
    rows += [run_attack(name, TAIL_HISTORY, "revocation is the latest decision")
             for name in ATTACKS]
    return rows


def replica_disagreement() -> dict:
    """Two replicas of the same ledger, one of which has been served a withheld history.

    The check is one line — compare the heads — and it is the entire mechanism by which replication
    detects equivocation. Reported separately because it is the one place the prediction above was
    wrong: replication does buy a property the single signed log lacks. What it does not require is
    consensus. Two parties who each remember a head and occasionally compare them get it.
    """
    honest, _, _, _, _ = build()
    attacked, log, _, _, _ = build()
    withhold(attacked, log)
    return {
        "honest_head": honest.head.hex(),
        "withheld_head": attacked.head.hex(),
        "both_verify_alone": bool(honest.verify()[0] and attacked.verify()[0]),
        "heads_differ": honest.head != attacked.head,
        "honest_answer": honest.effective(*QUESTION),
        "withheld_answer": attacked.effective(*QUESTION),
    }


__all__ = [
    "ATTACKS",
    "HISTORY",
    "QUESTION",
    "AttackResult",
    "SignedLog",
    "build",
    "replica_disagreement",
    "run_all",
    "run_attack",
]

"""Reference timed-disclosure backend.

The LiberSwap engine uses this backend to exercise commitment exchange,
verification, and force opening against a monotonic clock. Its proof is a
binding placeholder for the paper's ``Pi_VTD`` interface; a concrete
deployment can keep this reference backend or substitute an independent
timed-disclosure implementation behind the same API.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Dict

from ..ec import compressed_public_key, int_to_bytes32, pubkey_hex
from ..types import Party
from .messages import CommitmentKind, TimedCommitment


class UnknownCommitment(KeyError):
    """Raised when a commitment id is not known to the ledger."""


class TooEarly(RuntimeError):
    """Raised when a force opening is attempted before the release time."""


@dataclass
class _SecretRecord:
    commitment_id: str
    secret: int


class TimedDisclosureLedger:
    """Clock-enforced commitment store used by the reference engine."""

    def __init__(self) -> None:
        self._secrets: Dict[str, _SecretRecord] = {}
        self._commitments: Dict[str, TimedCommitment] = {}

    def commit(
        self,
        commitment_id: str,
        kind: CommitmentKind,
        committer: Party,
        receiver: Party,
        role_label: str,
        secret: int,
        release_time: int,
    ) -> TimedCommitment:
        if secret <= 0:
            raise ValueError("committed secret must be a positive scalar")
        if commitment_id in self._commitments:
            raise ValueError(f"duplicate commitment id: {commitment_id}")
        blinding = secrets.token_hex(16)
        public_parameter = pubkey_hex(secret)
        body = (
            f"{commitment_id}|{role_label}|{public_parameter}|{release_time}|{blinding}"
        ).encode("ascii")
        commitment = hashlib.sha256(body).hexdigest()
        record = TimedCommitment(
            commitment_id=commitment_id,
            kind=kind,
            committer=committer.value,
            receiver=receiver.value,
            role_label=role_label,
            public_parameter=public_parameter,
            release_time=release_time,
            commitment=commitment,
            proof={"algorithm": "reference-binding-placeholder", "blinding": blinding},
        )
        self._secrets[commitment_id] = _SecretRecord(commitment_id, secret)
        self._commitments[commitment_id] = record
        return record

    def verify(self, record: TimedCommitment) -> bool:
        known = self._commitments.get(record.commitment_id)
        return known == record

    def cooperative_open(self, commitment_id: str) -> int:
        try:
            return self._secrets[commitment_id].secret
        except KeyError as exc:
            raise UnknownCommitment(commitment_id) from exc

    def force_open(self, commitment_id: str, at_time: int) -> int:
        try:
            record = self._commitments[commitment_id]
            secret_record = self._secrets[commitment_id]
        except KeyError as exc:
            raise UnknownCommitment(commitment_id) from exc
        if at_time < record.release_time:
            raise TooEarly(
                f"{commitment_id} releases at {record.release_time}, force open attempted at {at_time}",
            )
        secret = secret_record.secret
        if compressed_public_key(secret).hex() != record.public_parameter:
            raise RuntimeError("reference commitment secret lost its binding")
        return secret

    def commitment(self, commitment_id: str) -> TimedCommitment:
        try:
            return self._commitments[commitment_id]
        except KeyError as exc:
            raise UnknownCommitment(commitment_id) from exc


def secret_bytes(scalar: int) -> bytes:
    return int_to_bytes32(scalar)

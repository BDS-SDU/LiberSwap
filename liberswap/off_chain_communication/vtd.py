"""VTD round messages for LiberSwap timed commitments."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Dict, Optional

from ..vtd.messages import CommitmentKind, TimedCommitment
from .messages import LiberSwapOffChainMessage, encode_payload_object
from .transport import LIBERSWAP_VTD_CLASS


class VTDMessageType(IntEnum):
    INIT_VTD = 1
    VTD_READY = 2
    VTD_COMMIT = 3
    VTD_VERIFY = 4
    DISCLOSURE = 5
    CANCELLATION = 6


@dataclass(frozen=True)
class VTDInitPayload:
    """Configuration for one VTD session."""

    session_id: str
    lambda_param: int = 256
    time_parameter: int = 1000
    participant_count: int = 2
    threshold: int = 2

    def __post_init__(self) -> None:
        if not self.session_id:
            raise ValueError("session_id is required")
        if min(self.lambda_param, self.time_parameter) <= 0:
            raise ValueError("security parameters must be positive")
        if self.threshold <= 0 or self.threshold > self.participant_count:
            raise ValueError("threshold must be between 1 and participant_count")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "VTDInitPayload":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class VTDStatusPayload:
    """Ready/cancellation acknowledgement for a session."""

    session_id: str
    status: str
    reason: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.session_id or not self.status:
            raise ValueError("session_id and status are required")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "VTDStatusPayload":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class VTDCommitPayload:
    """Flat wire form of one public ``TimedCommitment`` record."""

    session_id: str
    commitment_id: str
    kind: str
    committer: str
    receiver: str
    role_label: str
    public_parameter: str
    release_time: int
    commitment: str
    proof: Dict[str, str]

    def __post_init__(self) -> None:
        if not self.session_id or not self.commitment_id:
            raise ValueError("session_id and commitment_id are required")
        if not self.committer or not self.receiver or not self.role_label:
            raise ValueError("committer, receiver and role_label are required")
        if not self.public_parameter or not self.commitment:
            raise ValueError("commitment binding fields are required")
        try:
            CommitmentKind(self.kind)
        except ValueError as exc:
            raise ValueError(f"unknown commitment kind: {self.kind}") from exc

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "VTDCommitPayload":
        return cls(**json.loads(value))

    def to_record(self) -> TimedCommitment:
        return TimedCommitment(
            commitment_id=self.commitment_id,
            kind=CommitmentKind(self.kind),
            committer=self.committer,
            receiver=self.receiver,
            role_label=self.role_label,
            public_parameter=self.public_parameter,
            release_time=self.release_time,
            commitment=self.commitment,
            proof=self.proof,
        )

    @classmethod
    def from_record(
        cls,
        session_id: str,
        record: TimedCommitment,
    ) -> "VTDCommitPayload":
        return cls(
            session_id=session_id,
            commitment_id=record.commitment_id,
            kind=record.kind.value,
            committer=record.committer,
            receiver=record.receiver,
            role_label=record.role_label,
            public_parameter=record.public_parameter,
            release_time=record.release_time,
            commitment=record.commitment,
            proof=record.proof,
        )


@dataclass(frozen=True)
class VTDVerificationPayload:
    """Result of verifying a received VTD commitment."""

    session_id: str
    commitment_id: str
    verified: bool
    error: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.session_id or not self.commitment_id:
            raise ValueError("session_id and commitment_id are required")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "VTDVerificationPayload":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class VTDDisclosurePayload:
    """Disclosed secret for one released commitment."""

    session_id: str
    commitment_id: str
    secret: str
    released_at: int = field(default_factory=lambda: int(time.time()))

    def __post_init__(self) -> None:
        if not self.session_id or not self.commitment_id:
            raise ValueError("session_id and commitment_id are required")
        if not self.secret:
            raise ValueError("secret is required")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "VTDDisclosurePayload":
        return cls(**json.loads(value))


class VTDMessageBuilder:
    """Factory helpers for LiberSwap VTD traffic on class ``0x5654``."""

    @staticmethod
    def _message(
        msg_type: VTDMessageType,
        payload: Any,
        sender: str,
        receiver: str,
        msg_id: Optional[str],
    ) -> LiberSwapOffChainMessage:
        return LiberSwapOffChainMessage(
            msg_type=int(msg_type),
            msg_id=msg_id,
            sender=sender,
            receiver=receiver,
            payload=encode_payload_object(payload),
            msg_class=LIBERSWAP_VTD_CLASS,
        )

    @staticmethod
    def init_vtd(
        session_id: str,
        sender: str,
        receiver: str,
        lambda_param: int = 256,
        time_parameter: int = 1000,
        participant_count: int = 2,
        threshold: int = 2,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        payload = VTDInitPayload(
            session_id=session_id,
            lambda_param=lambda_param,
            time_parameter=time_parameter,
            participant_count=participant_count,
            threshold=threshold,
        )
        return VTDMessageBuilder._message(
            VTDMessageType.INIT_VTD,
            payload,
            sender,
            receiver,
            msg_id or f"{session_id}:vtd:init:{int(time.time())}",
        )

    @staticmethod
    def ready(
        session_id: str,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        payload = VTDStatusPayload(session_id=session_id, status="ready")
        return VTDMessageBuilder._message(
            VTDMessageType.VTD_READY,
            payload,
            sender,
            receiver,
            msg_id or f"{session_id}:vtd:ready:{int(time.time())}",
        )

    @staticmethod
    def commit(
        record: TimedCommitment,
        sender: str,
        receiver: str,
        session_id: Optional[str] = None,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        if sender != record.committer:
            raise ValueError("VTD commitment must be sent by its committer")
        if receiver != record.receiver:
            raise ValueError("VTD commitment must be addressed to its receiver")
        resolved_session = session_id or record.commitment_id.split(":", 1)[0]
        payload = VTDCommitPayload.from_record(resolved_session, record)
        return VTDMessageBuilder._message(
            VTDMessageType.VTD_COMMIT,
            payload,
            sender,
            receiver,
            msg_id or f"{resolved_session}:vtd:commit:{int(time.time())}",
        )

    @staticmethod
    def verify(
        session_id: str,
        commitment_id: str,
        sender: str,
        receiver: str,
        verified: bool,
        error: Optional[str] = None,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        payload = VTDVerificationPayload(
            session_id=session_id,
            commitment_id=commitment_id,
            verified=verified,
            error=error,
        )
        return VTDMessageBuilder._message(
            VTDMessageType.VTD_VERIFY,
            payload,
            sender,
            receiver,
            msg_id or f"{session_id}:vtd:verify:{int(time.time())}",
        )

    @staticmethod
    def disclosure(
        payload: VTDDisclosurePayload,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return VTDMessageBuilder._message(
            VTDMessageType.DISCLOSURE,
            payload,
            sender,
            receiver,
            msg_id or f"{payload.session_id}:vtd:disclosure:{int(time.time())}",
        )

    @staticmethod
    def cancel(
        session_id: str,
        sender: str,
        receiver: str,
        reason: str = "cancelled",
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        payload = VTDStatusPayload(
            session_id=session_id,
            status="cancelled",
            reason=reason,
        )
        return VTDMessageBuilder._message(
            VTDMessageType.CANCELLATION,
            payload,
            sender,
            receiver,
            msg_id or f"{session_id}:vtd:cancel:{int(time.time())}",
        )


def decode_vtd_payload(message: LiberSwapOffChainMessage) -> Any:
    """Decode one VTD payload and reject messages on other classes."""

    if int(message.msg_class) != LIBERSWAP_VTD_CLASS:
        raise ValueError("message is not a LiberSwap VTD-class message")
    try:
        msg_type = VTDMessageType(int(message.msg_type))
    except (TypeError, ValueError) as exc:
        raise ValueError("unknown LiberSwap VTD message type") from exc
    try:
        if msg_type is VTDMessageType.INIT_VTD:
            return VTDInitPayload.from_json(message.payload)
        if msg_type in (VTDMessageType.VTD_READY, VTDMessageType.CANCELLATION):
            return VTDStatusPayload.from_json(message.payload)
        if msg_type is VTDMessageType.VTD_COMMIT:
            return VTDCommitPayload.from_json(message.payload)
        if msg_type is VTDMessageType.VTD_VERIFY:
            return VTDVerificationPayload.from_json(message.payload)
        if msg_type is VTDMessageType.DISCLOSURE:
            return VTDDisclosurePayload.from_json(message.payload)
        return json.loads(message.payload)
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid LiberSwap VTD payload") from exc

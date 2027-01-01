"""Pre-sign messages for LiberSwap's two-party adaptor setup."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Dict, Optional

from .messages import LiberSwapOffChainMessage, encode_payload_object
from .transport import LIBERSWAP_PRESIGN_CLASS


class PreSignMessageType(IntEnum):
    INIT_PRESIGN = 1
    PRESIGN_READY = 2
    PRESIGNED_TRANSACTION = 3
    SIGNATURE = 4
    SIGNATURE_ACK = 5
    CANCELLATION = 6


@dataclass(frozen=True)
class InitPresignRequest:
    """Open one pre-sign session for a swap."""

    swap_id: str
    party_one_id: str
    party_two_id: str
    coin_pair: str
    chain0: str = "B0"
    chain1: str = "B1"

    def __post_init__(self) -> None:
        if not self.swap_id or not self.coin_pair:
            raise ValueError("swap_id and coin_pair are required")
        if not self.party_one_id or not self.party_two_id:
            raise ValueError("both party ids are required")
        if not self.chain0 or not self.chain1 or self.chain0 == self.chain1:
            raise ValueError("chain0 and chain1 must be present and different")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "InitPresignRequest":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class PresignedTransactionPayload:
    """Unsigned transaction plus the key-share/pre-signature material."""

    swap_id: str
    chain: str
    tx_kind: str
    transaction_object: Dict[str, Any]
    key_share_payload: Dict[str, Any]
    pre_signature_payload: Dict[str, Any]
    signature_scheme: str = "Schnorr"
    timestamp: int = field(default_factory=lambda: int(time.time()))

    def __post_init__(self) -> None:
        if not self.swap_id or not self.chain or not self.tx_kind:
            raise ValueError("swap_id, chain and tx_kind are required")
        if not isinstance(self.transaction_object, dict) or not self.transaction_object:
            raise ValueError("transaction_object is required")
        if not isinstance(self.key_share_payload, dict):
            raise ValueError("key_share_payload must be a JSON object")
        if not isinstance(self.pre_signature_payload, dict):
            raise ValueError("pre_signature_payload must be a JSON object")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "PresignedTransactionPayload":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class SignaturePayload:
    """Final signature material sent after adaptation/decryption."""

    swap_id: str
    chain: str
    tx_kind: str
    signature_payload: Dict[str, Any]
    signature_type: str = "final"
    recovery_id: Optional[int] = None

    def __post_init__(self) -> None:
        if not self.swap_id or not self.chain or not self.tx_kind:
            raise ValueError("swap_id, chain and tx_kind are required")
        if not isinstance(self.signature_payload, dict) or not self.signature_payload:
            raise ValueError("signature_payload is required")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "SignaturePayload":
        return cls(**json.loads(value))


class PreSignMessageBuilder:
    """Factory helpers for pre-sign traffic on class ``0x4F43``."""

    @staticmethod
    def _message(
        msg_type: PreSignMessageType,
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
            msg_class=LIBERSWAP_PRESIGN_CLASS,
        )

    @staticmethod
    def init_presign(
        request: InitPresignRequest,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return PreSignMessageBuilder._message(
            PreSignMessageType.INIT_PRESIGN,
            request,
            sender,
            receiver,
            msg_id or f"{request.swap_id}:presign:init:{int(time.time())}",
        )

    @staticmethod
    def ready(
        swap_id: str,
        sender: str,
        receiver: str,
        status: str = "ready",
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        payload = {"swap_id": swap_id, "status": status}
        return PreSignMessageBuilder._message(
            PreSignMessageType.PRESIGN_READY,
            payload,
            sender,
            receiver,
            msg_id or f"{swap_id}:presign:ready:{int(time.time())}",
        )

    @staticmethod
    def presigned_transaction(
        payload: PresignedTransactionPayload,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return PreSignMessageBuilder._message(
            PreSignMessageType.PRESIGNED_TRANSACTION,
            payload,
            sender,
            receiver,
            msg_id or f"{payload.swap_id}:presign:tx:{int(time.time())}",
        )

    @staticmethod
    def signature(
        payload: SignaturePayload,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return PreSignMessageBuilder._message(
            PreSignMessageType.SIGNATURE,
            payload,
            sender,
            receiver,
            msg_id or f"{payload.swap_id}:presign:signature:{int(time.time())}",
        )

    @staticmethod
    def signature_ack(
        swap_id: str,
        original_msg_id: str,
        sender: str,
        receiver: str,
        status: str = "accepted",
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        payload = {
            "swap_id": swap_id,
            "original_msg_id": original_msg_id,
            "status": status,
        }
        return PreSignMessageBuilder._message(
            PreSignMessageType.SIGNATURE_ACK,
            payload,
            sender,
            receiver,
            msg_id or f"{swap_id}:presign:ack:{int(time.time())}",
        )

    @staticmethod
    def cancel(
        swap_id: str,
        sender: str,
        receiver: str,
        reason: str = "cancelled",
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        payload = {"swap_id": swap_id, "reason": reason}
        return PreSignMessageBuilder._message(
            PreSignMessageType.CANCELLATION,
            payload,
            sender,
            receiver,
            msg_id or f"{swap_id}:presign:cancel:{int(time.time())}",
        )


def decode_presign_payload(message: LiberSwapOffChainMessage) -> Any:
    """Decode one pre-sign payload and reject messages on other classes."""

    if int(message.msg_class) != LIBERSWAP_PRESIGN_CLASS:
        raise ValueError("message is not a LiberSwap pre-sign-class message")
    try:
        msg_type = PreSignMessageType(int(message.msg_type))
    except (TypeError, ValueError) as exc:
        raise ValueError("unknown LiberSwap pre-sign message type") from exc
    try:
        if msg_type is PreSignMessageType.INIT_PRESIGN:
            return InitPresignRequest.from_json(message.payload)
        if msg_type is PreSignMessageType.PRESIGNED_TRANSACTION:
            return PresignedTransactionPayload.from_json(message.payload)
        if msg_type is PreSignMessageType.SIGNATURE:
            return SignaturePayload.from_json(message.payload)
        return json.loads(message.payload)
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid LiberSwap pre-sign payload") from exc

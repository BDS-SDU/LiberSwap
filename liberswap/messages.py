"""Transport-neutral messages for the LiberSwap flow."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Dict, Optional


class LiberSwapMessageType(IntEnum):
    INIT = 1
    KEYGEN_SHARE = 2
    VTD_COMMITMENT = 3
    PRESIGN_READY = 4
    SETUP_COMPLETE = 5
    FREEZE_CONFIRM = 6
    CHECK_ANNOUNCE = 7
    SETTLEMENT_FORCED = 8
    SWAP_ANNOUNCE = 9
    TIMEOUT_ANNOUNCE = 10
    CANCELLATION = 11


@dataclass(frozen=True)
class LiberSwapMessage:
    """Transport-neutral envelope for one LiberSwap protocol message."""

    msg_type: LiberSwapMessageType
    msg_id: str
    sender: str
    receiver: str
    payload: str
    timestamp: int = field(default_factory=lambda: int(time.time()))
    nonce: int = 0

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["msg_type"] = int(self.msg_type)
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    def to_bytes(self) -> bytes:
        return self.to_json().encode("utf-8")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LiberSwapMessage":
        normalized = dict(data)
        normalized["msg_type"] = LiberSwapMessageType(normalized["msg_type"])
        return cls(**normalized)

    @classmethod
    def from_json(cls, value: str) -> "LiberSwapMessage":
        return cls.from_dict(json.loads(value))

    @classmethod
    def from_bytes(cls, value: bytes) -> "LiberSwapMessage":
        return cls.from_json(value.decode("utf-8"))


class MessageBuilder:
    """Factory helpers for LiberSwap off-chain messages."""

    @staticmethod
    def _message(
        msg_type: LiberSwapMessageType,
        msg_id: str,
        sender: str,
        receiver: str,
        payload: str,
    ) -> LiberSwapMessage:
        return LiberSwapMessage(
            msg_type=msg_type,
            msg_id=msg_id,
            sender=sender,
            receiver=receiver,
            payload=payload,
        )

    @staticmethod
    def init_swap(
        swap_id: str,
        sender: str,
        receiver: str,
        amounts: Dict[str, int],
        deadlines: Dict[str, int],
    ) -> LiberSwapMessage:
        payload = json.dumps(
            {"swap_id": swap_id, "amounts": amounts, "deadlines": deadlines},
            separators=(",", ":"),
            sort_keys=True,
        )
        return MessageBuilder._message(
            LiberSwapMessageType.INIT,
            f"{swap_id}:init",
            sender,
            receiver,
            payload,
        )

    @staticmethod
    def setup_complete(swap_id: str, sender: str, receiver: str) -> LiberSwapMessage:
        payload = json.dumps({"swap_id": swap_id, "status": "ready"}, separators=(",", ":"), sort_keys=True)
        return MessageBuilder._message(
            LiberSwapMessageType.SETUP_COMPLETE,
            f"{swap_id}:setup",
            sender,
            receiver,
            payload,
        )

    @staticmethod
    def chain_announce(
        swap_id: str,
        sender: str,
        receiver: str,
        message_type: LiberSwapMessageType,
        tx_kind: str,
        txid: str,
    ) -> LiberSwapMessage:
        payload = json.dumps(
            {"swap_id": swap_id, "tx_kind": tx_kind, "txid": txid},
            separators=(",", ":"),
            sort_keys=True,
        )
        return MessageBuilder._message(
            message_type,
            f"{swap_id}:{message_type.name.lower()}:{txid[:12]}",
            sender,
            receiver,
            payload,
        )

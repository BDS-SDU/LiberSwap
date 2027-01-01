"""Transport-neutral envelope shared by LiberSwap off-chain messages."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional

from .transport import FramedMessage, LIBERSWAP_PRESIGN_CLASS


@dataclass(frozen=True)
class LiberSwapOffChainMessage:
    """One LiberSwap message carried by a compact wire frame."""

    msg_type: int
    msg_id: str
    sender: str
    receiver: str
    payload: str
    msg_class: int = LIBERSWAP_PRESIGN_CLASS
    timestamp: int = field(default_factory=lambda: int(time.time()))
    nonce: int = 0

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["msg_type"] = int(self.msg_type)
        data["msg_class"] = int(self.msg_class)
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    def to_bytes(self) -> bytes:
        return self.to_json().encode("utf-8")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LiberSwapOffChainMessage":
        normalized = dict(data)
        normalized["msg_type"] = int(normalized["msg_type"])
        normalized["msg_class"] = int(normalized["msg_class"])
        return cls(**normalized)

    @classmethod
    def from_json(cls, value: str) -> "LiberSwapOffChainMessage":
        return cls.from_dict(json.loads(value))

    @classmethod
    def from_bytes(cls, value: bytes) -> "LiberSwapOffChainMessage":
        return cls.from_json(value.decode("utf-8"))

    @classmethod
    def from_frame(cls, frame: FramedMessage) -> "LiberSwapOffChainMessage":
        return cls.from_bytes(frame.payload)

    def frame(self) -> FramedMessage:
        return FramedMessage(
            msg_type=int(self.msg_type),
            payload=self.to_bytes(),
            msg_class=int(self.msg_class),
            sender=self.sender,
            receiver=self.receiver,
            timestamp=self.timestamp,
            nonce=self.nonce,
        )

    def binding_id(self) -> Optional[str]:
        """Return the swap/session id that the payload is bound to."""

        try:
            payload = json.loads(self.payload)
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None
        for key in ("swap_id", "session_id"):
            value = payload.get(key)
            if isinstance(value, str):
                return value
        return None

    def require_binding(self, expected_id: str) -> None:
        if self.binding_id() != expected_id:
            raise ValueError(
                f"message is bound to {self.binding_id()!r}, expected {expected_id!r}"
            )


def encode_payload_object(value: Any) -> str:
    """Encode a dataclass payload to the compact JSON stored in an envelope."""

    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    if hasattr(value, "to_json"):
        return value.to_json()
    return json.dumps(asdict(value), separators=(",", ":"), sort_keys=True)

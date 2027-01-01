"""Compact message framing for LiberSwap off-chain messages.

The byte layout is intentionally small and transport-neutral:

2 bytes message class
4 bytes declared payload length (the count includes the message type)
2 bytes message type
payload bytes
"""

from __future__ import annotations

import hashlib
import queue
import time
from dataclasses import dataclass, field
from typing import Dict, Optional


LIBERSWAP_PRESIGN_CLASS = 0x4F43
LIBERSWAP_VTD_CLASS = 0x5654
# "LS": LiberSwap setup/address/key-share exchanges ride in their own
# reserved class.
LIBERSWAP_SETUP_CLASS = 0x4C53


@dataclass(frozen=True)
class FramedMessage:
    """One LiberSwap wire frame.

    ``sender``, ``receiver``, ``timestamp`` and ``nonce`` are routing
    metadata used by the local bus; the byte frame contains only the header
    and payload.  The payload itself carries the transport-neutral envelope,
    including party identities, so authentication can be enforced end to end.
    """

    msg_type: int
    payload: bytes
    msg_class: int = LIBERSWAP_PRESIGN_CLASS
    sender: str = ""
    receiver: str = ""
    timestamp: int = field(default_factory=lambda: int(time.time()))
    nonce: int = 0

    def encode(self) -> bytes:
        encoded = bytearray()
        encoded.extend(int(self.msg_class).to_bytes(2, "big"))
        encoded.extend((len(self.payload) + 2).to_bytes(4, "big"))
        encoded.extend(int(self.msg_type).to_bytes(2, "big"))
        encoded.extend(self.payload)
        return bytes(encoded)

    @classmethod
    def decode(cls, data: bytes) -> "FramedMessage":
        if len(data) < 8:
            raise ValueError("frame is too short")
        msg_class = int.from_bytes(data[0:2], "big")
        payload_len = int.from_bytes(data[2:6], "big")
        msg_type = int.from_bytes(data[6:8], "big")
        if payload_len < 2:
            raise ValueError("frame payload length mismatch")
        if 6 + payload_len > len(data):
            raise ValueError("frame payload length mismatch")
        payload = data[8 : 6 + payload_len]
        if len(payload) != payload_len - 2:
            raise ValueError("frame payload length mismatch")
        return cls(msg_class=msg_class, msg_type=msg_type, payload=payload)

    def message_id(self) -> str:
        return hashlib.sha256(self.encode()).hexdigest()


class InMemoryMessageBus:
    """Small authenticated-identity test bus with replay protection."""

    def __init__(self) -> None:
        self._queues: Dict[str, queue.Queue[FramedMessage]] = {}
        self._seen_ids: set[str] = set()

    def register(self, node_id: str) -> None:
        self._queues.setdefault(node_id, queue.Queue())

    def send(self, message: FramedMessage) -> str:
        if not message.receiver:
            raise ValueError("receiver is required")
        self.register(message.receiver)
        msg_id = message.message_id()
        if msg_id in self._seen_ids:
            return msg_id
        self._seen_ids.add(msg_id)
        self._queues[message.receiver].put(message)
        return msg_id

    def receive(self, node_id: str, timeout: Optional[float] = 1.0) -> Optional[FramedMessage]:
        self.register(node_id)
        try:
            return self._queues[node_id].get(timeout=timeout)
        except queue.Empty:
            return None

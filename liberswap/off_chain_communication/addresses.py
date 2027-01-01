"""Swap setup, key-share, and shared-address messages.

These messages exchange the public material needed to derive the protocol's
shared addresses before any transaction is pre-signed. They are carried in
the ``LIBERSWAP_SETUP_CLASS`` frame so an authenticated host can route setup,
pre-sign, and VTD traffic independently.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Dict, Optional

from .messages import LiberSwapOffChainMessage, encode_payload_object
from .transport import LIBERSWAP_SETUP_CLASS


SHARED_ADDRESS_ROLES = (
    "b0_freeze",
    "b0_freeze_hat",
    "b0_check",
    "b1_freeze",
    "b1_check",
)
WITNESS_SLOTS_BY_PARTY = {
    "P0": frozenset({"y00", "y0"}),
    "P1": frozenset({"y11", "y1"}),
}


class LiberSwapSetupMessageType(IntEnum):
    INIT_SWAP = 1
    KEY_SHARE = 2
    ADDRESS_BOOK = 3
    SETUP_READY = 4
    CANCELLATION = 5


def _require_nonempty(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required")


def _require_string_values(mapping: Dict[str, str], name: str) -> None:
    for key, value in mapping.items():
        _require_nonempty(value, f"{name}[{key}]")


@dataclass(frozen=True)
class SwapSetupInitPayload:
    """The negotiated swap parameters that open a setup session."""

    swap_id: str
    party_one_id: str
    party_two_id: str
    chain0: str
    chain1: str
    amounts: Dict[str, int] = field(default_factory=dict)
    deadlines: Dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_nonempty(self.swap_id, "swap_id")
        _require_nonempty(self.party_one_id, "party_one_id")
        _require_nonempty(self.party_two_id, "party_two_id")
        if not self.chain0 or not self.chain1:
            raise ValueError("chain0 and chain1 are required")
        if self.chain0 == self.chain1:
            raise ValueError("chain0 and chain1 must differ")
        required_amounts = {"v0_1", "v0_2", "v1"}
        if set(self.amounts) != required_amounts:
            raise ValueError("amounts must contain v0_1, v0_2 and v1")
        required_deadlines = {"t0", "t1", "t"}
        if set(self.deadlines) != required_deadlines:
            raise ValueError("deadlines must contain t0, t1 and t")
        if min(self.amounts.values()) <= 0:
            raise ValueError("all amounts must be positive")
        if not (self.deadlines["t0"] < self.deadlines["t1"] < self.deadlines["t"]):
            raise ValueError("deadlines must satisfy t0 < t1 < t")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "SwapSetupInitPayload":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class KeySharePayload:
    """One party's public shares for every shared address and witness slot."""

    swap_id: str
    party: str
    shared_pubkeys: Dict[str, str]
    witness_pubkeys: Dict[str, str]
    receive_address: str

    def __post_init__(self) -> None:
        _require_nonempty(self.swap_id, "swap_id")
        party = self.party.upper()
        if party not in WITNESS_SLOTS_BY_PARTY:
            raise ValueError("party must be P0 or P1")
        if set(self.shared_pubkeys) != set(SHARED_ADDRESS_ROLES):
            raise ValueError("shared_pubkeys must contain every shared address role")
        expected_witnesses = WITNESS_SLOTS_BY_PARTY[party]
        if set(self.witness_pubkeys) != expected_witnesses:
            raise ValueError(
                f"party {party} must publish witness keys {sorted(expected_witnesses)}"
            )
        _require_string_values(self.shared_pubkeys, "shared_pubkeys")
        _require_string_values(self.witness_pubkeys, "witness_pubkeys")
        _require_nonempty(self.receive_address, "receive_address")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "KeySharePayload":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class AddressBookPayload:
    """The full public address book after both key-share messages."""

    swap_id: str
    funding: Dict[str, str]
    receiving: Dict[str, str]
    shared: Dict[str, str]

    def __post_init__(self) -> None:
        _require_nonempty(self.swap_id, "swap_id")
        if set(self.funding) != {"P0", "P1"}:
            raise ValueError("funding must contain P0 and P1")
        if set(self.receiving) != {"P0", "P1"}:
            raise ValueError("receiving must contain P0 and P1")
        if set(self.shared) != set(SHARED_ADDRESS_ROLES):
            raise ValueError("shared must contain every shared address role")
        _require_string_values(self.funding, "funding")
        _require_string_values(self.receiving, "receiving")
        _require_string_values(self.shared, "shared")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "AddressBookPayload":
        return cls(**json.loads(value))


@dataclass(frozen=True)
class SetupReadyPayload:
    """Acknowledgement that setup material has been verified."""

    swap_id: str
    role: Optional[str] = None
    status: str = "ready"

    def __post_init__(self) -> None:
        _require_nonempty(self.swap_id, "swap_id")
        if self.role is not None and self.role.upper() not in ("P0", "P1"):
            raise ValueError("role must be P0 or P1")
        _require_nonempty(self.status, "status")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "SetupReadyPayload":
        return cls(**json.loads(value))


class AddressMessageBuilder:
    """Factory helpers for LiberSwap setup and shared-address messages."""

    @staticmethod
    def _message(
        msg_type: LiberSwapSetupMessageType,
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
            msg_class=LIBERSWAP_SETUP_CLASS,
        )

    @staticmethod
    def init_swap(
        payload: SwapSetupInitPayload,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return AddressMessageBuilder._message(
            LiberSwapSetupMessageType.INIT_SWAP,
            payload,
            sender,
            receiver,
            msg_id or f"{payload.swap_id}:setup:init:{int(time.time())}",
        )

    @staticmethod
    def key_share(
        payload: KeySharePayload,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return AddressMessageBuilder._message(
            LiberSwapSetupMessageType.KEY_SHARE,
            payload,
            sender,
            receiver,
            msg_id or f"{payload.swap_id}:setup:key:{payload.party}:{int(time.time())}",
        )

    @staticmethod
    def address_book(
        payload: AddressBookPayload,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return AddressMessageBuilder._message(
            LiberSwapSetupMessageType.ADDRESS_BOOK,
            payload,
            sender,
            receiver,
            msg_id or f"{payload.swap_id}:setup:book:{int(time.time())}",
        )

    @staticmethod
    def setup_ready(
        payload: SetupReadyPayload,
        sender: str,
        receiver: str,
        msg_id: Optional[str] = None,
    ) -> LiberSwapOffChainMessage:
        return AddressMessageBuilder._message(
            LiberSwapSetupMessageType.SETUP_READY,
            payload,
            sender,
            receiver,
            msg_id or f"{payload.swap_id}:setup:ready:{int(time.time())}",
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
        return LiberSwapOffChainMessage(
            msg_type=int(LiberSwapSetupMessageType.CANCELLATION),
            msg_id=msg_id or f"{swap_id}:setup:cancel:{int(time.time())}",
            sender=sender,
            receiver=receiver,
            payload=encode_payload_object(payload),
            msg_class=LIBERSWAP_SETUP_CLASS,
        )


def decode_setup_payload(message: LiberSwapOffChainMessage) -> Any:
    """Decode one setup/address payload and reject wrong routing."""

    if int(message.msg_class) != LIBERSWAP_SETUP_CLASS:
        raise ValueError("message is not a LiberSwap setup-class message")
    try:
        msg_type = LiberSwapSetupMessageType(int(message.msg_type))
    except (TypeError, ValueError) as exc:
        raise ValueError("unknown LiberSwap setup message type") from exc
    try:
        if msg_type is LiberSwapSetupMessageType.INIT_SWAP:
            return SwapSetupInitPayload.from_json(message.payload)
        if msg_type is LiberSwapSetupMessageType.KEY_SHARE:
            return KeySharePayload.from_json(message.payload)
        if msg_type is LiberSwapSetupMessageType.ADDRESS_BOOK:
            return AddressBookPayload.from_json(message.payload)
        if msg_type is LiberSwapSetupMessageType.SETUP_READY:
            return SetupReadyPayload.from_json(message.payload)
        return json.loads(message.payload)
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid LiberSwap setup payload") from exc

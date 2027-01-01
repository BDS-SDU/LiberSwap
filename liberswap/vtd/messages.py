"""Serializable VTD commitment records used by LiberSwap."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict


class CommitmentKind(str, Enum):
    KEY_SHARE = "key_share"
    SETTLEMENT = "settlement"


@dataclass(frozen=True)
class TimedCommitment:
    """Public VTD commitment record exchanged during Swap Setup."""

    commitment_id: str
    kind: CommitmentKind
    committer: str
    receiver: str
    role_label: str
    public_parameter: str
    release_time: int
    commitment: str
    proof: Dict[str, str]

    def to_json(self) -> str:
        data = asdict(self)
        data["kind"] = self.kind.value
        return json.dumps(data, separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "TimedCommitment":
        data = json.loads(value)
        data["kind"] = CommitmentKind(data["kind"])
        return cls(**data)


@dataclass(frozen=True)
class TimedCommitmentMessage:
    """Envelope used to exchange a commitment over an off-chain transport."""

    swap_id: str
    sender: str
    receiver: str
    commitment: TimedCommitment

    def to_dict(self) -> Dict[str, Any]:
        return {
            "swap_id": self.swap_id,
            "sender": self.sender,
            "receiver": self.receiver,
            "commitment": self.commitment.to_json(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "TimedCommitmentMessage":
        data = json.loads(value)
        data["commitment"] = TimedCommitment.from_json(data["commitment"])
        return cls(**data)

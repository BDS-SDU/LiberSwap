"""LiberSwap swap configuration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class SwapConfig:
    """Values and public deadlines negotiated during Swap Setup."""

    swap_id: str
    v0_1: int
    v0_2: int
    v1: int
    t0: int
    t1: int
    t: int
    chain0: str = "B0"
    chain1: str = "B1"
    seed: Optional[int] = None

    @property
    def total0(self) -> int:
        return self.v0_1 + self.v0_2

    def validate(self) -> None:
        if not self.swap_id:
            raise ValueError("swap_id is required")
        if min(self.v0_1, self.v0_2, self.v1) <= 0:
            raise ValueError("all swap amounts must be positive")
        if self.t0 >= self.t1 or self.t1 >= self.t:
            raise ValueError("deadlines must satisfy t0 < t1 < t")
        if self.chain0 == self.chain1:
            raise ValueError("the two chains must differ")

    def __post_init__(self) -> None:
        self.validate()

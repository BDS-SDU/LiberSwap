"""State machine for the four LiberSwap phases.

The lifecycle does not sign or broadcast transactions. It validates phase
ordering and returns audit-style actions so a wallet/chain integration can
execute them with its own signing and network layers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from .config import SwapConfig
from .types import ChainId, Party, SharedAddressRole, TxKind


class LifecyclePhase(str, Enum):
    INIT = "init"
    SETUP = "setup"
    FREEZE = "freeze"
    FREEZES_CONFIRMED = "freezes_confirmed"
    CHECK = "check"
    CHECKS_CONFIRMED = "checks_confirmed"
    COMPLETE = "complete"
    TIMEOUT = "timeout"
    CLOSED = "closed"


@dataclass(frozen=True)
class WorkflowAction:
    """A protocol step emitted by the lifecycle."""

    phase: LifecyclePhase
    party: Party
    tx_kind: Optional[TxKind]
    chain: Optional[ChainId]
    reason: str
    requires_signing: bool = False
    requires_vtd: bool = False
    details: Dict[str, Any] = field(default_factory=dict)


class LiberSwapLifecycle:
    """Deterministic ordering checks for setup, freeze, check, and timeout."""

    def __init__(self, config: SwapConfig):
        self.config = config
        self.phase = LifecyclePhase.INIT
        self.observed_freezes: Set[TxKind] = set()
        self.observed_checks: Set[TxKind] = set()
        self.settlement_forced: Set[Party] = set()
        self.completed_swaps: Set[TxKind] = set()
        self.refunds: List[WorkflowAction] = []
        self.history: List[WorkflowAction] = []

    def setup_complete(self) -> None:
        self._ensure_phase(LifecyclePhase.INIT)
        self.phase = LifecyclePhase.SETUP
        self._record("setup material prepared", party=None, tx_kind=None)

    def begin_freeze(self) -> None:
        self._ensure_phase(LifecyclePhase.SETUP)
        self.phase = LifecyclePhase.FREEZE
        self._record("freeze phase started", party=None, tx_kind=None)

    def record_freeze(self, kind: TxKind, party: Party) -> None:
        self._ensure_phase(LifecyclePhase.FREEZE, LifecyclePhase.FREEZES_CONFIRMED)
        expected_party = {TxKind.FREEZE_B0: Party.P0, TxKind.FREEZE_B0_HAT: Party.P0, TxKind.FREEZE_B1: Party.P1}
        if kind not in expected_party:
            raise ValueError(f"{kind.value} is not a freeze transaction")
        if expected_party[kind] != party:
            raise ValueError(f"{kind.value} must be broadcast by {expected_party[kind].value}")
        if kind is TxKind.FREEZE_B0_HAT and TxKind.FREEZE_B1 not in self.observed_freezes:
            raise ValueError("Party 0 may split-freeze only after Party 1's freeze confirms")
        self.observed_freezes.add(kind)
        self._record(f"freeze {kind.value} observed", party=party, tx_kind=kind)
        if {TxKind.FREEZE_B0, TxKind.FREEZE_B0_HAT, TxKind.FREEZE_B1} <= self.observed_freezes:
            self.phase = LifecyclePhase.FREEZES_CONFIRMED
            self._record("all freeze transactions confirmed", party=None, tx_kind=None)

    def mark_freezes_confirmed(self) -> None:
        required = {TxKind.FREEZE_B0, TxKind.FREEZE_B0_HAT, TxKind.FREEZE_B1}
        if not required <= self.observed_freezes:
            raise ValueError("cannot confirm freezes that have not all been observed")
        self.phase = LifecyclePhase.FREEZES_CONFIRMED

    def record_check(self, kind: TxKind, party: Party) -> None:
        if kind not in {TxKind.CHECK_B0, TxKind.CHECK_B0_HAT, TxKind.CHECK_B1}:
            raise ValueError(f"{kind.value} is not a check transaction")
        if self.phase not in (LifecyclePhase.FREEZES_CONFIRMED, LifecyclePhase.CHECK, LifecyclePhase.CHECKS_CONFIRMED):
            raise ValueError("checks may start only after all freeze transactions confirm")
        expected_party = {TxKind.CHECK_B0: Party.P0, TxKind.CHECK_B0_HAT: Party.P1, TxKind.CHECK_B1: Party.P1}
        if expected_party[kind] != party:
            raise ValueError(f"{kind.value} must be broadcast by {expected_party[kind].value}")
        if kind in {TxKind.CHECK_B0_HAT, TxKind.CHECK_B1} and TxKind.CHECK_B0 not in self.observed_checks:
            raise ValueError("Party 1 checks follow Party 0's check transaction")
        self.phase = LifecyclePhase.CHECK
        self.observed_checks.add(kind)
        self._record(f"check {kind.value} observed", party=party, tx_kind=kind)
        if {TxKind.CHECK_B0, TxKind.CHECK_B0_HAT, TxKind.CHECK_B1} <= self.observed_checks:
            self.phase = LifecyclePhase.CHECKS_CONFIRMED
            self._record("all check transactions confirmed", party=None, tx_kind=None)

    def force_settlement(self, party: Party, at_time: int) -> None:
        if at_time < self.config.t1:
            raise ValueError("settlement commitments can be force opened only at or after T1")
        if self.phase == LifecyclePhase.INIT:
            raise ValueError("setup has not completed")
        self.settlement_forced.add(party)
        action = self._record(
            f"Party {party.value} force-opens its settlement VTD",
            party=party,
            tx_kind=None,
            requires_vtd=True,
        )
        return action

    def complete_swap(self, kind: TxKind, party: Party, at_time: int) -> None:
        if kind not in {TxKind.SWAP_B0, TxKind.SWAP_B1}:
            raise ValueError(f"{kind.value} is not a swap transaction")
        expected_party = {TxKind.SWAP_B0: Party.P1, TxKind.SWAP_B1: Party.P0}
        if expected_party[kind] != party:
            raise ValueError(f"{kind.value} must be broadcast by {expected_party[kind].value}")
        if at_time < self.config.t1:
            raise ValueError("swap completion requires T1 to have passed")
        if self.phase not in (LifecyclePhase.CHECKS_CONFIRMED, LifecyclePhase.COMPLETE):
            raise ValueError("swap completion requires all check transactions to confirm")
        self.completed_swaps.add(kind)
        self.phase = LifecyclePhase.COMPLETE
        self._record(f"swap {kind.value} broadcast", party=party, tx_kind=kind)

    def begin_timeout(self, party: Party, at_time: int) -> None:
        if at_time < self.config.t0:
            raise ValueError("timeout recovery cannot start before T0")
        self.phase = LifecyclePhase.TIMEOUT
        self._record(f"Party {party.value} starts timeout recovery", party=party, tx_kind=None, requires_vtd=True)

    def record_refund(self, kind: TxKind, party: Party, at_time: int) -> None:
        if not kind.value.startswith("refund"):
            raise ValueError(f"{kind.value} is not a refund transaction")
        shared_role = self._shared_role_for_refund(kind)
        if shared_role.owner != party:
            raise ValueError(f"{kind.value} belongs to {shared_role.owner.value}, not {party.value}")
        if kind is TxKind.REFUND_B0_HAT:
            minimum_time = self.config.t0
        else:
            minimum_time = self.config.t
        if at_time < minimum_time:
            raise ValueError(f"{kind.value} cannot be broadcast before {minimum_time}")
        self.phase = LifecyclePhase.TIMEOUT
        self.refunds.append(
            self._record(f"refund {kind.value} broadcast", party=party, tx_kind=kind),
        )

    def close(self) -> None:
        self.phase = LifecyclePhase.CLOSED
        self._record("swap closed", party=None, tx_kind=None)

    def describe(self) -> Dict[str, Any]:
        return {
            "phase": self.phase.value,
            "observed_freezes": sorted(item.value for item in self.observed_freezes),
            "observed_checks": sorted(item.value for item in self.observed_checks),
            "settlement_forced": sorted(item.value for item in self.settlement_forced),
            "completed_swaps": sorted(item.value for item in self.completed_swaps),
        }

    def _record(
        self,
        reason: str,
        party: Optional[Party],
        tx_kind: Optional[TxKind],
        requires_vtd: bool = False,
    ) -> WorkflowAction:
        action = WorkflowAction(
            phase=self.phase,
            party=party or self._guessed_party(tx_kind),
            tx_kind=tx_kind,
            chain=tx_kind.chain if tx_kind is not None else None,
            reason=reason,
            requires_signing=tx_kind is not None,
            requires_vtd=requires_vtd,
        )
        self.history.append(action)
        return action

    @staticmethod
    def _guessed_party(tx_kind: Optional[TxKind]) -> Party:
        if tx_kind is None:
            return Party.P0
        if tx_kind.value.startswith("check_b0_hat") or tx_kind.value.startswith(("check_b1", "swap_b0")):
            return Party.P1
        return Party.P0

    @staticmethod
    def _shared_role_for_refund(kind: TxKind) -> SharedAddressRole:
        mapping = {
            TxKind.REFUND_B0_FREEZE: SharedAddressRole.B0_FREEZE,
            TxKind.REFUND_B0_HAT: SharedAddressRole.B0_FREEZE_HAT,
            TxKind.REFUND_B0_CHECK: SharedAddressRole.B0_CHECK,
            TxKind.REFUND_B1_FREEZE: SharedAddressRole.B1_FREEZE,
            TxKind.REFUND_B1_CHECK: SharedAddressRole.B1_CHECK,
        }
        return mapping[kind]

    def _ensure_phase(self, *phases: LifecyclePhase) -> None:
        if self.phase not in phases:
            allowed = ", ".join(phase.value for phase in phases)
            raise ValueError(f"lifecycle must be in one of: {allowed}")

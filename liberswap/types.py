"""Protocol enums and shared value objects for LiberSwap."""

from __future__ import annotations

from enum import Enum


class Party(str, Enum):
    """The two LiberSwap parties."""

    P0 = "P0"
    P1 = "P1"

    @property
    def counterparty(self) -> "Party":
        return Party.P1 if self is Party.P0 else Party.P0


class ChainId(str, Enum):
    """The two ledgers used by one LiberSwap instance."""

    B0 = "B0"
    B1 = "B1"

    @property
    def counterparty(self) -> "ChainId":
        return ChainId.B1 if self is ChainId.B0 else ChainId.B0


class SharedAddressRole(str, Enum):
    """Jointly generated addresses used by the protocol."""

    B0_FREEZE = "b0_freeze"
    B0_FREEZE_HAT = "b0_freeze_hat"
    B0_CHECK = "b0_check"
    B1_FREEZE = "b1_freeze"
    B1_CHECK = "b1_check"

    @property
    def chain(self) -> ChainId:
        return ChainId.B0 if self.value.startswith("b0") else ChainId.B1

    @property
    def owner(self) -> Party:
        """The party whose funds may be refunded from this shared address."""
        return Party.P0 if self.chain is ChainId.B0 else Party.P1


class WitnessSlot(str, Enum):
    """Adaptor witness slots used by the paper's notation."""

    Y00 = "y00"
    Y0 = "y0"
    Y11 = "y11"
    Y1 = "y1"

    @property
    def holder(self) -> Party:
        if self in (WitnessSlot.Y00, WitnessSlot.Y0):
            return Party.P0
        return Party.P1


class TxKind(str, Enum):
    """Transaction kinds appearing in the formal LiberSwap specification."""

    FREEZE_B0 = "freeze_b0"
    FREEZE_B0_HAT = "freeze_b0_hat"
    FREEZE_B1 = "freeze_b1"
    CHECK_B0 = "check_b0"
    CHECK_B0_HAT = "check_b0_hat"
    CHECK_B1 = "check_b1"
    SWAP_B0 = "swap_b0"
    SWAP_B1 = "swap_b1"
    REFUND_B0_FREEZE = "refund_b0_freeze"
    REFUND_B0_HAT = "refund_b0_hat"
    REFUND_B0_CHECK = "refund_b0_check"
    REFUND_B1_FREEZE = "refund_b1_freeze"
    REFUND_B1_CHECK = "refund_b1_check"

    @property
    def chain(self) -> ChainId:
        return ChainId.B0 if self.value.startswith(("freeze_b0", "check_b0", "swap_b0", "refund_b0")) else ChainId.B1

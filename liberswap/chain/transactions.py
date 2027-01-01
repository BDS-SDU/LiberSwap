"""LiberSwap transaction template construction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

from ..config import SwapConfig
from ..types import ChainId, Party, SharedAddressRole, TxKind
from .ledger import UnsignedTransfer


@dataclass(frozen=True)
class AddressBook:
    """Public keys/addresses known by both parties after setup."""

    funding: Dict[Party, str]
    receiving: Dict[Party, str]
    shared: Dict[SharedAddressRole, str]


def make_unsigned(
    kind: TxKind,
    config: SwapConfig,
    addresses: AddressBook,
    amount: Optional[int] = None,
) -> UnsignedTransfer:
    """Build the unsigned transaction template for ``kind``."""

    chain = kind.chain
    resolved_amount = amount
    if kind is TxKind.FREEZE_B0:
        from_address = addresses.funding[Party.P0]
        to_address = addresses.shared[SharedAddressRole.B0_FREEZE]
        resolved_amount = config.v0_1
    elif kind is TxKind.FREEZE_B0_HAT:
        from_address = addresses.funding[Party.P0]
        to_address = addresses.shared[SharedAddressRole.B0_FREEZE_HAT]
        resolved_amount = config.v0_2
    elif kind is TxKind.FREEZE_B1:
        from_address = addresses.funding[Party.P1]
        to_address = addresses.shared[SharedAddressRole.B1_FREEZE]
        resolved_amount = config.v1
    elif kind is TxKind.CHECK_B0:
        from_address = addresses.shared[SharedAddressRole.B0_FREEZE]
        to_address = addresses.shared[SharedAddressRole.B0_CHECK]
        resolved_amount = config.v0_1
    elif kind is TxKind.CHECK_B0_HAT:
        from_address = addresses.shared[SharedAddressRole.B0_FREEZE_HAT]
        to_address = addresses.shared[SharedAddressRole.B0_CHECK]
        resolved_amount = config.v0_2
    elif kind is TxKind.CHECK_B1:
        from_address = addresses.shared[SharedAddressRole.B1_FREEZE]
        to_address = addresses.shared[SharedAddressRole.B1_CHECK]
        resolved_amount = config.v1
    elif kind is TxKind.SWAP_B0:
        from_address = addresses.shared[SharedAddressRole.B0_CHECK]
        to_address = addresses.receiving[Party.P1]
        resolved_amount = config.total0
    elif kind is TxKind.SWAP_B1:
        from_address = addresses.shared[SharedAddressRole.B1_CHECK]
        to_address = addresses.receiving[Party.P0]
        resolved_amount = config.v1
    elif kind is TxKind.REFUND_B0_FREEZE:
        from_address = addresses.shared[SharedAddressRole.B0_FREEZE]
        to_address = addresses.funding[Party.P0]
        resolved_amount = config.v0_1
    elif kind is TxKind.REFUND_B0_HAT:
        from_address = addresses.shared[SharedAddressRole.B0_FREEZE_HAT]
        to_address = addresses.funding[Party.P0]
        resolved_amount = config.v0_2
    elif kind is TxKind.REFUND_B0_CHECK:
        from_address = addresses.shared[SharedAddressRole.B0_CHECK]
        to_address = addresses.funding[Party.P0]
        resolved_amount = amount if amount is not None else config.total0
    elif kind is TxKind.REFUND_B1_FREEZE:
        from_address = addresses.shared[SharedAddressRole.B1_FREEZE]
        to_address = addresses.funding[Party.P1]
        resolved_amount = config.v1
    elif kind is TxKind.REFUND_B1_CHECK:
        from_address = addresses.shared[SharedAddressRole.B1_CHECK]
        to_address = addresses.funding[Party.P1]
        resolved_amount = amount if amount is not None else config.v1
    else:
        raise ValueError(f"unsupported transaction kind: {kind}")
    if resolved_amount is None or resolved_amount <= 0:
        raise ValueError(f"{kind.value} requires a positive amount")
    return UnsignedTransfer(
        kind=kind,
        chain=chain,
        from_address=from_address,
        to_address=to_address,
        amount=resolved_amount,
    )

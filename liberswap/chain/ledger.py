"""In-memory script-less account ledger used by protocol tests."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Dict, List, Optional

from ..ec import SchnorrSignature, hex_to_pubkey, schnorr_verify
from ..types import ChainId, TxKind


class InsufficientFunds(RuntimeError):
    """Raised when an address cannot cover a transfer amount."""


@dataclass(frozen=True)
class UnsignedTransfer:
    """A transfer template whose digest can be pre-signed before funding."""

    kind: TxKind
    chain: ChainId
    from_address: str
    to_address: str
    amount: int

    @property
    def digest(self) -> bytes:
        body = {
            "kind": self.kind.value,
            "chain": self.chain.value,
            "from_address": self.from_address,
            "to_address": self.to_address,
            "amount": self.amount,
        }
        canonical = json.dumps(body, separators=(",", ":"), sort_keys=True)
        return hashlib.sha256(canonical.encode("utf-8")).digest()

    @property
    def txid(self) -> str:
        return self.digest.hex()


@dataclass(frozen=True)
class ConfirmedTransfer:
    """A transfer accepted by the ledger."""

    unsigned: UnsignedTransfer
    signature: SchnorrSignature
    txid: str
    confirmed_at: Optional[int] = None


class AccountLedger:
    """Balance-based ledger with one signature per transfer.

    Outputs are locked directly to compressed secp256k1 public keys. This is a
    script-less model: timeout recovery is not expressed by an on-chain
    condition, but by the VTD key-share release described by LiberSwap.
    """

    def __init__(self, chain: ChainId):
        self.chain = chain
        self.balances: Dict[str, int] = {}
        self.transactions: List[ConfirmedTransfer] = []

    def credit(self, address: str, amount: int) -> None:
        if amount <= 0:
            raise ValueError("credit amount must be positive")
        self.balances[address] = self.balances.get(address, 0) + amount

    def balance(self, address: str) -> int:
        return self.balances.get(address, 0)

    def submit(self, unsigned: UnsignedTransfer, signature: SchnorrSignature, confirmed_at: Optional[int] = None) -> str:
        if unsigned.chain != self.chain:
            raise ValueError(f"transfer targets {unsigned.chain.value}, not {self.chain.value}")
        if unsigned.amount <= 0:
            raise ValueError("transfer amount must be positive")
        if self.balance(unsigned.from_address) < unsigned.amount:
            raise InsufficientFunds(
                f"address {unsigned.from_address[:12]}... has insufficient balance "
                f"({self.balance(unsigned.from_address)} < {unsigned.amount})",
            )
        public_key = hex_to_pubkey(unsigned.from_address)
        if not schnorr_verify(public_key, unsigned.digest, signature):
            raise ValueError("signature verification failed")
        self.balances[unsigned.from_address] -= unsigned.amount
        self.balances[unsigned.to_address] = self.balances.get(unsigned.to_address, 0) + unsigned.amount
        confirmed = ConfirmedTransfer(
            unsigned=unsigned,
            signature=signature,
            txid=unsigned.txid,
            confirmed_at=confirmed_at,
        )
        self.transactions.append(confirmed)
        return confirmed.txid

    def transfers(self, kind: TxKind) -> List[ConfirmedTransfer]:
        return [transfer for transfer in self.transactions if transfer.unsigned.kind == kind]

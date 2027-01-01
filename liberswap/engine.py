"""End-to-end reference execution engine for LiberSwap.

The engine owns two simulated ledger instances and the two parties' private
state. It executes the paper's phases deterministically so the happy path and
timeout recovery paths can be tested without a live chain.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .chain import AccountLedger, AddressBook, UnsignedTransfer, make_unsigned
from .config import SwapConfig
from .ec import (
    CURVE_N,
    AdaptorPresignature,
    adapt_presignature,
    add_witnesses,
    compress_point,
    compressed_public_key,
    combine_statements,
    decompress_point,
    extract_witness,
    generate_private_key,
    point_add,
    pubkey_hex,
    schnorr_sign,
    two_party_adaptor_presign,
)
from .lifecycle import LiberSwapLifecycle, LifecyclePhase
from .types import ChainId, Party, SharedAddressRole, TxKind, WitnessSlot
from .vtd import CommitmentKind, TimedCommitment, TimedDisclosureLedger


@dataclass
class PartySecrets:
    """Private state kept by one LiberSwap party."""

    party: Party
    funding_sk: Optional[int] = None
    receiving_sk: Optional[int] = None
    shares: Dict[SharedAddressRole, int] = field(default_factory=dict)
    witness_secrets: Dict[WitnessSlot, int] = field(default_factory=dict)
    recovered_key_shares: Dict[SharedAddressRole, int] = field(default_factory=dict)
    recovered_settlements: Dict[WitnessSlot, int] = field(default_factory=dict)
    extracted_witnesses: Dict[WitnessSlot, int] = field(default_factory=dict)


@dataclass(frozen=True)
class SwapResult:
    """Summary returned by the engine scenarios."""

    session_id: str
    ledger_b0: AccountLedger
    ledger_b1: AccountLedger
    lifecycle: LiberSwapLifecycle
    tx_count: int


class LiberSwapSession:
    """Executes one two-party LiberSwap instance in memory."""

    def __init__(self, config: SwapConfig):
        self.config = config
        self._seed = (
            secrets.token_bytes(32)
            if config.seed is None
            else config.seed.to_bytes(32, "big")
        )
        self.ledgers: Dict[ChainId, AccountLedger] = {
            ChainId.B0: AccountLedger(ChainId.B0),
            ChainId.B1: AccountLedger(ChainId.B1),
        }
        self.vtd = TimedDisclosureLedger()
        self.lifecycle = LiberSwapLifecycle(config)
        self.now = 0
        self.secrets: Dict[Party, PartySecrets] = {
            Party.P0: PartySecrets(Party.P0),
            Party.P1: PartySecrets(Party.P1),
        }
        self.addresses: Optional[AddressBook] = None
        self.templates: Dict[TxKind, UnsignedTransfer] = {}
        self.presignatures: Dict[TxKind, AdaptorPresignature] = {}
        self.commitments: Dict[str, TimedCommitment] = {}
        self.presig_owner: Dict[TxKind, Party] = {
            TxKind.CHECK_B0: Party.P0,
            TxKind.CHECK_B0_HAT: Party.P1,
            TxKind.CHECK_B1: Party.P1,
            TxKind.SWAP_B0: Party.P1,
            TxKind.SWAP_B1: Party.P0,
        }
        self._derive_wallets()
        self._credit_wallets()

    def _derive(self, label: bytes) -> int:
        return generate_private_key(self._seed, label)

    def _derive_wallets(self) -> None:
        p0_funding_sk = self._derive(b"p0-funding")
        p1_funding_sk = self._derive(b"p1-funding")
        p0_receive_sk = self._derive(b"p0-receiving")
        p1_receive_sk = self._derive(b"p1-receiving")
        self.secrets[Party.P0].funding_sk = p0_funding_sk
        self.secrets[Party.P0].receiving_sk = p0_receive_sk
        self.secrets[Party.P1].funding_sk = p1_funding_sk
        self.secrets[Party.P1].receiving_sk = p1_receive_sk

    def _credit_wallets(self) -> None:
        self.ledgers[ChainId.B0].credit(
            pubkey_hex(self._funding_sk(Party.P0)),
            self.config.total0,
        )
        self.ledgers[ChainId.B1].credit(
            pubkey_hex(self._funding_sk(Party.P1)),
            self.config.v1,
        )

    def _funding_sk(self, party: Party) -> int:
        secret = self.secrets[party].funding_sk
        if secret is None:
            raise RuntimeError(f"{party.value} has no funding key")
        return secret

    def _receiving_sk(self, party: Party) -> int:
        secret = self.secrets[party].receiving_sk
        if secret is None:
            raise RuntimeError(f"{party.value} has no receiving key")
        return secret

    def run_setup(self) -> None:
        """Swap Setup Phase: keys, addresses, VTDs, and pre-signatures."""

        shared_roles = [
            SharedAddressRole.B0_FREEZE,
            SharedAddressRole.B0_FREEZE_HAT,
            SharedAddressRole.B0_CHECK,
            SharedAddressRole.B1_FREEZE,
            SharedAddressRole.B1_CHECK,
        ]
        for role in shared_roles:
            share0 = self._derive(f"share:{role.value}:p0".encode())
            share1 = self._derive(f"share:{role.value}:p1".encode())
            self.secrets[Party.P0].shares[role] = share0
            self.secrets[Party.P1].shares[role] = share1

        funding = {
            Party.P0: pubkey_hex(self._funding_sk(Party.P0)),
            Party.P1: pubkey_hex(self._funding_sk(Party.P1)),
        }
        receiving = {
            Party.P0: pubkey_hex(self._receiving_sk(Party.P0)),
            Party.P1: pubkey_hex(self._receiving_sk(Party.P1)),
        }
        self.addresses = AddressBook(
            funding=funding,
            receiving=receiving,
            shared={role: self._combined_address(role) for role in shared_roles},
        )

        self._draw_witnesses()
        self._create_vtd_commitments()
        self._build_templates()
        self._create_presignatures()
        self.lifecycle.setup_complete()

    def _combined_address(self, role: SharedAddressRole) -> str:
        point0 = compressed_public_key(self.secrets[Party.P0].shares[role])
        point1 = compressed_public_key(self.secrets[Party.P1].shares[role])

        combined = point_add(decompress_point(point0), decompress_point(point1))
        if combined is None:
            raise RuntimeError("shared key generation produced the point at infinity")
        return compress_point(combined).hex()

    def _draw_witnesses(self) -> None:
        self.secrets[Party.P0].witness_secrets[WitnessSlot.Y00] = self._derive(b"y00")
        self.secrets[Party.P0].witness_secrets[WitnessSlot.Y0] = self._derive(b"y0")
        self.secrets[Party.P1].witness_secrets[WitnessSlot.Y11] = self._derive(b"y11")
        self.secrets[Party.P1].witness_secrets[WitnessSlot.Y1] = self._derive(b"y1")

    def _vtd_refund_id(self, role: SharedAddressRole) -> str:
        return f"{self.config.swap_id}:refund:{role.value}"

    def _vtd_settlement_id(self, holder: Party) -> str:
        return f"{self.config.swap_id}:settlement:{holder.value}"

    def _create_vtd_commitments(self) -> None:
        role_deadlines = {
            SharedAddressRole.B0_FREEZE: self.config.t,
            SharedAddressRole.B0_FREEZE_HAT: self.config.t0,
            SharedAddressRole.B0_CHECK: self.config.t,
        }
        for role, release_time in role_deadlines.items():
            commitment_id = self._vtd_refund_id(role)
            share = self.secrets[Party.P1].shares[role]
            record = self.vtd.commit(
                commitment_id=commitment_id,
                kind=CommitmentKind.KEY_SHARE,
                committer=Party.P1,
                receiver=Party.P0,
                role_label=role.value,
                secret=share,
                release_time=release_time,
            )
            self.commitments[commitment_id] = record

        for role, release_time in {
            SharedAddressRole.B1_FREEZE: self.config.t,
            SharedAddressRole.B1_CHECK: self.config.t,
        }.items():
            commitment_id = self._vtd_refund_id(role)
            share = self.secrets[Party.P0].shares[role]
            record = self.vtd.commit(
                commitment_id=commitment_id,
                kind=CommitmentKind.KEY_SHARE,
                committer=Party.P0,
                receiver=Party.P1,
                role_label=role.value,
                secret=share,
                release_time=release_time,
            )
            self.commitments[commitment_id] = record

        for holder, slot in ((Party.P0, WitnessSlot.Y0), (Party.P1, WitnessSlot.Y1)):
            commitment_id = self._vtd_settlement_id(holder)
            secret = self.secrets[holder].witness_secrets[slot]
            record = self.vtd.commit(
                commitment_id=commitment_id,
                kind=CommitmentKind.SETTLEMENT,
                committer=holder,
                receiver=holder.counterparty,
                role_label=slot.value,
                secret=secret,
                release_time=self.config.t1,
            )
            self.commitments[commitment_id] = record

        if not all(self.vtd.verify(record) for record in self.commitments.values()):
            raise RuntimeError("VTD commitment verification failed during setup")

    def _build_templates(self) -> None:
        if self.addresses is None:
            raise RuntimeError("address book is not ready")
        for kind in (
            TxKind.FREEZE_B0,
            TxKind.FREEZE_B0_HAT,
            TxKind.FREEZE_B1,
            TxKind.CHECK_B0,
            TxKind.CHECK_B0_HAT,
            TxKind.CHECK_B1,
            TxKind.SWAP_B0,
            TxKind.SWAP_B1,
        ):
            self.templates[kind] = make_unsigned(kind, self.config, self.addresses)

    def _create_presignatures(self) -> None:
        self._create_presignature(
            TxKind.CHECK_B0,
            SharedAddressRole.B0_FREEZE,
            [WitnessSlot.Y00],
        )
        self._create_presignature(
            TxKind.CHECK_B0_HAT,
            SharedAddressRole.B0_FREEZE_HAT,
            [WitnessSlot.Y11],
        )
        self._create_presignature(
            TxKind.CHECK_B1,
            SharedAddressRole.B1_FREEZE,
            [WitnessSlot.Y11],
        )
        self._create_presignature(
            TxKind.SWAP_B0,
            SharedAddressRole.B0_CHECK,
            [WitnessSlot.Y00, WitnessSlot.Y0],
            combine=True,
        )
        self._create_presignature(
            TxKind.SWAP_B1,
            SharedAddressRole.B1_CHECK,
            [WitnessSlot.Y11, WitnessSlot.Y1],
            combine=True,
        )

    def _create_presignature(
        self,
        kind: TxKind,
        input_role: SharedAddressRole,
        witness_slots: List[WitnessSlot],
        combine: bool = False,
    ) -> None:
        unsigned = self.templates[kind]
        witness_secrets = [
            self.secrets[slot.holder].witness_secrets[slot]
            for slot in witness_slots
        ]
        holder_secret = add_witnesses(*witness_secrets)
        share0 = self.secrets[Party.P0].shares[input_role]
        share1 = self.secrets[Party.P1].shares[input_role]
        presig = two_party_adaptor_presign(
            unsigned.digest,
            share0,
            share1,
            holder_secret,
            seed=self._seed,
            label=f"presign:{kind.value}".encode(),
        )
        if combine:
            statement = combine_statements(
                compressed_public_key(self.secrets[witness_slots[0].holder].witness_secrets[witness_slots[0]]),
                compressed_public_key(self.secrets[witness_slots[1].holder].witness_secrets[witness_slots[1]]),
            )
        else:
            statement = compressed_public_key(witness_secrets[0])
        if presig.statement != statement:
            raise RuntimeError(f"statement mismatch for {kind.value}")
        self.presignatures[kind] = presig

    def broadcast_freezes(self) -> Tuple[str, str, str]:
        """Freeze Phase: v0_1, v1, then v0_2 in the paper's ordering."""

        if self.lifecycle.phase is LifecyclePhase.SETUP:
            self.lifecycle.begin_freeze()
        tx0 = self._broadcast_single(TxKind.FREEZE_B0, Party.P0)
        tx1 = self._broadcast_single(TxKind.FREEZE_B1, Party.P1)
        tx_hat = self._broadcast_single(TxKind.FREEZE_B0_HAT, Party.P0)
        return tx0, tx1, tx_hat

    def _broadcast_single(self, kind: TxKind, party: Party) -> str:
        unsigned = self.templates[kind]
        signature = schnorr_sign(
            unsigned.digest,
            self._funding_sk(party),
            seed=self._seed,
            label=f"freeze:{kind.value}".encode(),
        )
        txid = self.ledgers[kind.chain].submit(unsigned, signature, confirmed_at=self.now)
        self.lifecycle.record_freeze(kind, party)
        return txid

    def broadcast_checks(self) -> Tuple[str, str, str]:
        """Check Mechanism: Party 0 first, then Party 1's two check txs."""

        check0 = self._broadcast_check_b0()
        hat_check = self._broadcast_check_b0_hat()
        check1 = self._broadcast_check_b1()
        return check0, hat_check, check1

    def _broadcast_check_b0(self) -> str:
        party = Party.P0
        witness = self.secrets[party].witness_secrets[WitnessSlot.Y00]
        txid = self._broadcast_adaptor(TxKind.CHECK_B0, party, [witness], self.now)
        return txid

    def _broadcast_check_b0_hat(self) -> str:
        party = Party.P1
        witness = self.secrets[party].witness_secrets[WitnessSlot.Y11]
        return self._broadcast_adaptor(TxKind.CHECK_B0_HAT, party, [witness], self.now)

    def _broadcast_check_b1(self) -> str:
        party = Party.P1
        witness = self.secrets[party].witness_secrets[WitnessSlot.Y11]
        return self._broadcast_adaptor(TxKind.CHECK_B1, party, [witness], self.now)

    def _broadcast_adaptor(self, kind: TxKind, party: Party, witnesses: List[int], at_time: int) -> str:
        presig = self.presignatures[kind]
        witness = add_witnesses(*witnesses)
        signature = adapt_presignature(presig, witness)
        unsigned = self.templates[kind]
        txid = self.ledgers[kind.chain].submit(unsigned, signature, confirmed_at=at_time)
        disclosed = extract_witness(presig, signature)
        if kind is TxKind.CHECK_B0:
            self.secrets[Party.P1].extracted_witnesses[WitnessSlot.Y00] = disclosed
            self.lifecycle.record_check(kind, party)
        elif kind in (TxKind.CHECK_B0_HAT, TxKind.CHECK_B1):
            self.secrets[Party.P0].extracted_witnesses[WitnessSlot.Y11] = disclosed
            self.lifecycle.record_check(kind, party)
        elif kind in (TxKind.SWAP_B0, TxKind.SWAP_B1):
            self.lifecycle.complete_swap(kind, party, at_time)
        return txid

    def advance(self, target_time: int) -> None:
        if target_time < self.now:
            raise ValueError("time cannot move backwards")
        self.now = target_time

    def force_open_settlement(self, party: Party) -> None:
        slot = WitnessSlot.Y1 if party is Party.P0 else WitnessSlot.Y0
        commitment_id = self._vtd_settlement_id(slot.holder)
        secret = self.vtd.force_open(commitment_id, self.now)
        self.secrets[party].recovered_settlements[slot] = secret
        self.lifecycle.force_settlement(party, self.now)

    def broadcast_swap(self, kind: TxKind, party: Party) -> str:
        expected_owner = self.presig_owner[kind]
        if party != expected_owner:
            raise ValueError(f"{kind.value} must be broadcast by {expected_owner.value}")
        if party is Party.P0:
            slots = (WitnessSlot.Y11, WitnessSlot.Y1)
        else:
            slots = (WitnessSlot.Y00, WitnessSlot.Y0)
        witnesses: List[int] = []
        for slot in slots:
            secret = self.secrets[party].extracted_witnesses.get(slot) or self.secrets[party].recovered_settlements.get(slot)
            if secret is None:
                raise RuntimeError(f"{party.value} is missing witness {slot.value}")
            witnesses.append(secret)
        return self._broadcast_adaptor(kind, party, witnesses, self.now)

    def timeout_refund_hat(self) -> Optional[str]:
        """T0 recovery of the second split-freeze portion on B0."""

        if self.now < self.config.t0:
            raise RuntimeError("hat freeze refund requires T0")
        return self._refund_role(SharedAddressRole.B0_FREEZE_HAT, Party.P0, self.now)

    def timeout_refund_all(self) -> List[str]:
        """T recovery of every remaining shared output on each party's chain."""

        if self.now < self.config.t:
            raise RuntimeError("full timeout recovery requires T")
        txids: List[str] = []
        for role in (
            SharedAddressRole.B0_FREEZE,
            SharedAddressRole.B0_FREEZE_HAT,
            SharedAddressRole.B0_CHECK,
        ):
            txid = self._refund_role(role, Party.P0, self.now)
            if txid:
                txids.append(txid)
        for role in (
            SharedAddressRole.B1_FREEZE,
            SharedAddressRole.B1_CHECK,
        ):
            txid = self._refund_role(role, Party.P1, self.now)
            if txid:
                txids.append(txid)
        return txids

    def _refund_role(self, role: SharedAddressRole, party: Party, at_time: int) -> Optional[str]:
        if self.addresses is None:
            raise RuntimeError("address book is not ready")
        if role.owner != party:
            raise ValueError(f"{role.value} is refunded by {role.owner.value}")
        ledger = self.ledgers[role.chain]
        address = self.addresses.shared[role]
        balance = ledger.balance(address)
        if balance == 0:
            return None

        commitment_id = self._vtd_refund_id(role)
        counterparty_share = self.vtd.force_open(commitment_id, at_time)
        self.secrets[party].recovered_key_shares[role] = counterparty_share
        own_share = self.secrets[party].shares[role]
        full_key = (own_share + counterparty_share) % CURVE_N
        kind = self._refund_kind(role)
        unsigned = make_unsigned(kind, self.config, self.addresses, amount=balance)
        signature = schnorr_sign(
            unsigned.digest,
            full_key,
            seed=self._seed,
            label=f"refund:{role.value}".encode(),
        )
        txid = ledger.submit(unsigned, signature, confirmed_at=at_time)
        self.lifecycle.begin_timeout(party, at_time)
        self.lifecycle.record_refund(kind, party, at_time)
        return txid

    @staticmethod
    def _refund_kind(role: SharedAddressRole) -> TxKind:
        mapping = {
            SharedAddressRole.B0_FREEZE: TxKind.REFUND_B0_FREEZE,
            SharedAddressRole.B0_FREEZE_HAT: TxKind.REFUND_B0_HAT,
            SharedAddressRole.B0_CHECK: TxKind.REFUND_B0_CHECK,
            SharedAddressRole.B1_FREEZE: TxKind.REFUND_B1_FREEZE,
            SharedAddressRole.B1_CHECK: TxKind.REFUND_B1_CHECK,
        }
        return mapping[role]

    def run_honest_swap(self) -> SwapResult:
        """Execute the complete happy path."""

        self.run_setup()
        self.broadcast_freezes()
        self.broadcast_checks()
        self.advance(self.config.t1)
        self.force_open_settlement(Party.P0)
        self.force_open_settlement(Party.P1)
        self.broadcast_swap(TxKind.SWAP_B1, Party.P0)
        self.broadcast_swap(TxKind.SWAP_B0, Party.P1)
        self.lifecycle.close()
        return self.result()

    def run_timeout_before_check(self) -> SwapResult:
        """Freeze everything, then recover through VTD at T0 and T."""

        self.run_setup()
        self.broadcast_freezes()
        self.advance(self.config.t0)
        self.timeout_refund_hat()
        self.advance(self.config.t)
        self.timeout_refund_all()
        self.lifecycle.close()
        return self.result()

    def run_timeout_after_check(self) -> SwapResult:
        """Complete the checks, then let both parties refund at T."""

        self.run_setup()
        self.broadcast_freezes()
        self.broadcast_checks()
        self.advance(self.config.t0)
        self.timeout_refund_hat()
        self.advance(self.config.t)
        self.timeout_refund_all()
        self.lifecycle.close()
        return self.result()

    def result(self) -> SwapResult:
        return SwapResult(
            session_id=self.config.swap_id,
            ledger_b0=self.ledgers[ChainId.B0],
            ledger_b1=self.ledgers[ChainId.B1],
            lifecycle=self.lifecycle,
            tx_count=len(self.ledgers[ChainId.B0].transactions) + len(self.ledgers[ChainId.B1].transactions),
        )


def run_honest_swap(config: SwapConfig) -> SwapResult:
    return LiberSwapSession(config).run_honest_swap()


def run_timeout_before_check(config: SwapConfig) -> SwapResult:
    return LiberSwapSession(config).run_timeout_before_check()


def run_timeout_after_check(config: SwapConfig) -> SwapResult:
    return LiberSwapSession(config).run_timeout_after_check()

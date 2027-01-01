import unittest

from liberswap.off_chain_communication import (
    AddressBookPayload,
    AddressMessageBuilder,
    FramedMessage,
    InMemoryMessageBus,
    LIBERSWAP_PRESIGN_CLASS,
    LIBERSWAP_SETUP_CLASS,
    LIBERSWAP_VTD_CLASS,
    InitPresignRequest,
    KeySharePayload,
    LiberSwapOffChainMessage,
    LiberSwapSetupMessageType,
    PreSignMessageBuilder,
    PreSignMessageType,
    PresignedTransactionPayload,
    SetupReadyPayload,
    SignaturePayload,
    SwapSetupInitPayload,
    VTDCommitPayload,
    VTDDisclosurePayload,
    VTDInitPayload,
    VTDMessageBuilder,
    VTDMessageType,
    VTDVerificationPayload,
    decode_presign_payload,
    decode_setup_payload,
    decode_vtd_payload,
)
from liberswap.vtd import CommitmentKind, TimedCommitment


def pubkey(value: int) -> str:
    return f"02{value:064x}"


def shared_pubkeys() -> dict:
    roles = (
        "b0_freeze",
        "b0_freeze_hat",
        "b0_check",
        "b1_freeze",
        "b1_check",
    )
    return {role: pubkey(index + 1) for index, role in enumerate(roles)}


def key_share_payload(swap_id: str = "swap-1") -> KeySharePayload:
    return KeySharePayload(
        swap_id=swap_id,
        party="P0",
        shared_pubkeys=shared_pubkeys(),
        witness_pubkeys={"y00": pubkey(11), "y0": pubkey(12)},
        receive_address=pubkey(100),
    )


def timed_commitment(swap_id: str = "swap-1") -> TimedCommitment:
    return TimedCommitment(
        commitment_id=f"{swap_id}:refund:b0_freeze",
        kind=CommitmentKind.KEY_SHARE,
        committer="P1",
        receiver="P0",
        role_label="b0_freeze",
        public_parameter=pubkey(77),
        release_time=300,
        commitment="ab" * 32,
        proof={"algorithm": "reference-binding-placeholder", "blinding": "abcd"},
    )


class FrameTransportTests(unittest.TestCase):
    def test_header_and_round_trip(self):
        payload = b'{"swap_id":"swap-1"}'
        original = FramedMessage(
            msg_type=7,
            payload=payload,
            msg_class=LIBERSWAP_PRESIGN_CLASS,
        )
        wire = original.encode()
        self.assertEqual(len(wire), 8 + len(payload))
        self.assertEqual(int.from_bytes(wire[0:2], "big"), LIBERSWAP_PRESIGN_CLASS)
        self.assertEqual(int.from_bytes(wire[2:6], "big"), len(payload) + 2)
        self.assertEqual(int.from_bytes(wire[6:8], "big"), 7)
        self.assertEqual(wire[8:], payload)
        self.assertEqual(FramedMessage.decode(wire), original)

    def test_short_frame_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "too short"):
            FramedMessage.decode(b"\x00\x01")

    def test_truncated_frame_is_rejected(self):
        wire = FramedMessage(
            msg_type=1,
            payload=b"123456789",
            msg_class=LIBERSWAP_VTD_CLASS,
        ).encode()
        with self.assertRaisesRegex(ValueError, "length mismatch"):
            FramedMessage.decode(wire[:-3])

    def test_in_memory_bus_routes_and_dedupes(self):
        bus = InMemoryMessageBus()
        frame = FramedMessage(
            msg_type=1,
            payload=b"hello",
            msg_class=LIBERSWAP_VTD_CLASS,
            sender="P0",
            receiver="P1",
        )
        first_id = bus.send(frame)
        second_id = bus.send(frame)
        self.assertEqual(first_id, second_id)
        received = bus.receive("P1", timeout=0.1)
        self.assertEqual(received.payload, b"hello")
        self.assertIsNone(bus.receive("P1", timeout=0.1))


class EnvelopeTests(unittest.TestCase):
    def test_envelope_survives_liber_swap_frame(self):
        original = AddressMessageBuilder.key_share(
            key_share_payload(),
            sender="P0",
            receiver="P1",
        )
        wire = original.frame().encode()
        restored = LiberSwapOffChainMessage.from_frame(FramedMessage.decode(wire))
        self.assertEqual(restored, original)
        self.assertEqual(int(restored.msg_class), LIBERSWAP_SETUP_CLASS)
        self.assertEqual(int(restored.msg_type), int(LiberSwapSetupMessageType.KEY_SHARE))

    def test_binding_validation(self):
        message = PreSignMessageBuilder.ready(
            swap_id="swap-1",
            sender="P0",
            receiver="P1",
        )
        self.assertEqual(message.binding_id(), "swap-1")
        with self.assertRaisesRegex(ValueError, "expected"):
            message.require_binding("swap-2")


class AddressMessageTests(unittest.TestCase):
    def test_round_trips_all_setup_payloads(self):
        setup = SwapSetupInitPayload(
            swap_id="swap-1",
            party_one_id="P0",
            party_two_id="P1",
            chain0="B0",
            chain1="B1",
            amounts={"v0_1": 60, "v0_2": 40, "v1": 100},
            deadlines={"t0": 100, "t1": 200, "t": 300},
        )
        cases = [
            (
                AddressMessageBuilder.init_swap(setup, "P0", "P1"),
                setup,
                int(LiberSwapSetupMessageType.INIT_SWAP),
            ),
            (
                AddressMessageBuilder.key_share(key_share_payload(), "P0", "P1"),
                key_share_payload(),
                int(LiberSwapSetupMessageType.KEY_SHARE),
            ),
            (
                AddressMessageBuilder.address_book(
                    AddressBookPayload(
                        swap_id="swap-1",
                        funding={"P0": pubkey(1), "P1": pubkey(2)},
                        receiving={"P0": pubkey(3), "P1": pubkey(4)},
                        shared=shared_pubkeys(),
                    ),
                    "P0",
                    "P1",
                ),
                AddressBookPayload(
                    swap_id="swap-1",
                    funding={"P0": pubkey(1), "P1": pubkey(2)},
                    receiving={"P0": pubkey(3), "P1": pubkey(4)},
                    shared=shared_pubkeys(),
                ),
                int(LiberSwapSetupMessageType.ADDRESS_BOOK),
            ),
            (
                AddressMessageBuilder.setup_ready(
                    SetupReadyPayload(swap_id="swap-1", role="P0"),
                    "P0",
                    "P1",
                ),
                SetupReadyPayload(swap_id="swap-1", role="P0"),
                int(LiberSwapSetupMessageType.SETUP_READY),
            ),
        ]
        for message, expected, msg_type in cases:
            restored = LiberSwapOffChainMessage.from_frame(
                FramedMessage.decode(message.frame().encode())
            )
            decoded = decode_setup_payload(restored)
            self.assertEqual(decoded, expected)
            self.assertEqual(int(restored.msg_type), msg_type)

    def test_wrong_class_is_rejected(self):
        message = PreSignMessageBuilder.ready("swap-1", "P0", "P1")
        with self.assertRaisesRegex(ValueError, "setup-class"):
            decode_setup_payload(message)

    def test_witness_slot_ownership_is_enforced(self):
        payload = key_share_payload()
        with self.assertRaisesRegex(ValueError, "witness keys"):
            KeySharePayload(
                swap_id=payload.swap_id,
                party="P0",
                shared_pubkeys=payload.shared_pubkeys,
                witness_pubkeys={"y11": pubkey(99), "y1": pubkey(98)},
                receive_address=payload.receive_address,
            )


class VTDMessageTests(unittest.TestCase):
    def test_commit_message_round_trip(self):
        record = timed_commitment()
        message = VTDMessageBuilder.commit(
            record,
            sender="P1",
            receiver="P0",
            session_id="swap-1",
        )
        restored = LiberSwapOffChainMessage.from_frame(
            FramedMessage.decode(message.frame().encode())
        )
        self.assertEqual(int(restored.msg_class), LIBERSWAP_VTD_CLASS)
        self.assertEqual(int(restored.msg_type), int(VTDMessageType.VTD_COMMIT))
        payload = decode_vtd_payload(restored)
        self.assertIsInstance(payload, VTDCommitPayload)
        self.assertEqual(payload.session_id, "swap-1")
        self.assertEqual(payload.to_record(), record)
        self.assertEqual(payload.commitment_id, "swap-1:refund:b0_freeze")

    def test_vtd_round_trips(self):
        init_payload = VTDInitPayload(
            session_id="swap-1",
            lambda_param=256,
            time_parameter=1000,
            participant_count=2,
            threshold=2,
        )
        verification = VTDVerificationPayload(
            session_id="swap-1",
            commitment_id="swap-1:refund:b0_freeze",
            verified=True,
        )
        disclosure = VTDDisclosurePayload(
            session_id="swap-1",
            commitment_id="swap-1:settlement:P0",
            secret="0b" * 32,
            released_at=200,
        )
        cases = [
            (VTDMessageBuilder.init_vtd("swap-1", "P0", "P1"), init_payload, VTDMessageType.INIT_VTD),
            (VTDMessageBuilder.ready("swap-1", "P1", "P0"), None, VTDMessageType.VTD_READY),
            (
                VTDMessageBuilder.verify(
                    "swap-1",
                    "swap-1:refund:b0_freeze",
                    "P0",
                    "P1",
                    verified=True,
                ),
                verification,
                VTDMessageType.VTD_VERIFY,
            ),
            (
                VTDMessageBuilder.disclosure(disclosure, "P1", "P0"),
                disclosure,
                VTDMessageType.DISCLOSURE,
            ),
            (VTDMessageBuilder.cancel("swap-1", "P1", "P0"), None, VTDMessageType.CANCELLATION),
        ]
        for message, expected, msg_type in cases:
            restored = LiberSwapOffChainMessage.from_frame(
                FramedMessage.decode(message.frame().encode())
            )
            self.assertEqual(int(restored.msg_type), int(msg_type))
            decoded = decode_vtd_payload(restored)
            if expected is not None:
                self.assertEqual(decoded, expected)

    def test_commit_sender_must_match_committer(self):
        with self.assertRaisesRegex(ValueError, "committer"):
            VTDMessageBuilder.commit(
                timed_commitment(),
                sender="P0",
                receiver="P0",
            )

    def test_wrong_vtd_class_is_rejected(self):
        message = PreSignMessageBuilder.ready("swap-1", "P0", "P1")
        with self.assertRaisesRegex(ValueError, "VTD-class"):
            decode_vtd_payload(message)


class PreSignMessageTests(unittest.TestCase):
    def test_init_and_ready_round_trip(self):
        request = InitPresignRequest(
            swap_id="swap-1",
            party_one_id="P0",
            party_two_id="P1",
            coin_pair="ETH-ETH",
            chain0="B0",
            chain1="B1",
        )
        for message, expected_type in (
            (
                PreSignMessageBuilder.init_presign(request, "P0", "P1"),
                PreSignMessageType.INIT_PRESIGN,
            ),
            (
                PreSignMessageBuilder.ready("swap-1", "P1", "P0"),
                PreSignMessageType.PRESIGN_READY,
            ),
        ):
            restored = LiberSwapOffChainMessage.from_frame(
                FramedMessage.decode(message.frame().encode())
            )
            self.assertEqual(int(restored.msg_class), LIBERSWAP_PRESIGN_CLASS)
            self.assertEqual(int(restored.msg_type), int(expected_type))
            decoded = decode_presign_payload(restored)
            if expected_type is PreSignMessageType.INIT_PRESIGN:
                self.assertEqual(decoded, request)

    def test_presigned_transaction_round_trip(self):
        payload = PresignedTransactionPayload(
            swap_id="swap-1",
            chain="B0",
            tx_kind="check_b0",
            transaction_object={
                "kind": "check_b0",
                "from_address": pubkey(1),
                "to_address": pubkey(2),
                "amount": 60,
            },
            key_share_payload={"scheme": "Schnorr", "public_share": pubkey(3)},
            pre_signature_payload={"r_hex": "aa", "s_prime_hex": "bb"},
            signature_scheme="Schnorr",
        )
        message = PreSignMessageBuilder.presigned_transaction(payload, "P1", "P0")
        restored = LiberSwapOffChainMessage.from_frame(
            FramedMessage.decode(message.frame().encode())
        )
        self.assertEqual(
            decode_presign_payload(restored),
            payload,
        )
        self.assertEqual(int(restored.msg_type), int(PreSignMessageType.PRESIGNED_TRANSACTION))

    def test_signature_and_ack_round_trip(self):
        signature = SignaturePayload(
            swap_id="swap-1",
            chain="B0",
            tx_kind="check_b0",
            signature_payload={"r_hex": "cc", "s_hex": "dd"},
        )
        original_signature = PreSignMessageBuilder.signature(signature, "P1", "P0")
        restored = LiberSwapOffChainMessage.from_frame(
            FramedMessage.decode(original_signature.frame().encode())
        )
        self.assertEqual(decode_presign_payload(restored), signature)

        ack = PreSignMessageBuilder.signature_ack(
            swap_id="swap-1",
            original_msg_id=original_signature.msg_id,
            sender="P0",
            receiver="P1",
        )
        restored_ack = LiberSwapOffChainMessage.from_frame(
            FramedMessage.decode(ack.frame().encode())
        )
        decoded_ack = decode_presign_payload(restored_ack)
        self.assertEqual(decoded_ack["swap_id"], "swap-1")
        self.assertEqual(decoded_ack["original_msg_id"], original_signature.msg_id)

    def test_malformed_payload_is_rejected(self):
        message = LiberSwapOffChainMessage(
            msg_type=int(PreSignMessageType.INIT_PRESIGN),
            msg_id="swap-1:presign:init:1",
            sender="P0",
            receiver="P1",
            payload="not-json",
            msg_class=LIBERSWAP_PRESIGN_CLASS,
        )
        with self.assertRaisesRegex(ValueError, "invalid"):
            decode_presign_payload(message)


if __name__ == "__main__":
    unittest.main()

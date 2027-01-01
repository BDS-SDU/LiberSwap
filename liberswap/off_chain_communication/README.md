# Off-Chain Communication Layer

This package defines the wire messages exchanged before and during a
LiberSwap. It is standalone and depends only on the Python standard library.

## Responsibilities

- Encode and decode LiberSwap swap setup, shared-address, pre-sign, and VTD
  messages.
- Preserve swap identity, sender, receiver, timestamp, and replay nonce.
- Frame payloads with a compact LiberSwap byte header.
- Keep cryptographic payloads as JSON strings/objects so native Rust/C++
  output can be carried without changing the wire schema.

## Message Classes

The frame layout is:

```text
2 bytes msg_class | 4 bytes length | 2 bytes msg_type | payload
```

The length field counts `len(payload) + 2`. Reserved classes:

- `LIBERSWAP_PRESIGN_CLASS` (`0x4F43`): pre-sign rounds.
- `LIBERSWAP_VTD_CLASS` (`0x5654`): VTD rounds.
- `LIBERSWAP_SETUP_CLASS` (`0x4C53`): setup, key-share, and shared-address
  exchanges.

## Files

- `transport.py`: `FramedMessage`, encode/decode, and `InMemoryMessageBus`.
- `messages.py`: transport-neutral `LiberSwapOffChainMessage` envelope.
- `addresses.py`: swap init, public key-share, address book, and setup-ready
  payloads.
- `presign.py`: init/ready, presigned transaction, signature, and ack payloads.
- `vtd.py`: VTD init/ready, public commitment, verification, disclosure, and
  cancellation payloads.

## Usage

```python
from liberswap.off_chain_communication import (
    AddressMessageBuilder,
    FramedMessage,
    KeySharePayload,
    LiberSwapOffChainMessage,
    decode_setup_payload,
)

payload = KeySharePayload(
    swap_id="swap-1",
    party="P0",
    shared_pubkeys={...},   # one compressed pubkey per b0/b1 role
    witness_pubkeys={"y00": "...", "y0": "..."},
    receive_address="...",
)
message = AddressMessageBuilder.key_share(payload, sender="P0", receiver="P1")
wire = message.frame().encode()
restored = LiberSwapOffChainMessage.from_frame(FramedMessage.decode(wire))
assert decode_setup_payload(restored) == payload
```

`InMemoryMessageBus` routes frames by receiver and refuses duplicate frame
hashes, which is sufficient for local protocol tests. A deployment can carry
the same frame bytes over any authenticated transport.

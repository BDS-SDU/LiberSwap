# Adaptor-Signature Protocol

The paper instantiates LiberSwap with Schnorr or ECDSA adaptor signatures.
`liberswap/ec.py` contains a dependency-free Schnorr reference implementation
of the required operations:

- joint shared key (`P = P0 + P1`);
- `pSign` over a transaction digest and statement `Y`;
- `pVf`;
- `Adapt` with a witness;
- `Ext` from a broadcast signature.

The engine calls `two_party_adaptor_presign` with both shares. This is a
single-process reference abstraction of `Gamma_AS` that reconstructs the
joint key, so it is intended only for protocol tests.  For distributed
deployments the same round structure is provided by the native Rust source in
`rust_crate/` (`two-party-adaptor`). That crate implements two-party key
generation and the ECDSA/Schnorr adaptor pre-signature rounds as
`party_one`/`party_two` round functions whose messages are serde-serialisable;
it is a standalone secp256k1 crate.

The command-line exporter under `rust_crate/src/bin/` provides the
`keygen`, `presign`, `adapt`, and `extract` data needed by an external
process boundary.

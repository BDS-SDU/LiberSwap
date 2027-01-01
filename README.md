# LiberSwap

This repository contains the standalone reference implementation and component
tests for the paper *LiberSwap: Unraveling Unilateral Optionality Attacks in
Universal Atomic Cross-Chain Swaps*.

The Python reference package depends only on the Python standard library.
Optional native implementations are released as source under
`liberswap/protocol/rust_crate/` and `liberswap/vtd/native/`.

## Hardware

The paper's off-chain evaluation used the following machines. These
specifications describe the evaluation environment.

| System | CPU | RAM | Storage |
| --- | --- | --- | --- |
| Ubuntu 22.04 virtual machine | 8 vCPUs | 8 GB | 60 GB allocated |
| Windows 11 | Intel Core i7 at 2.9 GHz (x86-64) | 16 GB | Not reported |

The offline Python example runs in a single process with two in-memory ledgers.

## Build and Install

The following package commands target Ubuntu 22.04 LTS. The Python package
requires Python 3.8 or newer and uses only the standard library at runtime.
Run the commands from the repository root.

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

To build the optional native components, install the GNU build tools and the
GMP and OpenSSL development libraries. The C++ component requires a compiler
with C++11 support. For the Rust component, install stable Rust and Cargo
using [rustup](https://rustup.rs/).

```bash
sudo apt-get install -y build-essential libgmp-dev libssl-dev
rustup toolchain install stable
cargo +stable build --locked --manifest-path liberswap/protocol/rust_crate/Cargo.toml
make -C liberswap/vtd/native
```

Cargo uses the versions in the crate's `Cargo.lock`. The C++ build produces
`liberswap/vtd/native/lib/libvtd.a`.

## Configure and Run

The offline example defines amounts, deadlines, and the seed in
[`examples/run_swap.py`](examples/run_swap.py). Run it from the repository
root.

```bash
python examples/run_swap.py
```

```text
phase: closed
B0 shared-address balances: {'b0_freeze': 0, 'b0_freeze_hat': 0, 'b0_check': 0}
B1 shared-address balances: {'b1_freeze': 0, 'b1_check': 0}
confirmed transactions: 8
```

The shared addresses are empty after settlement. Party 1 receives 100 units on
`B0` and Party 0 receives 100 units on `B1`.

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite covers adaptor pre-signing, adaptation, witness extraction, lifecycle
ordering, settlement timing, timeout refunds, and off-chain message
serialization.

## Protocol Flow

1. Setup prepares joint shared addresses, adaptor pre-signatures, and timed
   commitments off-chain.
2. Freeze confirms both funding transactions before the split-freeze
   transaction is broadcast.
3. Check moves freeze outputs to check addresses and makes the corresponding
   adaptor witnesses publicly extractable.
4. Complete or timeout releases settlement commitments at `T1`. An abandoned
   swap force-opens key-share commitments at `T0` and `T`, allowing each party
   to refund its own funds.

`engine.py` and `ec.py` form the executable reference model. The Rust crate
contains the native two-party adaptor-signature rounds, and the C++ tree
contains the native timed-disclosure backend.

## Native Component Tests

```bash
cargo +stable test --locked --manifest-path liberswap/protocol/rust_crate/Cargo.toml
make -C liberswap/vtd/native test
```

## Live EVM Tests

The paper's testnet pair is Sepolia (`B0`) and Polygon Amoy (`B1`). The
chain-layer smoke test uses RPC access to those networks. Transfer tests also
require funded testnet accounts. From the repository root, install the extra
dependencies and check connectivity:

```bash
python -m pip install -r on_chain_test/requirements.txt
python on_chain_test/evm_chain_test.py --chain sepolia --rpc-test
python on_chain_test/evm_chain_test.py --chain polygon --rpc-test
```

See the [testnet instructions](on_chain_test/README.md) for RPC overrides,
account creation, funding, and transfer batches. The batch output reports
confirmation latency, throughput, and gas use. This repository's offline
example, native component tests, and testnet smoke tests exercise individual
parts of the implementation. The paper's off-chain measurements used an
additional two-party P2P setup.

## License

This project is distributed under the [GNU General Public License, version 3
or later](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) for
upstream attribution.

This is experimental research code and should be reviewed carefully before use in further development or deployment.

Copyright 2025-2027, Yihao Guo, GPL-3.0-or-later.

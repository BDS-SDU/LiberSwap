# LiberSwap Live EVM Chain Test

This directory contains a live-network smoke test for the two EVM testnets
used by the LiberSwap evaluation:

- `sepolia` (Sepolia, chain ID `11155111`) is the paper's `B0` chain.
- `polygon` (Polygon Amoy, chain ID `80002`) is the paper's `B1` chain.

LiberSwap's on-chain transaction templates are ordinary account-to-account
transfers on an EVM-compatible chain.  The test therefore validates the chain
layer those templates depend on: RPC reachability and chain identity, testnet
account creation and balance queries, native-transfer submission, receipt
confirmation latency, throughput, and actual gas cost.

The account files and any private keys created here are local testnet
materials only and are not committed.

## Install

Run these commands from the repository root with the project's virtual
environment activated. The following examples use `on_chain_test/` as the
working directory.

```bash
cd on_chain_test
python -m pip install -r requirements.txt
```

## RPC connectivity

```bash
python evm_chain_test.py --chain sepolia --rpc-test
python evm_chain_test.py --chain polygon --rpc-test
```

The default RPC endpoint lists can be overridden with `--rpc` or with the
`SEPOLIA_RPC_URL` and `POLYGON_AMOY_RPC_URL` environment variables.

## Accounts

```bash
python evm_chain_test.py --chain sepolia --new --new-count 5
python evm_chain_test.py --chain polygon --new --new-count 5
python evm_chain_test.py --chain sepolia --list
python evm_chain_test.py --chain polygon --balance 1
```

Accounts are stored in `sepolia_accounts.json` and `polygon_amoy_accounts.json`
next to this README.  Fund the newly created testnet addresses before sending
transfers.  Use `--accounts-file` to point at an existing account table.
For a custom filename inside this directory, use the `*_accounts.json`
pattern so Git ignores the table. These files contain testnet private keys.

## Transfers and summary

```bash
python evm_chain_test.py --chain sepolia --send --index 1 --to-indexes 2,3 --count 6 --amount 0.0001
python evm_chain_test.py --chain polygon --send --index 1 --count 4 --amount 0.0001
```

The batch first submits every transaction with a pre-assigned nonce and then
waits for receipts.  The final summary reports submission-phase latency,
confirmation latency, submission/confirmed/successful throughput, and total
gas cost in the native testnet token.

## Note

This is a chain-layer test, not a substitute for the reference and unit
test suites under `tests/`.  Off-chain setup, adaptor signatures, VTD
commitments, and the protocol lifecycle are exercised by those tests without
testnet funds.

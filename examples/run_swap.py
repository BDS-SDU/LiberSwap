"""Run the LiberSwap happy path and print both ledger summaries."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from liberswap import ChainId, Party, SharedAddressRole, SwapConfig
from liberswap.engine import LiberSwapSession


def main() -> None:
    config = SwapConfig(
        swap_id="example-swap",
        v0_1=60,
        v0_2=40,
        v1=100,
        t0=100,
        t1=200,
        t=300,
        seed=1,
    )
    session = LiberSwapSession(config)
    result = session.run_honest_swap()
    print("phase:", result.lifecycle.phase.value)
    shared = session.addresses.shared
    print(
        "B0 shared-address balances:",
        {role.value: result.ledger_b0.balance(shared[role]) for role in SharedAddressRole if role.chain is ChainId.B0},
    )
    print(
        "B1 shared-address balances:",
        {role.value: result.ledger_b1.balance(shared[role]) for role in SharedAddressRole if role.chain is ChainId.B1},
    )
    print("confirmed transactions:", result.tx_count)


if __name__ == "__main__":
    main()

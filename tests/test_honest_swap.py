import unittest

from liberswap import ChainId, Party, SharedAddressRole, SwapConfig, TxKind
from liberswap.engine import LiberSwapSession


def make_config(swap_id="honest-swap"):
    return SwapConfig(swap_id, v0_1=60, v0_2=40, v1=100, t0=100, t1=200, t=300, seed=7)


class HonestSwapTests(unittest.TestCase):
    def test_full_happy_path_settles_both_ledgers(self):
        session = LiberSwapSession(make_config())
        result = session.run_honest_swap()

        addresses = session.addresses
        self.assertEqual(
            result.ledger_b0.balance(addresses.receiving[Party.P1]),
            100,
        )
        self.assertEqual(result.ledger_b1.balance(addresses.receiving[Party.P0]), 100)
        self.assertEqual(result.ledger_b0.balance(addresses.funding[Party.P0]), 0)
        self.assertEqual(result.ledger_b1.balance(addresses.funding[Party.P1]), 0)
        for role in SharedAddressRole:
            self.assertEqual(
                result.ledger_b0.balance(addresses.shared[role])
                + result.ledger_b1.balance(addresses.shared[role]),
                0,
            )
        self.assertEqual(result.lifecycle.completed_swaps, {"swap_b0", "swap_b1"})
        self.assertEqual(result.lifecycle.settlement_forced, {Party.P0, Party.P1})

    def test_no_party_can_complete_before_t1(self):
        session = LiberSwapSession(make_config("pre-t1"))
        session.run_setup()
        session.broadcast_freezes()
        session.broadcast_checks()
        session.advance(make_config("pre-t1").t1 - 1)

        with self.assertRaisesRegex(RuntimeError, "missing witness"):
            session.broadcast_swap(TxKind.SWAP_B1, Party.P0)
        with self.assertRaisesRegex(Exception, "releases at"):
            session.force_open_settlement(Party.P0)

    def test_independent_completion_after_t1(self):
        session = LiberSwapSession(make_config("independent"))
        session.run_setup()
        session.broadcast_freezes()
        session.broadcast_checks()
        session.advance(200)
        session.force_open_settlement(Party.P0)
        session.force_open_settlement(Party.P1)

        # The two claiming transactions are independent: P0 may claim B1 first.
        session.broadcast_swap(TxKind.SWAP_B1, Party.P0)
        self.assertEqual(
            session.ledgers[ChainId.B1].balance(session.addresses.receiving[Party.P0]),
            100,
        )


if __name__ == "__main__":
    unittest.main()

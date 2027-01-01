import unittest

from liberswap import Party, SharedAddressRole, SwapConfig, TxKind
from liberswap.engine import LiberSwapSession


def make_config(swap_id="timeout-swap"):
    return SwapConfig(swap_id, v0_1=60, v0_2=40, v1=100, t0=100, t1=200, t=300, seed=9)


class TimeoutRefundTests(unittest.TestCase):
    def assert_funds_return_to_owners(self, session, result):
        addresses = session.addresses
        self.assertEqual(
            result.ledger_b0.balance(addresses.funding[Party.P0]),
            session.config.total0,
        )
        self.assertEqual(
            result.ledger_b1.balance(addresses.funding[Party.P1]),
            session.config.v1,
        )
        for role in SharedAddressRole:
            self.assertEqual(session.ledgers[role.chain].balance(addresses.shared[role]), 0)
        self.assertEqual(result.lifecycle.completed_swaps, set())

    def test_timeout_before_check_restores_funds(self):
        session = LiberSwapSession(make_config("before-check"))
        result = session.run_timeout_before_check()
        self.assert_funds_return_to_owners(session, result)

    def test_timeout_after_check_restores_funds(self):
        session = LiberSwapSession(make_config("after-check"))
        result = session.run_timeout_after_check()
        self.assert_funds_return_to_owners(session, result)
        self.assertEqual(
            {item for item in session.lifecycle.observed_checks},
            {TxKind.CHECK_B0, TxKind.CHECK_B0_HAT, TxKind.CHECK_B1},
        )

    def test_t0_hat_refund_requires_deadline(self):
        session = LiberSwapSession(make_config("early"))
        session.run_setup()
        session.broadcast_freezes()
        session.advance(99)
        with self.assertRaises(RuntimeError):
            session.timeout_refund_hat()


if __name__ == "__main__":
    unittest.main()

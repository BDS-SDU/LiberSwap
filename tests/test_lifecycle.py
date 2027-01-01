import unittest

from liberswap import Party, SharedAddressRole, SwapConfig, TxKind
from liberswap.engine import LiberSwapSession
from liberswap.lifecycle import LiberSwapLifecycle


def config():
    return SwapConfig("lifecycle", 60, 40, 100, 100, 200, 300, seed=11)


class LifecycleTests(unittest.TestCase):
    def test_split_freeze_order_is_enforced(self):
        lifecycle = LiberSwapLifecycle(config())
        lifecycle.setup_complete()
        lifecycle.begin_freeze()
        lifecycle.record_freeze(TxKind.FREEZE_B0, Party.P0)
        with self.assertRaisesRegex(ValueError, "only after Party 1"):
            lifecycle.record_freeze(TxKind.FREEZE_B0_HAT, Party.P0)

    def test_check_order_is_enforced(self):
        lifecycle = LiberSwapLifecycle(config())
        lifecycle.setup_complete()
        lifecycle.begin_freeze()
        for kind, party in (
            (TxKind.FREEZE_B0, Party.P0),
            (TxKind.FREEZE_B1, Party.P1),
            (TxKind.FREEZE_B0_HAT, Party.P0),
        ):
            lifecycle.record_freeze(kind, party)
        with self.assertRaisesRegex(ValueError, "follow Party 0"):
            lifecycle.record_check(TxKind.CHECK_B1, Party.P1)

    def test_settlement_requires_t1(self):
        lifecycle = LiberSwapLifecycle(config())
        lifecycle.setup_complete()
        with self.assertRaisesRegex(ValueError, "T1"):
            lifecycle.force_settlement(Party.P0, 199)

    def test_engine_lifecycle_reports_phases(self):
        session = LiberSwapSession(config())
        session.run_honest_swap()
        description = session.lifecycle.describe()
        self.assertEqual(description["completed_swaps"], ["swap_b0", "swap_b1"])
        self.assertEqual(description["settlement_forced"], ["P0", "P1"])


if __name__ == "__main__":
    unittest.main()

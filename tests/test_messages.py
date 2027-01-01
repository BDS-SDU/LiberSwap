import unittest

from liberswap import messages


class MessageTests(unittest.TestCase):
    def test_message_round_trip(self):
        original = messages.MessageBuilder.init_swap(
            "swap-1",
            "P0",
            "P1",
            amounts={"v0_1": 60, "v0_2": 40, "v1": 100},
            deadlines={"t0": 100, "t1": 200, "t": 300},
        )
        restored = messages.LiberSwapMessage.from_bytes(original.to_bytes())
        self.assertEqual(restored, original)
        self.assertEqual(restored.msg_type, messages.LiberSwapMessageType.INIT)


if __name__ == "__main__":
    unittest.main()

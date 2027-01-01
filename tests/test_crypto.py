import unittest

from liberswap import ec


class SchnorrAdaptorTests(unittest.TestCase):
    def test_sign_and_verify(self):
        private_key = 42
        public_key = ec.compressed_public_key(private_key)
        message = b"freeze-b0"
        signature = ec.schnorr_sign(message, private_key, seed=b"seed", label=b"unit")

        self.assertTrue(ec.schnorr_verify(public_key, message, signature))
        self.assertFalse(ec.schnorr_verify(public_key, b"other", signature))

    def test_presign_adapt_extract(self):
        message = b"check-b0"
        share0 = 10
        share1 = 13
        public_key = ec.pubkey_hex(share0 + share1)
        witness = 9
        presig = ec.two_party_adaptor_presign(
            message,
            share0,
            share1,
            witness,
            seed=b"unit-seed",
            label=b"unit",
        )

        self.assertTrue(ec.verify_presignature(ec.hex_to_pubkey(public_key), message, presig))
        signature = ec.adapt_presignature(presig, witness)
        self.assertTrue(ec.schnorr_verify(ec.hex_to_pubkey(public_key), message, signature))
        self.assertEqual(ec.extract_witness(presig, signature), witness)

    def test_wrong_witness_is_rejected(self):
        message = b"check-b1"
        presig = ec.two_party_adaptor_presign(
            message,
            11,
            17,
            5,
            seed=b"unit-seed",
            label=b"unit",
        )
        with self.assertRaises(ValueError):
            ec.adapt_presignature(presig, 6)

    def test_combined_witness_composability(self):
        message = b"swap-b0"
        shares = (8, 21)
        public_key = ec.pubkey_hex(sum(shares))
        y00 = 7
        y0 = 11
        combined_witness = ec.add_witnesses(y00, y0)
        presig = ec.two_party_adaptor_presign(
            message,
            shares[0],
            shares[1],
            combined_witness,
            seed=b"unit-seed",
            label=b"combined",
        )

        self.assertEqual(
            presig.statement,
            ec.combine_statements(ec.compressed_public_key(y00), ec.compressed_public_key(y0)),
        )
        signature = ec.adapt_presignature(presig, combined_witness)
        self.assertTrue(ec.schnorr_verify(ec.hex_to_pubkey(public_key), message, signature))
        self.assertEqual(ec.extract_witness(presig, signature), combined_witness)


if __name__ == "__main__":
    unittest.main()

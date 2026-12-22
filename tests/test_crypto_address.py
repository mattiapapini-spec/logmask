"""v0.28.0 - indirizzi blockchain come categoria DLP (crypto_address).

Solo indirizzi pubblici di esempio, presi dalla documentazione dei formati.
"""
import tempfile
import unittest
from pathlib import Path

from dlp import DLP_CATEGORIES, find_crypto_addresses
from logmask import (Anonymizer, Deanonymizer, ORDER, Options, Vault,
                     scan_sensitive_residuals)

ADDRESSES = {
    "evm": "0x52908400098527886E0F7030069857D2E4169EE7",
    "btc": "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
    "bech32": "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    "xrp": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
    "stellar": "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ",
    "hedera": "0.0.123456",
}


class CryptoAddressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Vault(Path(self.tmp.name) / "v.db", b"W" * 32)

    def anon(self, **policy):
        return Anonymizer(self.vault, set(ORDER), Options(dlp_policy=policy or None))

    def test_masked_and_restored(self):
        self.assertEqual(DLP_CATEGORIES["crypto_address"]["default"], "pseudonymize")
        for name, address in ADDRESSES.items():
            with self.subTest(name=name):
                text = f"wallet {address}, ok"
                self.assertTrue(scan_sensitive_residuals(text))
                out = self.anon().process(text)
                self.assertRegex(out, r"wallet-[a-z2-7]{12}")
                self.assertNotIn(address, out)
                self.assertEqual(scan_sensitive_residuals(out), [])
                self.assertEqual(self.anon().process(out), out)
                self.assertEqual(Deanonymizer(self.vault, Options()).process(out), text)

    def test_same_token_in_a_field_and_in_prose(self):
        address = ADDRESSES["evm"]
        prose = self.anon().process(f"verso {address}").split()[-1]
        self.assertIn(prose, self.anon().process(f"wallet_address={address}"))

    def test_hedera_needs_context_or_checksum(self):
        for text, found in (("conto 0.0.123456", 1), ("0.0.123456-vfmkw", 1), ("build 0.0.123456", 0),
                            ("sconto 0.0.1500 applicato", 0), ("account_version: 0.0.1234", 0),
                            ("Hedera: " + ",".join(f"0.0.12345{n}" for n in range(7)), 7)):
            with self.subTest(text=text):
                self.assertEqual(len(find_crypto_addresses(text)), found)
        self.assertIn("wallet-", self.anon().process("hedera_account=0.0.123456"))

    def test_keep_leaves_it_readable(self):
        text = f"inviato a {ADDRESSES['evm']}"
        self.assertEqual(self.anon(crypto_address="keep").process(text), text)

    def test_broken_checksum_and_hashes_are_not_addresses(self):
        for text in (
            ADDRESSES["btc"][:-1] + "3",
            ADDRESSES["bech32"][:-1] + "p",
            ADDRESSES["xrp"][:-1] + "i",
            ADDRESSES["stellar"][:-1] + "A",
            "0x" + "5c504ed4" * 8,                 # hash di transazione
            "b31b4bdd1b3392d7aed0cef340ca9670dcaa1122",  # sha1
            "0.0.0.0", "versione 0.0.1234", "loss 0.0.1000%", "10.0.0.1234",
        ):
            with self.subTest(text=text):
                self.assertEqual(find_crypto_addresses(text), [])


if __name__ == "__main__":
    unittest.main()

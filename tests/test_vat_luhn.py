"""v0.27.9 (LM-5) - controllo della P.IVA italiana.

La condizione di _luhn_ok era rovesciata: raddoppiava le cifre da lasciare
com'erano, compreso il controllo. Una P.IVA valida passava solo per caso,
circa una volta su dieci, e le altre restavano in chiaro nei documenti.

Le P.IVA qui sono generate con l'algoritmo dell'Agenzia delle Entrate scritto
a parte (non con _luhn_ok), da un generatore con seme fisso: sintetiche, non
di soggetti reali.
"""
import random
import unittest

import dlp
from logmask import NO_ELISION_DLP_POLICY, scan_sensitive_residuals

POL = dict(NO_ELISION_DLP_POLICY)


def check_digit(first10: str) -> str:
    """Cifra di controllo della P.IVA: dispari (1a, 3a...) come sono, pari
    raddoppiate e ridotte di 9 se superano 9."""
    total = 0
    for pos, char in enumerate(first10, start=1):
        value = int(char)
        if pos % 2 == 0:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return str((10 - total % 10) % 10)


def synthetic_vats(n: int, seed: int = 20261211) -> list[str]:
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        body = "".join(rng.choice("0123456789") for _ in range(10))
        out.append(body + check_digit(body))
    return out


def wrong_check(vat: str) -> str:
    return vat[:10] + str((int(vat[10]) + 1) % 10)


class VatCheckDigitTests(unittest.TestCase):
    VATS = synthetic_vats(1000)

    def test_reference_values(self):
        # 00000017897 e' la fixture gia' usata dalla suite
        self.assertEqual(check_digit("0000001789"), "7")
        self.assertEqual(check_digit("1234567890"), "3")

    def test_every_valid_vat_is_accepted(self):
        bad = [v for v in self.VATS if not dlp.valid_vat(v)]
        self.assertEqual(bad, [], f"{len(bad)} P.IVA valide su 1000 rifiutate")

    def test_every_valid_vat_with_it_prefix_is_accepted(self):
        bad = [v for v in self.VATS if not dlp.valid_vat("IT" + v)]
        self.assertEqual(bad, [])

    def test_wrong_check_digit_is_rejected(self):
        bad = [v for v in self.VATS if dlp.valid_vat(wrong_check(v))]
        self.assertEqual(bad, [])
        bad = [v for v in self.VATS if dlp.valid_vat("IT" + wrong_check(v))]
        self.assertEqual(bad, [])

    def test_bare_vat_in_text_is_found(self):
        for vat in self.VATS[:200]:
            with self.subTest(vat=vat):
                hits = {f["kind"] for f in
                        scan_sensitive_residuals(f"P.IVA {vat}", POL)}
                self.assertIn("vat", hits)

    def test_luhn_on_a_card_number_still_works(self):
        # numero di prova pubblico dei circuiti (Visa), lunghezza pari
        self.assertTrue(dlp._luhn_ok("4111111111111111"))
        self.assertFalse(dlp._luhn_ok("4111111111111112"))


if __name__ == "__main__":
    unittest.main()

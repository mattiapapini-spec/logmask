"""v0.28.0 - indicatori "defangati": 10[.]1[.]2[.]3, hxxps://, utente[@]dominio.

Nei ticket SOC si scrivono cosi' per non renderli cliccabili. Prima restavano in
chiaro anche in Safe mode e il controllo finale non se ne accorgeva.
"""
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import defang
from logmask import (Anonymizer, Deanonymizer, ORDER, Options, Vault,
                     scan_sensitive_residuals)

REPO = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.vault = Vault(Path(self.tmp.name) / "v.db", b"D" * 32)

    def anon(self, **opt):
        return Anonymizer(self.vault, set(ORDER), Options(**opt))

    def restore(self, text):
        return Deanonymizer(self.vault, Options()).process(text)


class DefangedMaskingTests(Base):
    CASES = (
        ("10[.]1[.]2[.]3", "10[.]1[.]2[.]3"),
        ("bloccare 203.0.113[.]9 subito", "203.0.113[.]9"),
        ("dst=198.51.100(.)7", "198.51.100(.)7"),
        ("ip 10[dot]1[dot]2[dot]3", "10[dot]1[dot]2[dot]3"),
        ("host: srv01[.]corp[.]local", "srv01"),
        ("dominio srv01[.]acme-corp[.]com", "acme-corp"),
        ("da mario.rossi@acme-corp[.]com", "mario.rossi"),
        ("da mario.rossi[@]acme-corp[.]com", "mario.rossi"),
        ("user=mario.rossi@acme-corp[.]com", "acme-corp"),
        ("hxxps://srv01[.]acme-corp[.]com:8443/login", "acme-corp"),
        ("hxxp://10[.]1[.]2[.]3/a", "10[.]1"),
        ("fd12[:]3456[:]789a[:]1[:]0[:]0[:]0[:]5", "3456"),
    )

    def test_masked_marked_and_restored(self):
        anon = self.anon()
        for text, secret in self.CASES:
            with self.subTest(text=text):
                out = anon.process(text)
                self.assertNotIn(secret, out)
                self.assertTrue(defang.HINT_RX.search(out), out)   # non torna cliccabile
                self.assertEqual(scan_sensitive_residuals(out), [])
                self.assertEqual(anon.process(out), out)
                self.assertEqual(self.restore(out), text)

    def test_same_pseudonym_as_the_plain_form(self):
        anon = self.anon()
        for plain in ("10.1.2.3", "srv01.acme-corp.com", "u.rossi@acme-corp.com"):
            with self.subTest(plain=plain):
                out = anon.process(plain.replace(".", "[.]"))
                self.assertEqual(defang.refang(out), anon.process(plain))

    def test_policies_follow_the_plain_form(self):
        out = self.anon(ip_mode="internal").process("10[.]1[.]2[.]3 8[.]8[.]8[.]8")
        self.assertNotIn("10[.]1[.]2[.]3", out)
        self.assertIn("8[.]8[.]8[.]8", out)
        self.assertEqual(self.anon(ip_mode="none").process("10[.]1[.]2[.]3"), "10[.]1[.]2[.]3")
        url = "hxxps://evil-site[.]com/x"
        self.assertEqual(self.anon(url_mode="none").process(url), url)

    def test_credentials_in_defanged_url(self):
        out = self.anon().process("hxxps://utente:Passw0rd99@evil[.]com/x?token=abcd1234efgh")
        self.assertNotIn("Passw0rd99", out)
        self.assertNotIn("abcd1234efgh", out)

    def test_ordinary_text_is_untouched(self):
        for text in ("vedi file[.]exe e a[.]b", "lista[1] e x[.]", "versione 1.2.3"):
            with self.subTest(text=text):
                self.assertEqual(self.anon().process(text), text)

    def test_residual_scan_sees_defanged_values(self):
        # Gli IP no, ne' normali ne' defangati: dipendono dalla policy IP.
        for text in ("srv01[.]acme-corp[.]com", "u@acme-corp[.]com"):
            with self.subTest(text=text):
                self.assertTrue(scan_sensitive_residuals(text))

    def test_long_adversarial_input_is_linear(self):
        anon = self.anon()
        for text in ("a[.]" * 20000, "1[.]" * 20000, "a-" * 20000 + "[.]",
                     "x@" * 20000 + "[.]", "hxxp://" * 20000):
            started = time.monotonic()
            anon.process(text)
            self.assertLess(time.monotonic() - started, 5, text[:10])

    def test_cli_safe_mode(self):
        for name, body in (("t.log", "blocco 10[.]1[.]2[.]3\n"),
                           ("t.csv", "src_ip,note\n10[.]1[.]2[.]3,visto 10[.]1[.]2[.]3\n"),
                           ("t.json", '{"src_ip": "10[.]1[.]2[.]3"}\n')):
            with self.subTest(name=name):
                src = Path(self.tmp.name) / name
                src.write_text(body, encoding="utf-8")
                dst = src.with_suffix(".out")
                base = [sys.executable, str(REPO / "logmask.py"),
                        "--key", str(Path(self.tmp.name) / "k"),
                        "--vault", str(Path(self.tmp.name) / "cli.db")]
                if not (Path(self.tmp.name) / "k").exists():
                    subprocess.run([*base, "init"], check=True, capture_output=True)
                run = subprocess.run([*base, "anonymize", "--tenant", "t-001", str(src), "-o", str(dst), "--safe"],
                                     capture_output=True, text=True, encoding="utf-8")
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertNotIn("10[.]1[.]2[.]3", dst.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

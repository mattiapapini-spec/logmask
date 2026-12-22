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
        ("Account Name: mario.rossi[@]acme-corp[.]com", "mario.rossi"),
        ("Workstation Name: WKS-0042[.]acme-corp[.]local", "WKS-0042"),
        ("hostname=srv01[.]acme-corp[.]com", "acme-corp"),
        ('"hostname":"srv01[.]acme-corp[.]com"', "acme-corp"),
        ("domain=acme-corp[.]local", "acme-corp"),
        ("user=mrossi@10[.]1[.]2[.]3", "mrossi"),
        ("host web01-10[.]1[.]2[.]3", "web01"),
        ("username=mrossi(at)CORP", "CORP"),
        ("host=mrossi+tag@acme-corp[.]com", "mrossi"),
        ("hostname=mrossi@acme-corp[.]com", "mrossi"),
        ("src:fd12[:]3456[:]789a[:]1[:]0[:]0[:]0[:]5", "3456"),
        ("host=srv_01[.]acme-corp[.]com", "srv_01"),
        ("user=fd12[:]3456[:]789a[:]1[:]0[:]0[:]0[:]5", "3456"),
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

    def test_same_pseudonym_as_the_plain_form_after_a_key(self):
        anon = self.anon()
        for plain in ("user=mario.rossi", "user=m.rossi@acme-corp.com", "hostname=srv01.acme-corp.com",
                      "Account Name: m.rossi@acme-corp.com", "CN=srv01.corp.local,OU=x",
                      "CORP\\mario.rossi", "user=mrossi@10.1.2.3"):
            with self.subTest(plain=plain):
                self.assertEqual(defang.refang(anon.process(plain.replace(".", "[.]"))), anon.process(plain))

    def test_user_glued_to_an_address_is_masked_whole(self):
        out = self.anon().process("user=mrossi-10[.]1[.]2[.]3 host=web01-10[.]1[.]2[.]3")
        self.assertRegex(out, r"^user=usr-[a-z2-7]{8} host=host-[a-z2-7]{8}\[\.\]masked\[\.\]local$")

    def test_already_masked_value_is_not_masked_again(self):
        for text in ("username=mrossi)", "username=mrossi|", "username=mrossi[@]acme-corp[.]com)"):
            with self.subTest(text=text):
                self.assertEqual(self.restore(self.anon().process(text)), text)

    def test_domain_user_after_a_key(self):
        """user=CORP\\mrossi: il nome utente restava in chiaro anche in Safe mode."""
        for text in ("user=CORP\\mrossi login", "user: CORP\\mrossi", 'user="CORP\\\\mrossi"',
                     "username=CORP\\mrossi", "user=CORP\\mrossi@acme-corp[.]com"):
            with self.subTest(text=text):
                out = self.anon().process(text)
                self.assertNotIn("mrossi", out)
                self.assertNotIn("CORP", out)
                self.assertRegex(out, r"DOM-[a-z2-7]{8}\\{1,2}usr-[a-z2-7]{8}")
                self.assertEqual(self.anon().process(out), out)
        self.assertEqual(self.restore(self.anon().process("user=CORP\\mrossi x")), "user=CORP\\mrossi x")

    def test_rest_of_a_partly_masked_value_does_not_leak(self):
        for text, secret in (("username=mrossi:Hunter2pass", "Hunter2"), ("username=mrossi/lbianchi", "lbianchi"),
                             ("account_name=mrossi|lbianchi|gverdi", "gverdi"),
                             ("hostname=srv01:Hunter2pass", "Hunter2")):
            with self.subTest(text=text):
                self.assertNotIn(secret, self.anon().process(text))

    def test_escaped_newline_is_not_a_windows_domain(self):
        for text in (r"user=mrossi\nhost=x", r"user=mrossi\nsrc_ip=192.0.2.5 ok", r"user:foo\nBar"):
            with self.subTest(text=text):
                self.assertNotIn("DOM-", self.anon().process(text))
        self.assertIn("DOM-", self.anon().process(r"user=CORP\nrossi ok"))

    def test_double_backslash_defanged_user(self):
        out = self.anon().process("user=CORP\\\\m[.]rossi")
        self.assertRegex(out, r"^user=DOM-[a-z2-7]{8}\\\\usr-[a-z2-7]{8}$")

    def test_query_is_elided_even_after_a_nested_url(self):
        for text in ("https://a.acme-corp.com/cb?next=1,https://b.acme-corp.com/y&user=mrossi&t=tok_live_9f8e7d6c",
                     "hxxps://a[.]acme-corp[.]com/p?u=1,hxxps://b[.]acme-corp[.]com/y&user=mrossi&t=tok_live_9f8e7d6c"):
            with self.subTest(text=text):
                out = self.anon().process(text)
                for secret in ("mrossi", "tok_live", "acme-corp"):
                    self.assertNotIn(secret, out)

    def test_comma_separated_ioc_list(self):
        text = ("IOC: hxxp://evil-domain[.]com/a.php,hxxps://portal[.]acme-corp[.]com/login;"
                "hxxp://10[.]1[.]2[.]3/x,10[.]9[.]8[.]7")
        out = self.anon().process(text)
        for secret in ("evil-domain", "acme-corp", "10[.]1", "10[.]9"):
            self.assertNotIn(secret, out)
        self.assertEqual(self.restore(out), text)
        plain = self.anon().process("https://a.acme-corp.com/x,https://b.acme-corp.com/y")
        self.assertNotIn("acme-corp", plain)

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
                out = dst.read_text(encoding="utf-8")
                self.assertNotIn("10[.]1[.]2[.]3", out)
                self.assertRegex(out, r"198\[\.\]18\[\.\]\d+\[\.\]\d+")   # non eliso


if __name__ == "__main__":
    unittest.main()

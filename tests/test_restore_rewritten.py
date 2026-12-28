"""v0.28.0 - ripristino di risposte AI che riscrivono gli pseudonimi, e nomi
cliente ripristinabili solo su richiesta."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from logmask import Anonymizer, Deanonymizer, ORDER, Options, Vault

TEXT = "user=mrossi da 10.1.2.3 su web01.corp.local mail m.rossi@acme-corp.com"
VALUES = ("mrossi", "10.1.2.3", "web01.corp.local", "m.rossi@acme-corp.com")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "v.db"
        self.vault = Vault(self.path, b"R" * 32)

    def anon(self, **opt):
        return Anonymizer(self.vault, set(ORDER), Options(**opt))

    def restore(self, text):
        return Deanonymizer(self.vault, Options()).process(text)


class RewrittenTests(Base):
    def setUp(self):
        super().setUp()
        self.masked = self.anon().process(TEXT)

    def test_uppercase(self):
        restored = self.restore(self.masked.upper())
        for value in VALUES:
            self.assertIn(value, restored)

    def test_defanged_by_the_model(self):
        restored = self.restore(self.masked.replace(".", "[.]")).replace("[.]", ".")
        for value in VALUES:
            self.assertIn(value, restored)
        self.assertNotIn("masked", restored)

    def test_markdown_and_end_of_sentence(self):
        for wrap in ("**{}**", "`{}`", "({})", "«{}».", "{}."):
            for value in VALUES[1:]:
                with self.subTest(wrap=wrap, value=value):
                    token = self.anon().process(value)
                    self.assertEqual(self.restore(wrap.format(token)), wrap.format(value))

    def test_unknown_token_is_left_alone(self):
        for text in ("usr-aaaaaaaa", "HOST-AAAAAAAA.MASKED.LOCAL", "CLIENT-abcdef", "198[.]18[.]250[.]9"):
            with self.subTest(text=text):
                self.assertEqual(self.restore(text), text)

    def test_truncated_domain_gives_the_whole_name_back(self):
        token = self.anon().process("web01.corp.local")
        self.assertEqual(self.restore(token.removesuffix(".local")), "web01.corp.local")

    def test_ordinary_words_are_not_counted_as_missing(self):
        restorer = Deanonymizer(self.vault, Options())
        restorer.process("client-server, ID-GENERATION, CLIENT-abcdef")
        self.assertEqual(sum(restorer.misses.values()), 0)

    def test_other_tenant_token_is_not_restored(self):
        other = Vault(Path(self.tmp.name) / "o.db", b"O" * 32)
        self.assertNotIn("10.1.2.3", Deanonymizer(other, Options()).process(self.masked.upper()))


class ClientNameTests(Base):
    TERMS = ("Acme Corp",)

    def test_default_is_never_vaulted(self):
        out = self.anon(client_terms=self.TERMS).process("ticket per Acme Corp")
        self.assertIn("CLIENT-", out)
        self.assertEqual(self.restore(out), out)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM mappings").fetchone()[0], 0)

    def test_reversible_is_opt_in_and_keeps_the_same_token(self):
        text = "ticket per Acme Corp"
        plain = self.anon(client_terms=self.TERMS).process(text)
        out = self.anon(client_terms=self.TERMS, client_term_mode="reversible").process(text)
        self.assertEqual(out, plain)
        self.assertEqual(self.restore(out), text)
        self.assertEqual(self.restore(out.upper()), "TICKET PER Acme Corp")
        self.assertNotIn(b"Acme", self.path.read_bytes())


if __name__ == "__main__":
    unittest.main()

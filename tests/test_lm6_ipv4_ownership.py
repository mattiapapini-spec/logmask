"""v0.27.9 (LM-6) - seguiti della verifica di LM-3.

1. Un IPv4 resta com'e' come "gia' nostro" solo se e' un nostro IPv4
   sintetico (198.18.0.0/15, kind ipv4 o ipv4sub). Prima bastava una riga
   qualunque: un IP del cliente uguale a uno pseudonimo di un altro tipo, o
   della vecchia forma 10.x, passava in chiaro.
2. La deanonimizzazione ricompone rete + host solo per le reti di «preserva
   subnet» scritte prima delle righe ipv4sub. Altrimenti un indirizzo mai
   emesso (per esempio inventato da chi ha letto l'export) tornava un IP vero.
Indirizzi privati o di documentazione (RFC 1918, RFC 5737).
"""
import tempfile
import unittest
from pathlib import Path

from logmask import ORDER, Anonymizer, Deanonymizer, Options, Vault


def legacy_vault(path, rows):
    """Un vault come lo scriveva la versione precedente: righe gia' presenti
    alla prima apertura con questa versione."""
    import sqlite3

    from logmask import SCHEMA, blind_index, encrypt
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    for kind, norm, pseudo in rows:
        db.execute("INSERT INTO mappings(bidx,kind,pseudonym,orig_enc,hits)"
                   " VALUES(?,?,?,?,1)",
                   (blind_index(b"A" * 32, kind, norm), kind, pseudo,
                    encrypt(b"A" * 32, norm)))
    db.commit()
    db.close()


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = Vault(Path(self.tmp.name) / "v.db", b"A" * 32)

    def tearDown(self):
        self.vault.db.close()
        self.tmp.cleanup()

    def anon(self, preserve_subnet: bool) -> Anonymizer:
        return Anonymizer(self.vault, set(ORDER),
                          Options(preserve_subnet=preserve_subnet, ip_mode="all"))

    def deanon(self) -> Deanonymizer:
        return Deanonymizer(self.vault, Options())


class OwnershipTests(_Base):
    def test_real_ip_equal_to_a_legacy_pseudonym_is_masked(self):
        # vecchia forma degli pseudonimi IPv4 (prima della v0.10.2)
        self.vault.get_or_create("ipv4", "192.0.2.50", "192.0.2.50",
                                 lambda s: "10.40.40.40")
        for subnet in (False, True):
            with self.subTest(preserve_subnet=subnet):
                out = self.anon(subnet).process("src=10.40.40.40")
                self.assertNotIn("10.40.40.40", out)

    def test_real_ip_equal_to_a_pseudonym_of_another_kind_is_masked(self):
        self.vault.get_or_create("ipv4net", "10.9.9", "10.9.9",
                                 lambda s: "198.18.200.1")  # forma forzata
        for subnet in (False, True):
            with self.subTest(preserve_subnet=subnet):
                out = self.anon(subnet).process("src=198.18.200.1")
                self.assertNotIn("198.18.200.1", out)

    def test_our_addresses_stay_ours(self):
        for subnet in (False, True):
            with self.subTest(preserve_subnet=subnet):
                a = self.anon(subnet)
                out = a.process("10.1.2.3")
                self.assertEqual(a.process(out), out)
                self.assertTrue(self.vault.owns_ipv4(out))

    def test_owns_ipv4_rejects_non_ips(self):
        self.assertFalse(self.vault.owns_ipv4("host-abcd2345"))
        self.assertFalse(self.vault.owns_ipv4("198.18.1"))


class RecompositionTests(_Base):
    def test_never_emitted_address_is_not_recomposed(self):
        sub = self.anon(True)
        a = sub.process("10.1.2.3")
        sub.process("10.7.7.9")          # host 9 mappato, ma in un'altra rete
        net = a.rpartition(".")[0]
        phost9 = self.vault.lookup_original("ipv4host", "9")
        fake = f"{net}.{phost9}"         # 10.1.2.9 non e' mai stato visto
        self.assertIsNone(self.vault.reverse(fake))
        self.assertEqual(self.deanon().process(f"x {fake} y"), f"x {fake} y")
        self.assertEqual(self.deanon().process(f"x {a} y"), "x 10.1.2.3 y")

    def test_legacy_net_is_still_recomposed(self):
        """Rete scritta dalla versione precedente: il ripiego serve ancora,
        anche dopo che il vault ha cominciato a registrare gli indirizzi."""
        self.vault.db.close()
        path = Path(self.tmp.name) / "old.db"
        legacy_vault(path, [("ipv4net", "10.5.5", "198.18.5"),
                            ("ipv4host", "9", "200")])
        self.vault = Vault(path, b"A" * 32)
        self.anon(True).process("10.1.2.3")
        self.assertTrue(self.vault.ipv4_net_is_legacy("198.18.5"))
        self.assertEqual(self.deanon().process("x 198.18.5.200 y"), "x 10.5.5.9 y")
        # alla riapertura l'elenco non cambia
        self.vault.db.close()
        self.vault = Vault(path, b"A" * 32)
        self.assertTrue(self.vault.ipv4_net_is_legacy("198.18.5"))

    def test_new_nets_are_never_legacy(self):
        """Ne' l'orario (first_seen) ne' un VACUUM cambiano la risposta."""
        a = self.anon(True).process("10.1.2.3")
        net = a.rpartition(".")[0]
        self.vault.db.execute("UPDATE mappings SET first_seen='2000-01-01 00:00:00'")
        self.vault.db.commit()
        self.vault.db.execute("VACUUM")
        self.assertFalse(self.vault.ipv4_net_is_legacy(net))
        self.vault.db.close()
        self.vault = Vault(Path(self.tmp.name) / "v.db", b"A" * 32)
        self.assertFalse(self.vault.ipv4_net_is_legacy(net))

    def test_vault_used_with_lm3_before_lm6(self):
        """Vault gia' usato con la 0.27.9 senza elenco: vecchie le reti scritte
        prima della prima riga ipv4sub, compresa quella del primo bind (la rete
        si crea prima del suo bind: tenerle il ripiego non costa niente)."""
        self.vault.db.close()
        path = Path(self.tmp.name) / "mid.db"
        legacy_vault(path, [("ipv4net", "10.5.5", "198.18.5"),
                            ("ipv4net", "10.6.6", "198.18.130"),
                            ("ipv4sub", "10.6.6.1", "198.18.130.4"),
                            ("ipv4net", "10.7.7", "198.18.131")])
        self.vault = Vault(path, b"A" * 32)
        self.assertTrue(self.vault.ipv4_net_is_legacy("198.18.5"))
        self.assertTrue(self.vault.ipv4_net_is_legacy("198.18.130"))
        self.assertFalse(self.vault.ipv4_net_is_legacy("198.18.131"))

if __name__ == "__main__":
    unittest.main()

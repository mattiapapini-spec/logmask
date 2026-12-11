"""v0.27.9 - «preserva subnet» e modalita' normale nello stesso vault.

Rete e host erano due mappature iniettive, ma l'indirizzo composto non era
registrato da nessuna parte. La modalita' normale usa lo stesso spazio
(198.18.0.0/15) e poteva dare a un altro IP reale lo stesso indirizzo
sintetico: due macchine fuse nello stesso token e deanonimizzazione ambigua.
Bastava un export con «preserva subnet» e uno senza sullo stesso tenant.

Ora una /24 sintetica e' o di «preserva subnet» o della modalita' normale, e
l'indirizzo composto e' una riga del vault (kind ipv4sub): l'insieme di tutti
gli pseudonimi IPv4 del vault e' iniettivo e ogni indirizzo torna al suo IP.
Gli indirizzi sono di documentazione o privati (RFC 1918, RFC 5737).
"""
import ipaddress
import tempfile
import unittest
from pathlib import Path

from logmask import (
    ORDER,
    Anonymizer,
    Deanonymizer,
    Options,
    PseudonymSpaceExhausted,
    Vault,
)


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
        opt = Options(preserve_subnet=preserve_subnet, keep_scope=True,
                      ip_mode="all")
        return Anonymizer(self.vault, set(ORDER), opt)

    def deanon(self) -> Deanonymizer:
        return Deanonymizer(self.vault, Options())


class MixedModesTests(_Base):
    def _check_injective(self, mapping: dict[str, str]):
        seen: dict[str, str] = {}
        for ip, out in mapping.items():
            ipaddress.IPv4Address(out)
            self.assertNotIn(out, seen, f"{ip} e {seen.get(out)} -> {out}")
            seen[out] = ip

    def test_subnet_first_then_normal(self):
        """Il caso che falliva: 253 collisioni su 256 host."""
        sub, norm = self.anon(True), self.anon(False)
        mapping = {f"10.1.2.{h}": sub.process(f"10.1.2.{h}") for h in range(256)}
        for third in range(256):
            for last in range(0, 256, 4):
                ip = f"192.168.{third}.{last}"
                mapping[ip] = norm.process(ip)
        self._check_injective(mapping)

    def test_normal_first_then_subnet(self):
        sub, norm = self.anon(True), self.anon(False)
        mapping = {}
        for third in range(64):
            for last in range(0, 256, 8):
                ip = f"192.168.{third}.{last}"
                mapping[ip] = norm.process(ip)
        for third in range(8):
            for host in range(256):
                ip = f"10.9.{third}.{host}"
                mapping[ip] = sub.process(ip)
        self._check_injective(mapping)
        # le /24 di «preserva subnet» non contengono indirizzi della normale
        sub_nets = {mapping[f"10.9.{t}.0"].rpartition(".")[0] for t in range(8)}
        norm_nets = {mapping[ip].rpartition(".")[0]
                     for ip in mapping if ip.startswith("192.168.")}
        self.assertFalse(sub_nets & norm_nets)

    def test_every_address_reverses_to_its_ip(self):
        sub, norm = self.anon(True), self.anon(False)
        pairs = [(ip, sub.process(ip)) for ip in
                 (f"10.1.2.{h}" for h in range(0, 256, 3))]
        pairs += [(ip, norm.process(ip)) for ip in
                  (f"192.168.7.{h}" for h in range(0, 256, 3))]
        de = self.deanon()
        for ip, out in pairs:
            self.assertEqual(self.vault.reverse(out), ip)
            self.assertEqual(de.process(f"src={out} ok"), f"src={ip} ok")

    def test_subnet_output_is_ours_and_stable(self):
        """Ri-anonimizzare un export gia' trattato non cambia i token."""
        sub, norm = self.anon(True), self.anon(False)
        out = sub.process("10.1.2.3")
        self.assertTrue(self.vault.owns(out))
        self.assertEqual(sub.process(out), out)
        self.assertEqual(norm.process(out), out)

    def test_same_ip_is_stable_per_mode(self):
        sub = self.anon(True)
        a = sub.process("10.1.2.3")
        self.assertEqual(self.anon(True).process("10.1.2.3"), a)


class BindTests(_Base):
    def test_bind_refuses_a_taken_pseudonym(self):
        """Fail-closed: nessun ripiego se l'indirizzo e' gia' di un altro IP."""
        self.vault.bind("ipv4sub", "10.0.0.1", "10.0.0.1", "198.18.0.1")
        self.vault.bind("ipv4sub", "10.0.0.1", "10.0.0.1", "198.18.0.1")
        with self.assertRaises(PseudonymSpaceExhausted):
            self.vault.bind("ipv4sub", "10.0.0.2", "10.0.0.2", "198.18.0.1")

    def test_bind_survives_a_new_connection(self):
        self.vault.bind("ipv4sub", "10.0.0.1", "10.0.0.1", "198.18.0.1")
        self.vault.db.commit()
        other = Vault(Path(self.tmp.name) / "v.db", b"A" * 32)
        try:
            other.bind("ipv4sub", "10.0.0.1", "10.0.0.1", "198.18.0.1")
            with self.assertRaises(PseudonymSpaceExhausted):
                other.bind("ipv4sub", "10.0.0.9", "10.0.0.9", "198.18.0.1")
        finally:
            other.db.close()

    def test_net_range_query_is_exact(self):
        """198.18.2 non deve vedere gli indirizzi di 198.18.20 o 198.18.200."""
        self.vault.get_or_create("ipv4", "192.0.2.1", "192.0.2.1",
                                 lambda s: "198.18.20.7")
        self.vault.get_or_create("ipv4", "192.0.2.2", "192.0.2.2",
                                 lambda s: "198.18.200.7")
        self.assertFalse(self.vault.ipv4_net_has_hosts("198.18.2"))
        self.assertTrue(self.vault.ipv4_net_has_hosts("198.18.20"))
        self.assertTrue(self.vault.ipv4_net_has_hosts("198.18.200"))


class SplitSpaceTests(_Base):
    def test_new_addresses_fall_in_their_half(self):
        sub, norm = self.anon(True), self.anon(False)
        for h in range(64):
            third = int(norm.process(f"192.168.1.{h}").split(".")[2])
            self.assertLess(third, 128)
            third = int(sub.process(f"10.0.{h}.1").split(".")[2])
            self.assertGreaterEqual(third, 128)


class LegacyVaultTests(_Base):
    """Vault scritti prima della 0.27.9: le righe vecchie restano valide e le
    nuove le evitano, anche se stanno nella meta' "sbagliata" dello spazio."""

    def test_normal_mode_avoids_a_legacy_subnet_net(self):
        self.vault.get_or_create("ipv4net", "10.5.5", "10.5.5",
                                 lambda s: "198.18.5")
        norm = self.anon(False)
        for third in range(16):
            for last in range(256):
                out = norm.process(f"192.168.{third}.{last}")
                self.assertNotEqual(out.rpartition(".")[0], "198.18.5")
        # e la vecchia /24 continua a funzionare per «preserva subnet»
        self.assertTrue(self.anon(True).process("10.5.5.9").startswith("198.18.5."))

    def test_subnet_mode_skips_a_net_with_legacy_normal_hosts(self):
        # indirizzi della modalita' normale nella meta' alta, come prima
        for third in range(128, 256):
            ip = f"192.168.{third}.1"
            self.vault.get_or_create("ipv4", ip, ip,
                                     lambda s, t=third: f"198.18.{t}.1")
        sub = self.anon(True)
        with self.assertRaises(PseudonymSpaceExhausted):
            sub.process("10.7.7.7")

    def test_legacy_subnet_address_still_reverses(self):
        """Indirizzo composto prima della 0.27.9: nessuna riga ipv4sub, la
        deanonimizzazione lo ricompone dalle due mappature."""
        self.vault.db.close()
        path = Path(self.tmp.name) / "old.db"
        legacy_vault(path, [("ipv4net", "10.5.5", "198.18.5"),
                            ("ipv4host", "9", "200")])
        self.vault = Vault(path, b"A" * 32)
        self.assertEqual(self.deanon().process("x 198.18.5.200 y"), "x 10.5.5.9 y")

if __name__ == "__main__":
    unittest.main()

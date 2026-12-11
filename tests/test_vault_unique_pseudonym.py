"""v0.27.9 (LM-4) - ogni pseudonimo appartiene a un solo valore.

Lo SCHEMA dichiara pseudonym UNIQUE, ma CREATE TABLE IF NOT EXISTS non cambia
una tabella gia' esistente: un vault scritto senza il vincolo restava senza.
All'apertura il vault ora controlla l'indice e, se manca, lo crea dopo aver
verificato che non ci siano duplicati; con duplicati non si apre. Il vincolo e'
su pseudonym da solo, piu' forte di UNIQUE(kind, pseudonym): reverse() cerca
senza kind, quindi anche due kind con lo stesso pseudonimo sarebbero ambigui.
"""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from logmask import Vault, VaultIntegrityError, blind_index, encrypt

MASTER = b"A" * 32

# lo schema di mappings senza il vincolo, come in un vault vecchio
OLD_SCHEMA = """
CREATE TABLE mappings (
    bidx       TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    pseudonym  TEXT NOT NULL,
    orig_enc   BLOB NOT NULL,
    hits       INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

ROWS = [
    ("ipv4", "192.0.2.10", "198.19.4.7"),
    ("fqdn", "web01.acme-corp.com", "host-abcd2345.masked.local"),
    ("user", "jdoe", "usr-efgh6723"),
]


def old_vault(path: Path, rows) -> None:
    db = sqlite3.connect(path)
    db.executescript(OLD_SCHEMA)
    for kind, orig, pseudo in rows:
        db.execute("INSERT INTO mappings(bidx,kind,pseudonym,orig_enc,hits)"
                   " VALUES(?,?,?,?,1)",
                   (blind_index(MASTER, kind, orig), kind, pseudo,
                    encrypt(MASTER, orig)))
    db.commit()
    db.close()


def has_unique_pseudonym(db) -> bool:
    for row in db.execute("PRAGMA index_list(mappings)").fetchall():
        cols = [r[2] for r in db.execute(
            "SELECT * FROM pragma_index_info(?)", (row[1],)).fetchall()]
        if row[2] and cols == ["pseudonym"]:
            return True
    return False


class UniquePseudonymTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "v.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_new_vault_refuses_a_pseudonym_reused_by_another_kind(self):
        v = Vault(self.path, MASTER)
        v.get_or_create("user", "jdoe", "jdoe", lambda s: "tok-1")
        # stesso builder costante: il salt non lo cambia, quindi finisce lo spazio
        from logmask import PseudonymSpaceExhausted
        with self.assertRaises(PseudonymSpaceExhausted):
            v.get_or_create("fqdn", "web01", "web01", lambda s: "tok-1")
        self.assertEqual(v.reverse("tok-1"), "jdoe")
        v.db.close()

    def test_old_vault_is_migrated_without_losing_rows(self):
        old_vault(self.path, ROWS)
        v = Vault(self.path, MASTER)
        self.assertTrue(has_unique_pseudonym(v.db))
        for kind, orig, pseudo in ROWS:
            self.assertEqual(v.reverse(pseudo), orig)
            self.assertEqual(v.lookup_original(kind, orig), pseudo)
        self.assertEqual(v.db.execute("SELECT COUNT(*) FROM mappings").fetchone()[0],
                         len(ROWS))
        with self.assertRaises(sqlite3.IntegrityError):
            v.db.execute("INSERT INTO mappings(bidx,kind,pseudonym,orig_enc)"
                         " VALUES('x','user','usr-efgh6723',x'00')")
        v.db.close()
        # la seconda apertura trova l'indice e non fa niente
        Vault(self.path, MASTER).db.close()

    def test_old_vault_with_duplicates_does_not_open_and_is_untouched(self):
        old_vault(self.path, ROWS + [("user", "asmith", "usr-efgh6723")])
        with self.assertRaises(VaultIntegrityError) as ctx:
            Vault(self.path, MASTER)
        self.assertIn("1 pseudonimi", str(ctx.exception))
        db = sqlite3.connect(self.path)
        self.assertFalse(has_unique_pseudonym(db))
        self.assertEqual(db.execute("SELECT COUNT(*) FROM mappings").fetchone()[0],
                         len(ROWS) + 1)
        db.close()

    def test_integrity_error_is_a_runtime_error(self):
        self.assertTrue(issubclass(VaultIntegrityError, RuntimeError))


if __name__ == "__main__":
    unittest.main()

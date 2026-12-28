"""Indicatori e falsi positivi che devono restare leggibili (Doc tecnica §1, §8)."""
import json

import pytest
from sn_aiuti import tn

SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
LEGGIBILI = [
    ("md5", "hash=d41d8cd98f00b204e9800998ecf8427e"),
    ("sha1", "hash=da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    ("sha256", f"sha256 {SHA256}"),
    ("porte", "src_port=51544 dst_port=443"),
    ("processo", "process WmiPrvSE.exe avviato da powershell.exe"),
    ("evento", "EventID=4624 LogonType=3"),
    ("prosa-rmm", "Potential RMM Tool Installation via Uncommon Process"),
    ("prosa-proxy", "traffic via proxy 8080"),
    ("non-piva", "record id 12345678901 chiuso"),
    ("segnaposto", "Account Name: - Domain: N/A Logon: 0x0 Priv: %%1833 host localhost"),
    ("system", "Account Name: SYSTEM"),
    ("blob", "_id=Zm9v+CORP/srvdc01abc+def/ghi=="),
]


@pytest.mark.parametrize("caso,testo", LEGGIBILI, ids=[c[0] for c in LEGGIBILI])
def test_indicatore_leggibile(api, caso, testo):
    """Doc tecnica §8, guardie di correttezza: l'indicatore resta, l'utente accanto no."""
    out = api.anonymize(testo + "\nuser=mrossi", tenant=tn("ind" + caso), format="text")["output"]
    assert "mrossi" not in out and "usr-" in out
    assert out.split("\n")[0] == testo


def test_indicatori_nei_campi_strutturati(api):
    """Doc tecnica §1 e §8: hash, porta, processo e codice evento restano anche in JSON."""
    ev = {"username": "mrossi", "file": {"hash": {"sha256": SHA256}}, "destination": {"port": 443},
          "process": {"name": "WmiPrvSE.exe"}, "event": {"code": "4624"}}
    d = json.loads(api.anonymize(json.dumps(ev), tenant=tn("campi"), format="json")["output"])
    assert d["username"].startswith("usr-")
    for chiave in ("file", "destination", "process", "event"):
        assert d[chiave] == ev[chiave], chiave


@pytest.mark.parametrize("testo", [
    "Account Name: mrossi", '"SubjectUserName":"mrossi"', "User mrossi logged on from console",
    r"apre C:\Users\mrossi\Desktop\a.docx",
    "GET https://sharepoint.hooli.net/personal/mrossi_acme-corp_com/doc",
], ids=["evento-windows", "json-serializzato", "prosa", "percorso", "sharepoint"])
def test_identita_nel_testo(api, testo):
    """Doc tecnica §8: identita' dentro messaggi, prosa e percorsi."""
    t = tn(testo)
    out = api.anonymize(testo, tenant=t, format="text")["output"]
    assert "mrossi" not in out
    assert api.restore(out, tenant=t, format="text") == testo

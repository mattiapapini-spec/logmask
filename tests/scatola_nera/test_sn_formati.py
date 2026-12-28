"""Formati strutturati: niente dati in chiaro, struttura valida, andata e ritorno (Doc tecnica §7)."""
import csv
import io
import json
import re

import pytest
from sn_aiuti import primo, tn

SENSIBILI = ["mrossi", "lbianchi", "192.168.10.25", "192.168.10.26", "srv-01.acme-corp.com"]

JSON_TXT = json.dumps({"source": {"ip": "192.168.10.25", "port": 51544},
                       "user": {"name": "mrossi", "email": "mrossi@acme-corp.com"},
                       "host": {"name": "srv-01.acme-corp.com"},
                       "event": {"action": "login", "severity": "high"},
                       "related": [{"source_ip": "192.168.10.26", "username": "lbianchi"}]}, indent=2)
NDJSON = ('{"source_ip":"192.168.10.25","username":"mrossi","severity":"high"}\n'
          '{"source_ip":"192.168.10.26","username":"lbianchi","severity":"medium"}\n')
CSV = ("source_ip,username,hostname,severity\n192.168.10.25,mrossi,srv-01.acme-corp.com,high\n"
       "192.168.10.26,lbianchi,,low\n")
TSV = CSV.replace(",", "\t")
CEF = ("CEF:0|Palo Alto Networks|Cortex XDR|1.0|1001|Login|7|src=192.168.10.25 suser=mrossi "
       "dhost=srv-01.acme-corp.com action=login\n"
       "CEF:0|Microsoft|Defender XDR|1.0|1002|Connection|5|src=192.168.10.26 suser=lbianchi action=allow")
LEEF1 = "LEEF:1.0|Fortinet|FortiGate|7.4|1001|src=192.168.10.25\tusrName=mrossi\thostname=srv-01.acme-corp.com\tsev=5"
LEEF2 = "LEEF:2.0|Vendor|Product|1.0|1002|^|src=192.168.10.26^usrName=lbianchi^hostname=srv-01.acme-corp.com^sev=3"
SYSLOG = ('<134>Jul 12 10:00:00 fw01 vpn: src=192.168.10.25 user="mrossi" action=login severity=high\n'
          '<134>Jul 12 10:00:01 fw02 vpn: src=192.168.10.26 user="lbianchi" action=logout severity=low')

# (formato, ingresso, pezzi che devono restare)
FORMATI = {
    "json": ("json", JSON_TXT, ['"login"', '"high"', "51544"]),
    "ndjson": ("ndjson", NDJSON, ['"high"', '"medium"']),
    "csv": ("csv", CSV, ["source_ip,username,hostname,severity", "high", "low"]),
    "tsv": ("auto", TSV, ["source_ip\tusername\thostname\tseverity", "high", "low"]),
    "cef": ("cef", CEF, ["CEF:0|Palo Alto Networks|Cortex XDR|1.0|1001|", "action=login", "action=allow"]),
    "leef1": ("leef", LEEF1, ["LEEF:1.0|Fortinet|FortiGate|7.4|1001|", "sev=5"]),
    "leef2": ("leef", LEEF2, ["LEEF:2.0|Vendor|Product|1.0|1002|^|", "sev=3"]),
    "syslog": ("syslog", SYSLOG, ["<134>Jul 12 10:00:00", "action=login", "severity=low"]),
}


@pytest.mark.parametrize("auto", [False, True], ids=["forzato", "auto"])
@pytest.mark.parametrize("nome", FORMATI)
def test_formato_senza_dati_in_chiaro(api, nome, auto):
    """Doc tecnica §7: ogni formato e' riconosciuto e mascherato, il contesto resta."""
    formato, testo, restano = FORMATI[nome]
    r = api.anonymize(testo, tenant=tn(nome), format="auto" if auto else formato)
    assert r["blocked"] is False
    for v in SENSIBILI:
        assert v not in r["output"], (v, r["output"])
    for v in restano:
        assert v in r["output"], (v, r["output"])
    if nome != "json":  # l'impaginazione del JSON non e' promessa
        assert len(r["output"].strip().splitlines()) == len(testo.strip().splitlines())


@pytest.mark.parametrize("nome", FORMATI)
def test_formato_andata_e_ritorno(api, nome):
    """Doc tecnica §2 e §6: il ripristino riporta gli originali in ogni formato."""
    formato, testo, _ = FORMATI[nome]
    t = tn("ar" + nome)
    out = api.anonymize(testo, tenant=t, format=formato)["output"]
    assert out != testo
    back = api.restore(out, tenant=t, format=formato)
    if nome == "json":
        assert json.loads(back) == json.loads(testo)
    elif nome == "ndjson":
        assert [json.loads(x) for x in back.splitlines() if x] == [json.loads(x) for x in testo.splitlines()]
    elif nome in ("csv", "tsv"):
        sep = "\t" if nome == "tsv" else ","
        assert list(csv.reader(io.StringIO(back), delimiter=sep)) == list(
            csv.reader(io.StringIO(testo), delimiter=sep))
    else:
        assert back.rstrip("\n") == testo.rstrip("\n")


def test_json_struttura_annidata(api):
    """Doc tecnica §7: array e oggetti annidati, stesse chiavi e stessi tipi."""
    out = json.loads(api.anonymize(JSON_TXT, tenant=tn("struttura"), format="json")["output"])
    assert set(out) == {"source", "user", "host", "event", "related"}
    assert out["source"]["port"] == 51544
    assert out["event"] == {"action": "login", "severity": "high"}
    assert set(out["related"][0]) == {"source_ip", "username"}


def test_json_escaping_e_messaggio(api):
    """Doc tecnica §8: identita' dentro un campo di testo con virgolette, backslash e a capo."""
    t = tn("escape")
    msg = 'Detto "ciao" da C:\\Users\\mrossi\\file.txt\nsrc=192.168.10.25\té 日本'
    testo = json.dumps({"message": msg, "username": "", "severity": None}, ensure_ascii=False)
    out = api.anonymize(testo, tenant=t, format="json")["output"]
    d = json.loads(out)
    assert "mrossi" not in out and "192.168.10.25" not in out
    assert 'Detto "ciao"' in d["message"] and "é 日本" in d["message"]
    assert d["username"] == "" and d["severity"] is None
    assert json.loads(api.restore(out, tenant=t, format="json")) == json.loads(testo)


def test_csv_virgolette_virgole_a_capo(api):
    """Doc tecnica §7: celle con virgole, virgolette e a capo restano una cella."""
    t = tn("csvq")
    righe = [["username", "message", "severity"],
             ["mrossi", 'riga uno, con "virgolette"\nriga due da 192.168.10.25', "high"],
             ["", "", "low"]]
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(righe)
    out = api.anonymize(buf.getvalue(), tenant=t, format="csv")["output"]
    assert "mrossi" not in out and "192.168.10.25" not in out
    letto = list(csv.reader(io.StringIO(out)))
    assert [len(x) for x in letto] == [3, 3, 3]
    assert letto[1][1].startswith('riga uno, con "virgolette"\nriga due da ')
    assert letto[2] == ["", "", "low"]
    assert list(csv.reader(io.StringIO(api.restore(out, tenant=t, format="csv")))) == righe


def test_csv_con_byte_nul(api):
    """Doc tecnica §7: i byte NUL nei CSV sono rimossi, non fanno fallire."""
    out = api.anonymize("username,severity\nmro\x00ssi,high\n", tenant=tn("nul"), format="csv")["output"]
    assert "mrossi" not in out.replace("\x00", "") and "usr-" in out and "high" in out


@pytest.mark.parametrize("formato,testo", [
    ("ndjson", '{"username":"mrossi"}\n{"username":"lbianchi", rotto\n{"source_ip":"192.168.10.25"}\n'),
    ("json", '{"username":"mrossi","source_ip":"192.168.10.25"'),
    ("cef", "CEF:0|a|b\nsuser=mrossi src=192.168.10.25"),
    ("leef", "LEEF:2.0|rotto usrName=mrossi src=192.168.10.25"),
], ids=["ndjson", "json", "cef", "leef"])
def test_record_rotto_non_fa_uscire_dati(api, formato, testo):
    """SECURITY.md (fail-closed): un record rotto o viene rifiutato o non lascia dati in chiaro."""
    r = api.post("/api/anonymize", json={"tenant": tn("rotto" + formato), "text": testo, "format": formato})
    assert r.status_code < 500, r.text
    if r.status_code == 200 and not r.json()["blocked"]:
        for v in SENSIBILI:
            assert v not in r.json()["output"], r.json()["output"]


@pytest.mark.parametrize("formato,testo", [
    ("text", "logon user=mrossi"),
    ("json", '{"username":"mrossi"}'),
    ("ndjson", '{"username":"mrossi"}'),
    ("csv", "username\nmrossi\n"),
    ("cef", "CEF:0|a|b|1|1|n|1|suser=mrossi"),
    ("leef", "LEEF:1.0|a|b|1|1|usrName=mrossi"),
    ("syslog", '<134>Jul 12 10:00:00 fw01 vpn: user="mrossi" action=login'),
])
def test_stesso_token_in_ogni_formato(api, formato, testo):
    """Doc tecnica §8: stesso valore, stesso token, qualunque sia il formato."""
    t = tn("unico")
    riferimento = primo("user", api.anonymize("user=mrossi", tenant=t, format="text")["output"])
    out = api.anonymize(testo, tenant=t, format=formato)["output"]
    assert "mrossi" not in out
    assert re.findall(r"usr-[a-z0-9]+", out) == [riferimento], out


def test_host_in_campo_e_in_messaggio(api):
    """Doc tecnica §8 (sweep): l'host nel testo libero riceve il token del campo."""
    testo = json.dumps({"hostname": "srv-01.acme-corp.com", "message": "errore su srv-01.acme-corp.com ora"})
    d = json.loads(api.anonymize(testo, tenant=tn("sweep"), format="json")["output"])
    assert "acme-corp" not in d["message"]
    assert d["message"] == f"errore su {d['hostname']} ora"

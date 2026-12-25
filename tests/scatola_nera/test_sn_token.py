"""Forme dei token e andata e ritorno (Doc tecnica §9)."""
import ipaddress
import re

import pytest
from sn_aiuti import (
    CF,
    IBAN,
    INDIRIZZO,
    PEM,
    PIVA,
    SEGRETO,
    SID,
    TELEFONO,
    UUID,
    primo,
    tn,
)

# (id, testo, valore sensibile, forma attesa, contesto che deve restare)
REVERSIBILI = [
    ("user", "login ok user=mrossi code=4624", "mrossi", "user", "code=4624"),
    ("email", "mail da mrossi@acme-corp.com rifiutata", "mrossi@acme-corp.com", "email", "rifiutata"),
    ("fqdn", "connessione a srv-dc01.acme-corp.com rifiutata", "srv-dc01.acme-corp.com", "host", "rifiutata"),
    ("ipv4-interno", "src=10.20.30.40 port=443", "10.20.30.40", "ipv4", "port=443"),
    ("ipv4-pubblico", "dst=203.0.113.77 port=443", "203.0.113.77", "ipv4", "port=443"),
    ("windomain", r"logon di ACMECORP\mrossi riuscito", "ACMECORP", "windomain", "riuscito"),
    ("codice-fiscale", f"codice_fiscale: {CF} stato=ok", CF, "cf", "stato=ok"),
    ("iban", f"iban: {IBAN} stato=ok", IBAN, "iban", "stato=ok"),
    ("telefono", f"telefono: {TELEFONO}\nstato=ok", TELEFONO, "tel", "stato=ok"),
    ("piva", f"partita_iva: {PIVA} stato=ok", PIVA, "vat", "stato=ok"),
    ("indirizzo", f"indirizzo: {INDIRIZZO}\nstato=ok", INDIRIZZO, "addr", "stato=ok"),
    ("persona", "full_name: Mario Rossi\nstato=ok", "Mario Rossi", "person", "stato=ok"),
    ("uuid", f"azure_tenant_id={UUID} stato=ok", UUID, "cloud", "stato=ok"),
]


@pytest.mark.parametrize("caso,testo,valore,forma,contesto", REVERSIBILI, ids=[c[0] for c in REVERSIBILI])
def test_token_reversibile(api, caso, testo, valore, forma, contesto):
    """Doc tecnica §9: valore assente, token nella forma promessa, ripristino esatto."""
    t = tn("rev" + caso)
    r = api.anonymize(testo, tenant=t, format="text")
    assert r["blocked"] is False
    assert valore not in r["output"]
    assert contesto in r["output"]
    primo(forma, r["output"])
    assert api.restore(r["output"], tenant=t, format="text") == testo


def test_persona_due_token(api):
    """Doc tecnica §9, riga persona: nome e cognome diventano due token person-."""
    out = api.anonymize("full_name: Mario Rossi", tenant=tn("p2"), format="text")["output"]
    assert "Mario" not in out and "Rossi" not in out
    assert len(re.findall(r"person-[a-z0-9]+", out)) == 2


@pytest.mark.parametrize("ip,rete", [("10.20.30.40", "198.18.0.0/16"), ("172.16.5.9", "198.18.0.0/16"),
                                     ("192.168.1.50", "198.18.0.0/16"), ("203.0.113.77", "198.19.0.0/16")])
def test_ipv4_intervallo(api, ip, rete):
    """Doc tecnica §9: 198.18/16 per gli interni, 198.19/16 per gli esterni."""
    out = api.anonymize(f"src={ip} fine", tenant=tn("net" + ip), format="text")["output"]
    assert ip not in out
    assert ipaddress.ip_address(primo("ipv4", out)) in ipaddress.ip_network(rete)


@pytest.mark.parametrize("valore", ["fe80::1ff:fe23:4567:890a", "2001:db8:85a3::8a2e:370:7334"])
def test_ipv6(api, valore):
    """Doc tecnica §9, riga ipv6: token in fd00::/8, reversibile."""
    t = tn(valore)
    testo = f"src {valore} fine"
    out = api.anonymize(testo, tenant=t, format="text")["output"]
    assert valore not in out and out.endswith(" fine")
    assert ipaddress.ip_address(out.split()[1]) in ipaddress.ip_network("fd00::/8")
    assert api.restore(out, tenant=t, format="text") == testo


@pytest.mark.parametrize("mac", ["00:1a:2b:3c:4d:5e", "00-1A-2B-3C-4D-5E"])
def test_mac(api, mac):
    """Doc tecnica §9, riga mac: token locally-administered 02, reversibile."""
    t = tn(mac)
    testo = f"nic {mac} su"
    out = api.anonymize(testo, tenant=t, format="text")["output"]
    assert mac.lower() not in out.lower()
    assert re.search(r"nic 02([:-][0-9a-fA-F]{2}){5} su", out), out
    assert api.restore(out, tenant=t, format="text") == testo


def test_sid(api):
    """Doc tecnica §9, riga SID: SID sintetico, reversibile."""
    t = tn("sid")
    testo = f"sid={SID} fine"
    out = api.anonymize(testo, tenant=t, format="text")["output"]
    assert SID not in out
    assert re.search(r"S-1-5-21-\d+-\d+-\d+-\d+", out), out
    assert api.restore(out, tenant=t, format="text") == testo


IRREVERSIBILI = [
    ("password", f"password={SEGRETO} esito=ok", SEGRETO),
    ("chiave-pem", f"inizio\n{PEM}\nesito=ok", "FINTACHIAVEFINTACHIAVE"),
]


@pytest.mark.parametrize("caso,testo,valore", IRREVERSIBILI, ids=[c[0] for c in IRREVERSIBILI])
def test_segreto_non_ripristinato(api, caso, testo, valore):
    """Doc tecnica §9 e §11: i segreti spariscono e non tornano (default redact)."""
    t = tn(caso)
    out = api.anonymize(testo, tenant=t, format="text")["output"]
    assert valore not in out and "esito=ok" in out
    assert "[ELIDED]" in out or "secret-" in out
    indietro = api.restore(out, tenant=t, format="text")
    assert valore not in indietro and "esito=ok" in indietro


def test_campo_eliso_non_ripristinato(api):
    """Doc tecnica §9, riga eliso: [ELIDED] resta anche dopo il ripristino."""
    t = tn("eliso")
    testo = '{"username":"mrossi","campo_ignoto_xyz":"PRATICA-7788"}'
    out = api.anonymize(testo, tenant=t, format="json")["output"]
    assert "PRATICA-7788" not in out and "[ELIDED]" in out
    indietro = api.restore(out, tenant=t, format="json")
    assert "PRATICA-7788" not in indietro and "[ELIDED]" in indietro and "mrossi" in indietro


@pytest.mark.parametrize("testo", ["nessun dato qui, solo parole."])
def test_testo_senza_dati_invariato(api, testo):
    """Doc tecnica §8: senza valori sensibili il testo non cambia e non e' bloccato."""
    r = api.anonymize(testo, tenant=tn("vuoto"), format="text")
    assert r["output"] == testo and r["blocked"] is False


@pytest.mark.parametrize("testo", ["utente usr-zzzzzzzz su host-zzzzzzzz.masked.local", "ip 198.19.250.250 ok",
                                   "[ELIDED] CLIENT-abcdef secret-abcdefgh", "riga\x01 qualsiasi é 日本"])
def test_ripristino_di_token_sconosciuti(api, testo):
    """Doc tecnica §8 e §14: cio' che il vault non conosce resta com'e'."""
    assert api.restore(testo, tenant=tn("sconosciuti"), format="text") == testo


def test_contorno_unicode_e_a_capo(api):
    """Doc tecnica §8: cambia solo il valore; accenti, emoji e CRLF restano."""
    t = tn("unicode")
    testo = "Città: però — 日本 🎉\r\nuser=mrossi src=10.1.2.3\r\n\tfine."
    out = api.anonymize(testo, tenant=t, format="text")["output"]
    assert "mrossi" not in out and "10.1.2.3" not in out
    assert out.startswith("Città: però — 日本 🎉\r\n") and out.endswith("\r\n\tfine.")
    assert api.restore(out, tenant=t, format="text") == testo


def test_testo_lungo_senza_blocco(api_with):
    """Doc tecnica §14: token singoli molto grandi non bloccano il motore (ReDoS)."""
    testo = "a" * 100_000 + " " + "a." * 20_000 + " user=mrossi"
    out = api_with().anonymize(testo, tenant=tn("lungo"), format="text")["output"]
    assert "mrossi" not in out


@pytest.mark.parametrize("tenant", ["../etc", "..", "a/b", "", "a b"])
def test_tenant_non_valido_rifiutato(api, tenant):
    """Doc tecnica §13: identificatori di tenant validati, nessun traversal."""
    r = api.post("/api/anonymize", json={"tenant": tenant, "text": "user=mrossi"})
    assert 400 <= r.status_code < 500, (r.status_code, r.text)


@pytest.mark.parametrize("campo,valore", [("format", "xml"), ("ip_mode", "tutti"), ("url_mode", "x")])
def test_opzione_non_valida(api, campo, valore):
    """openapi.json, AnonReq: valori fuori elenco rifiutati con 422."""
    r = api.post("/api/anonymize", json={"tenant": "acme", "text": "user=mrossi", campo: valore})
    assert r.status_code == 422, r.text

"""File di configurazione e nomi di persona (Doc tecnica §5, §6, §16; examples/data)."""
import json
import re

import pytest
from sn_aiuti import primo


def test_client_terms_varianti_e_irreversibile(api_with):
    """client_terms.txt.example: varianti di maiuscole e separatori, stesso token, irreversibile."""
    s = api_with(client_terms=["# commento", "", "Zenith Calcio"])
    testo = "A: Zenith Calcio; B: ZenithCalcio; C: zenith-calcio; fine"
    out = s.anonymize(testo, format="text")["output"]
    assert "zenith" not in out.lower() and out.endswith("; fine")
    token = re.findall(r"CLIENT-[A-Za-z0-9]+", out)
    assert len(token) == 3 and len(set(token)) == 1
    assert "zenith" not in s.restore(out, format="text").lower()


def test_client_terms_per_cliente_e_per_tenant(api_with):
    """client_terms.txt.example: distinto per cliente, stabile per tenant."""
    s = api_with(client_terms=["ClienteAlfa", "ClienteBeta"])
    testo = "ClienteAlfa e ClienteBeta"
    a = s.anonymize(testo, tenant="t-uno", format="text")["output"]
    token = re.findall(r"CLIENT-[A-Za-z0-9]+", a)
    assert len(token) == 2 and token[0] != token[1]
    assert s.anonymize(testo, tenant="t-uno", format="text")["output"] == a
    assert s.anonymize(testo, tenant="t-due", format="text")["output"] != a


@pytest.mark.parametrize("env,atteso", [
    ({"LOGMASK_CLIENT_TERM_MODE": "elide"}, "[ELIDED]"),
    ({"LOGMASK_CLIENT_TERM_MODE": "label"}, "[CLIENTE]"),
    ({"LOGMASK_CLIENT_TERM_MODE": "label", "LOGMASK_CLIENT_TERM_LABEL": "[OMISSIS]"}, "[OMISSIS]"),
], ids=["elide", "label", "etichetta"])
def test_client_term_mode(api_with, env, atteso):
    """Doc tecnica §5: LOGMASK_CLIENT_TERM_MODE e _LABEL."""
    s = api_with(env={**env, "LOGMASK_CLIENT_TERMS": "Zenith"})
    out = s.anonymize("per Zenith oggi", format="text")["output"]
    assert out == f"per {atteso} oggi"


def test_client_terms_ricaricati_a_caldo(api_with):
    """Doc tecnica §5: i file dati sono ricaricati a caldo."""
    s = api_with()
    testo = "contratto Zenith firmato"
    assert s.anonymize(testo, format="text")["output"] == testo
    (s.data / "client_terms.txt").write_text("Zenith\n", encoding="utf-8")
    assert "Zenith" not in s.anonymize(testo, format="text")["output"]


def test_person_terms_token_singolo(api_with):
    """person_terms.txt.example: mascherati anche da soli, reversibili."""
    s = api_with(person_terms=["Kowalski"])
    testo = "ticket aperto da Kowalski stamattina"
    out = s.anonymize(testo, format="text")["output"]
    assert "Kowalski" not in out and out.startswith("ticket aperto da ") and out.endswith(" stamattina")
    assert s.restore(out, format="text") == testo


@pytest.mark.parametrize("termine,host", [("zsrv-*", "zsrv-archivio"), ("*QNS", "KDA01QNS"),
                                          ("KDA*QNS", "KDAxxQNS"), ("server-sso", "server-sso"),
                                          ("*.WORKGROUP", "pc7.WORKGROUP")])
def test_host_terms(api_with, termine, host):
    """host_terms.txt.example: nomi letterali e '*' in ogni posizione, nel testo libero."""
    s = api_with(host_terms=[termine])
    testo = f"errore su {host} stamattina"
    out = s.anonymize(testo, format="text")["output"]
    assert host not in out and out.startswith("errore su ") and out.endswith(" stamattina")
    assert s.restore(out, format="text") == testo


def test_host_terms_asterisco_solo_ignorato(api_with):
    """host_terms.txt.example: un '*' da solo viene ignorato."""
    s = api_with(host_terms=["*"])
    out = s.anonymize("errore generico stamattina user=mrossi", format="text")["output"]
    assert out.startswith("errore generico stamattina ") and "mrossi" not in out


def test_tenant_networks(api_with):
    """tenant_networks.txt.example e Doc tecnica §6: mascherate anche con solo IP interni."""
    s = api_with(tenant_networks=["203.0.113.0/24"])
    testo = "a=203.0.113.9 b=198.51.100.9"
    out = s.anonymize(testo, format="text", ip_mode="internal")["output"]
    assert "203.0.113.9" not in out and "b=198.51.100.9" in out
    assert s.restore(out, format="text") == testo
    spento = s.anonymize(testo, format="text", ip_mode="internal", mask_tenant_networks=False)["output"]
    assert spento == testo


def test_keep_fields(api_with):
    """keep_fields.txt.example: colonna tenuta in Safe mode, nome normalizzato."""
    s = api_with(keep_fields=["Zz Campo Ignoto"])
    testo = json.dumps({"username": "mrossi", "zz_campo_ignoto": "PRATICA-7788", "zz_altro": "PRATICA-9999"})
    d = json.loads(s.anonymize(testo, format="json")["output"])
    assert d["zz_campo_ignoto"] == "PRATICA-7788"
    assert d["zz_altro"] == "[ELIDED]" and d["username"].startswith("usr-")


@pytest.mark.parametrize("formato,testo", [
    ("json", '{"full_name":"Mario Rossi","severity":"high"}'),
    ("csv", "full_name,severity\nMario Rossi,high\n"),
    ("text", "full_name: Mario Rossi\nseverity=high"),
], ids=["json", "csv", "testo"])
def test_persona_in_campo_etichettato(api, formato, testo):
    """DLP_POLICY.md: nome e cognome in un campo o testo etichettato."""
    r = api.anonymize(testo, tenant="t-persona", format=formato)
    assert "Mario" not in r["output"] and "Rossi" not in r["output"] and "high" in r["output"]
    primo("person", r["output"])
    back = api.restore(r["output"], tenant="t-persona", format=formato)
    assert "Mario Rossi" in back

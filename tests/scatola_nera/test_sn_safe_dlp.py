"""Safe mode e categorie DLP (Doc tecnica §11, DLP_POLICY.md, VENDOR_KITS.md)."""
import json

import pytest
from sn_aiuti import (
    CF,
    IBAN,
    INDIRIZZO,
    PEM,
    PIVA,
    SEGRETO,
    TELEFONO,
    TOKEN_URL,
    UUID,
    tn,
)

IGNOTI = [
    ("json", '{"username":"mrossi","zz_campo_ignoto":"PRATICA-7788"}'),
    ("ndjson", '{"username":"mrossi","zz_campo_ignoto":"PRATICA-7788"}'),
    ("csv", "username,zz_campo_ignoto\nmrossi,PRATICA-7788\n"),
    ("cef", "CEF:0|a|b|1|1|n|1|suser=mrossi zzCampoIgnoto=PRATICA-7788"),
    ("leef", "LEEF:1.0|a|b|1|1|usrName=mrossi\tzzCampoIgnoto=PRATICA-7788"),
]


@pytest.mark.parametrize("formato,testo", IGNOTI, ids=[c[0] for c in IGNOTI])
def test_safe_mode_elide_ignoti(api, formato, testo):
    """Doc tecnica §11: con Safe mode il campo non classificato e' eliso."""
    r = api.anonymize(testo, tenant=tn("safe" + formato), format=formato, safe_mode=True)
    assert "PRATICA-7788" not in r["output"] and "[ELIDED]" in r["output"]
    assert "mrossi" not in r["output"] and r["blocked"] is False


@pytest.mark.parametrize("formato,testo", IGNOTI, ids=[c[0] for c in IGNOTI])
def test_senza_safe_mode_bloccato(api, formato, testo):
    """VENDOR_KITS.md: senza Safe mode un campo non riconosciuto blocca l'output."""
    r = api.anonymize(testo, tenant=tn("nosafe" + formato), format=formato, safe_mode=False)
    assert r["blocked"] is True and r["verification"] == "blocked"


def test_safe_mode_campo_ignoto_vuoto(api):
    """VENDOR_KITS.md: la regola vale per i campi popolati; un campo vuoto non blocca."""
    r = api.anonymize('{"username":"mrossi","zz_campo_ignoto":""}', tenant=tn("vuotoign"), format="json",
                      safe_mode=False)
    assert r["blocked"] is False and json.loads(r["output"])["zz_campo_ignoto"] == ""


# categoria -> (testo, valore sensibile, prefisso del token)
CATEGORIE = {
    "credentials": (f"password={SEGRETO} stato=ok", SEGRETO, "secret-"),
    "private_key": (f"k:\n{PEM}\nstato=ok", "FINTACHIAVEFINTACHIAVE", "secret-"),
    "tax_id": (f"codice_fiscale: {CF}\nstato=ok", CF, "cf-"),
    "iban": (f"iban: {IBAN}\nstato=ok", IBAN, "iban-"),
    "phone": (f"telefono: {TELEFONO}\nstato=ok", TELEFONO, "tel-"),
    "person_name": ("full_name: Mario Rossi\nstato=ok", "Mario Rossi", "person-"),
    "address": (f"indirizzo: {INDIRIZZO}\nstato=ok", INDIRIZZO, "addr-"),
    "vat_id": (f"partita_iva: {PIVA}\nstato=ok", PIVA, "vat-"),
    "cloud_id": (f"azure_tenant_id={UUID}\nstato=ok", UUID, "cloud-"),
    "sensitive_url": (f"cb=https://app.hooli.net/cb?code={TOKEN_URL}\nstato=ok", TOKEN_URL, "secret-"),
}
SEGRETI = ("credentials", "private_key", "sensitive_url")


def _chiedi(api, categoria, azione):
    testo, valore, prefisso = CATEGORIE[categoria]
    t = tn(categoria + azione)
    politica = {categoria: azione}
    if categoria == "sensitive_url" and azione == "keep":
        politica["credentials"] = "keep"  # le due categorie possono sovrapporsi
    r = api.anonymize(testo, tenant=t, format="text", dlp_policy=politica, url_mode="none")
    return t, testo, valore, prefisso, r


@pytest.mark.parametrize("categoria", CATEGORIE)
def test_dlp_pseudonymize(api, categoria):
    """DLP_POLICY.md, Azioni: pseudonymize sostituisce con un token (reversibile per i non segreti)."""
    t, testo, valore, prefisso, r = _chiedi(api, categoria, "pseudonymize")
    assert r["blocked"] is False and valore not in r["output"]
    assert prefisso in r["output"] and "stato=ok" in r["output"]
    if categoria not in SEGRETI:
        assert api.restore(r["output"], tenant=t, format="text") == testo


@pytest.mark.parametrize("categoria", CATEGORIE)
def test_dlp_redact(api, categoria):
    """DLP_POLICY.md: redact mette [ELIDED] e non e' reversibile."""
    t, _, valore, _, r = _chiedi(api, categoria, "redact")
    assert r["blocked"] is False and valore not in r["output"]
    assert "[ELIDED]" in r["output"] and "stato=ok" in r["output"]
    assert valore not in api.restore(r["output"], tenant=t, format="text")


@pytest.mark.parametrize("categoria", CATEGORIE)
def test_dlp_block(api, categoria):
    """DLP_POLICY.md: block marca il risultato BLOCCATO."""
    *_, r = _chiedi(api, categoria, "block")
    assert r["blocked"] is True and r["verification"] == "blocked"


@pytest.mark.parametrize("categoria", CATEGORIE)
def test_dlp_keep(api, categoria):
    """DLP_POLICY.md: keep lascia il valore e non lo conta come violazione."""
    _, _, valore, _, r = _chiedi(api, categoria, "keep")
    assert valore in r["output"] and r["blocked"] is False


@pytest.mark.parametrize("categoria", CATEGORIE)
def test_dlp_default(api, categoria):
    """Doc tecnica §11, colonna Default: redact per i segreti, pseudonymize per il resto."""
    testo, valore, prefisso = CATEGORIE[categoria]
    out = api.anonymize(testo, tenant=tn("def" + categoria), format="text", url_mode="none")["output"]
    assert valore not in out
    assert ("[ELIDED]" if categoria in SEGRETI else prefisso) in out


def test_dlp_su_campo_keep_del_kit(api):
    """DLP_POLICY.md: il DLP si applica anche ai campi classificati keep."""
    out = api.anonymize(json.dumps({"username": "mrossi", "severity": f"password={SEGRETO}"}),
                        tenant=tn("keepdlp"), format="json")["output"]
    assert SEGRETO not in out and "mrossi" not in out


@pytest.mark.parametrize("azione", ["nascondi", "", "BLOCK ", None])
def test_dlp_azione_non_valida(api, azione):
    """openapi.json, AnonReq.dlp_policy: solo pseudonymize, redact, block, keep."""
    r = api.post("/api/anonymize", json={"tenant": "acme", "text": "x", "dlp_policy": {"iban": azione}})
    assert r.status_code == 422, (r.status_code, r.text)


def test_dlp_categoria_inesistente_non_indebolisce(api):
    """DLP_POLICY.md: le categorie omesse assumono il default, anche con un nome errato."""
    r = api.post("/api/anonymize", json={"tenant": tn("catx"), "text": f"password={SEGRETO}", "format": "text",
                                         "dlp_policy": {"password_varie": "keep"}})
    assert r.status_code < 500
    if r.status_code == 200:
        assert SEGRETO not in r.json()["output"]

"""Determinismo, tenant, idempotenza, policy IP e URL (Doc tecnica §2, §6, §8)."""
import re

import pytest
from sn_aiuti import CF, IBAN, TELEFONO, primo, tn

MISTO = (f"user=mrossi mail=mrossi@acme-corp.com src=10.1.2.3 dst=203.0.113.9 host srv-01.acme-corp.com\n"
         f"mac 00:1a:2b:3c:4d:5e codice_fiscale: {CF}\niban: {IBAN}\ntelefono: {TELEFONO}\n"
         "full_name: Mario Rossi\n")


def test_chiamate_ripetute_identiche(api):
    """Doc tecnica §8: pseudonimi deterministici tra chiamate."""
    t = tn("rip")
    uscite = {api.anonymize(MISTO, tenant=t, format="text")["output"] for _ in range(4)}
    assert len(uscite) == 1 and "mrossi" not in uscite.pop()


@pytest.mark.parametrize("testo,valore", [("user=mrossi", "mrossi"), ("src=10.1.2.3", "10.1.2.3"),
                                          ("mail a@acme-corp.com", "a@acme-corp.com"),
                                          (f"iban: {IBAN}", IBAN)], ids=["user", "ip", "email", "iban"])
def test_tenant_diversi_token_diversi(api, testo, valore):
    """Doc tecnica §2: due tenant non condividono gli pseudonimi."""
    a = api.anonymize(testo, tenant=tn("A" + testo), format="text")["output"]
    b = api.anonymize(testo, tenant=tn("B" + testo), format="text")["output"]
    assert valore not in a and valore not in b and a != b


def test_tenant_sbagliato_non_rivela(api):
    """Doc tecnica §14: il ripristino con un altro tenant lascia gli pseudonimi."""
    out = api.anonymize(MISTO, tenant=tn("giusto"), format="text")["output"]
    altro = tn("sbagliato")
    api.anonymize("user=lbianchi src=10.9.9.9", tenant=altro, format="text")
    assert api.restore(out, tenant=altro, format="text") == out
    assert api.restore(out, tenant=tn("giusto"), format="text") == MISTO


@pytest.mark.parametrize("subnet", [True, False], ids=["preserva", "normale"])
def test_centinaia_di_ip_senza_collisioni(api, subnet):
    """Doc tecnica §6 e §8: IP diversi, token diversi; ripristino esatto."""
    t = tn(f"molti{subnet}")
    ips = [f"10.{a}.{b}.{h}" for a, b in ((1, 1), (1, 2), (7, 3)) for h in range(1, 141)]
    testo = "\n".join(f"src={ip}" for ip in ips)
    out = api.anonymize(testo, tenant=t, format="text", preserve_subnet=subnet)["output"]
    nuovi = [riga.removeprefix("src=") for riga in out.split("\n")]
    assert len(nuovi) == len(ips) and len(set(nuovi)) == len(ips)
    assert all(n.startswith("198.18.") for n in nuovi)
    assert api.restore(out, tenant=t, format="text") == testo


def test_preserva_subnet(api):
    """Doc tecnica §6: stessa /24, stessa /24 sintetica; /24 diverse restano diverse."""
    out = api.anonymize("10.5.5.1 10.5.5.200 10.5.6.1", tenant=tn("sub"), format="text",
                        preserve_subnet=True)["output"].split()
    reti = [x.rsplit(".", 1)[0] for x in out]
    assert reti[0] == reti[1] != reti[2] and len(set(out)) == 3


def test_due_modalita_subnet_senza_collisioni(api):
    """Doc tecnica §6: le /24 di 'preserva subnet' non sono usate dalla modalita' normale."""
    t = tn("due-modi")
    uno = [f"10.1.1.{h}" for h in range(1, 100)]
    due = [f"10.2.2.{h}" for h in range(1, 100)]
    a = api.anonymize(" ".join(uno), tenant=t, format="text", preserve_subnet=True)["output"]
    b = api.anonymize(" ".join(due), tenant=t, format="text", preserve_subnet=False)["output"]
    assert not {x.rsplit(".", 1)[0] for x in a.split()} & {x.rsplit(".", 1)[0] for x in b.split()}
    assert api.restore(a + "\n" + b, tenant=t, format="text") == " ".join(uno) + "\n" + " ".join(due)


def test_utenti_diversi_token_diversi(api):
    """Doc tecnica §8: valori diversi, token diversi (300 utenti)."""
    testo = "\n".join(f"user=utente{i:03d}" for i in range(300))
    out = api.anonymize(testo, tenant=tn("utenti"), format="text")["output"]
    assert "utente0" not in out
    assert len(set(re.findall(r"usr-[a-z0-9]+", out))) == 300


@pytest.mark.parametrize("formato,testo", [
    ("text", MISTO),
    ("json", '{"username":"mrossi","source_ip":"10.1.2.3","hostname":"srv-01.acme-corp.com","x_ignoto":"v1"}'),
    ("csv", "username,source_ip,hostname\nmrossi,10.1.2.3,srv-01.acme-corp.com\n"),
    ("cef", "CEF:0|a|b|1|1|n|1|suser=mrossi src=10.1.2.3 dhost=srv-01.acme-corp.com"),
    ("syslog", '<134>Jul 12 10:00:00 fw01 vpn: src=10.1.2.3 user="mrossi" action=login'),
], ids=["text", "json", "csv", "cef", "syslog"])
def test_idempotenza(api, formato, testo):
    """Doc tecnica §8: rielaborare un output mascherato non lo cambia."""
    t = tn("idem" + formato)
    uno = api.anonymize(testo, tenant=t, format=formato)["output"]
    assert "mrossi" not in uno
    assert api.anonymize(uno, tenant=t, format=formato)["output"] == uno


IP_TESTO = "src=10.1.2.3 dst=203.0.113.9 fine"


@pytest.mark.parametrize("modo,interno_resta,esterno_resta", [
    ("all", False, False), ("internal", False, True), ("none", True, True)])
def test_policy_ip(api, modo, interno_resta, esterno_resta):
    """Doc tecnica §6, Policy IP."""
    out = api.anonymize(IP_TESTO, tenant=tn("ip" + modo), format="text", ip_mode=modo)["output"]
    assert ("10.1.2.3" in out) is interno_resta
    assert ("203.0.113.9" in out) is esterno_resta
    assert out.endswith(" fine")


def test_ip_default_tutti(api):
    """Doc tecnica §6: il default della policy IP e' 'tutti'."""
    out = api.anonymize(IP_TESTO, tenant=tn("ipdef"), format="text")["output"]
    assert "10.1.2.3" not in out and "203.0.113.9" not in out


URL = "https://intranet.acme-corp.com/pagina?id=7"


@pytest.mark.parametrize("opzioni", [{}, {"url_mode": "all"}], ids=["default", "all"])
def test_policy_url_tutti(api, opzioni):
    """Doc tecnica §6, Policy URL: default 'tutti'."""
    t = tn("url" + str(opzioni))
    testo = f"GET {URL} 200"
    out = api.anonymize(testo, tenant=t, format="text", **opzioni)["output"]
    assert "acme-corp" not in out and out.startswith("GET ") and out.endswith(" 200")
    assert api.restore(out, tenant=t, format="text") == testo


def test_policy_url_nessuno(api):
    """Doc tecnica §6: con 'non anonimizzare URL' l'URL resta."""
    out = api.anonymize(f"GET {URL} da user=mrossi", tenant=tn("urlnone"), format="text", url_mode="none")["output"]
    assert URL in out and "mrossi" not in out


def test_policy_url_solo_cliente(api_with):
    """Doc tecnica §6 e §5 (host_terms): 'solo host del cliente'."""
    s = api_with(host_terms=["*.acme-corp.com"])
    out = s.anonymize(f"GET {URL} poi https://www.hooli.net/a", format="text", url_mode="internal")["output"]
    assert "intranet.acme-corp.com" not in out
    assert "https://www.hooli.net/a" in out


@pytest.mark.parametrize("modo", ["all", "internal", "none"])
@pytest.mark.parametrize("url,valore", [
    ("https://app.hooli.net/cb?access_token=" + "finto" + "token0000123456", "finto" + "token0000123456"),
    ("https://admin:" + "Finta-Pass-99" + "@app.hooli.net/x", "Finta-Pass-99"),
], ids=["query", "userinfo"])
def test_url_credenziali_sempre_trattate(api, modo, url, valore):
    """Doc tecnica §6: credenziali e query sensibili trattate con ogni policy URL."""
    out = api.anonymize(f"GET {url} 200", tenant=tn("cred" + modo), format="text", url_mode=modo)["output"]
    assert valore not in out and out.startswith("GET ")


def test_utente_stesso_token_nel_percorso(api):
    """Doc tecnica §8: utente nel percorso e in chiave/valore, stesso token."""
    out = api.anonymize(r"user=mrossi file C:\Users\mrossi\a.txt", tenant=tn("percorso"), format="text")["output"]
    u = primo("user", out)
    assert "mrossi" not in out and out.count(u) == 2 and out.endswith("\\a.txt")

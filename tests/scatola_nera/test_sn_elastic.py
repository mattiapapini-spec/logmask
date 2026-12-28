"""Scatola nera LM-8: export Elastic ECS (COMPORTAMENTO.md, punti 1-7). Solo dati sintetici."""
import csv
import io
import json
import re

import pytest
from sn_aiuti import FORME, SID, tn

FORMATI = ["piatto", "annidato", "ndjson", "ndjson_annidato", "csv"]
CATALOGHI = ["auto", "elastic_ecs"]
# Campi che servono al rilevamento automatico (specifica, preambolo)
BASE = {"@timestamp": "2026-03-04T10:11:12Z", "ecs.version": "8.11.0", "event.dataset": "windows.security",
        "source.ip": "10.44.5.6", "host.name": "srv-base01.acme-corp.com", "user.name": "base.utente"}
SID2 = SID[:-4] + "2207"
FORMA_SID = r"S-1-5-21-\d+-\d+-\d+-\d+"


# ---------- attrezzi ----------
def annida(piatto):
    radice = {}
    for chiave, valore in piatto.items():
        *rami, foglia = chiave.split(".")
        nodo = radice
        for r in rami:
            nodo = nodo.setdefault(r, {})
        nodo[foglia] = valore
    return radice


def rendi(formato, record):
    if "annidato" in formato:
        record = [annida(r) for r in record]
    if formato == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=list(record[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(record)
        return buf.getvalue()
    if formato.startswith("ndjson"):
        # una riga sola sarebbe un JSON semplice: almeno due record
        record = record * 2 if len(record) == 1 else record
        return "\n".join(json.dumps(r) for r in record) + "\n"
    return json.dumps(record[0] if len(record) == 1 else record)


def appiattisci(nodo, prefisso=""):
    if isinstance(nodo, dict):
        out = {}
        for k, v in nodo.items():
            out.update(appiattisci(v, f"{prefisso}.{k}" if prefisso else k))
        return out
    return {prefisso: nodo}


def leggi(formato, testo):
    """Uscita -> lista di record piatti; fallisce se la struttura non e' piu' leggibile."""
    if formato == "csv":
        return list(csv.DictReader(io.StringIO(testo)))
    if formato.startswith("ndjson"):
        dati = [json.loads(r) for r in testo.splitlines() if r.strip()]
    else:
        dati = json.loads(testo)
        dati = dati if isinstance(dati, list) else [dati]
    return [appiattisci(r) for r in dati]


def maschera(api, formato, record, catalogo="auto", tenant="x"):
    extra = {} if catalogo == "auto" else {"catalog": catalogo}
    return api.anonymize(rendi(formato, record), tenant=tn(tenant), safe_mode=True, ip_mode="all", **extra)


def in_chiaro(sentinelle, testo):
    basso = testo.lower()
    return sorted(s for s in sentinelle if str(s).lower() in basso)


# ---------- punti 1, 2, 7: campi sconosciuti ----------
# Valori senza forma riconoscibile: li puo' proteggere solo la classificazione del campo
IGNOTI = {
    "okta.actor.login": "Zqvorn0001", "okta.actor.display_name": "Zqvorn0002", "labels.referente": "Zqvorn0003",
    "@referente": "Zqvorn0004", "@meta.proprietario": "Zqvorn0005", "Custom.Integrazione.Operatore": "Zqvorn0006",
    "a1.b2.c3.d4.e5.f6.g7.h8.nota": "Zqvorn0007", "acme_crm.contatto.name": "Zqvorn0008",
    "winlog.event_data.ReferenteInterno": "Zqvorn0009", "zeta.x-pack.owner@interno": "Zqvorn0010",
    "labels.Referente Interno": "Zqvorn0011", "OKTA.ACTOR.ALTERNATE": "Zqvorn0012",
    "integrazione.pratica.numero": 918273645501,
}
# Nomi che imitano campi operativi noti, ma sotto un ramo di terzi
IMITAZIONI = {
    "custom.cloud.region": "Zqimit0002", "vendorx.process.name": "Zqimit0003",
    "labels.winlog.channel": "Zqimit0005",
    "integr.host.os.name": "Zqimit0006", "labels.message_owner": "Zqimit0007",
}
# Come sopra, ma tenuti in chiaro dall'elenco generale dei nomi operativi, uguale per ogni kit (LM-19)
IMITAZIONI_GENERALI = {"labels.rule.name": "Zqimit0001", "vendorx.event.duration": "Zqimit0004"}


@pytest.mark.parametrize("catalogo", CATALOGHI)
@pytest.mark.parametrize("formato", FORMATI)
@pytest.mark.parametrize("campi", [IGNOTI, IMITAZIONI, IMITAZIONI_GENERALI],
                         ids=["ignoti", "imitazioni", "imitazioni_generali"])
def test_campo_sconosciuto_mai_in_chiaro(api, campi, formato, catalogo):
    record = [{**BASE, **campi}, {**BASE, **campi}]
    r = maschera(api, formato, record, catalogo)
    perse = in_chiaro(campi.values(), r["output"])
    assert not perse, (r["verification"], r["blocked"], perse, r["output"][:1500])
    righe = leggi(formato, r["output"])
    assert len(righe) == 2
    for riga in righe:
        assert set(riga) == set(record[0])


# Liste di oggetti, liste di stringhe, liste dentro liste, chiavi col punto dentro oggetti
LISTE = {
    **BASE,
    "okta.target": [{"login": "Zqlist0001", "alt.id": "Zqlist0002"}, {"login": "Zqlist0003"}],
    "labels": {"referenti": ["Zqlist0004", "Zqlist0005"], "catena.capo": "Zqlist0006"},
    "@extra": [[{"@chi": "Zqlist0007"}]],
    "vendor": {"a.b": {"c.d": [{"e.f": {"g": "Zqlist0008"}}]}},
    "related": {"ignoto.sotto": [{"Nome.Cognome": "Zqlist0009"}]},
}
SENT_LISTE = [f"Zqlist000{i}" for i in range(1, 10)]


def scheletro(nodo):
    if isinstance(nodo, dict):
        return {k: scheletro(v) for k, v in nodo.items()}
    if isinstance(nodo, list):
        return [scheletro(v) for v in nodo]
    return None


@pytest.mark.parametrize("catalogo", CATALOGHI)
@pytest.mark.parametrize("ndjson", [False, True], ids=["json", "ndjson"])
def test_liste_e_annidamento(api, ndjson, catalogo):
    testo = "\n".join([json.dumps(LISTE)] * 2) if ndjson else json.dumps(LISTE)
    extra = {} if catalogo == "auto" else {"catalog": catalogo}
    r = api.anonymize(testo, tenant=tn("liste"), safe_mode=True, ip_mode="all", **extra)
    perse = in_chiaro(SENT_LISTE, r["output"])
    assert not perse, (r["verification"], perse, r["output"][:1500])
    uscita = [json.loads(x) for x in r["output"].splitlines() if x.strip()] if ndjson else [json.loads(r["output"])]
    assert len(uscita) == (2 if ndjson else 1)
    assert all(scheletro(u) == scheletro(LISTE) for u in uscita), r["output"][:1500]


@pytest.mark.parametrize("formato", FORMATI)
def test_catalogo_forzato_senza_impronte(api, formato):
    """Solo campi sconosciuti, nessun campo di rilevamento: il kit forzato resta fail-closed."""
    campi = {"okta.actor.login": "Zqsolo0001", "labels.referente": "Zqsolo0002", "@chi": "Zqsolo0003"}
    r = maschera(api, formato, [campi, campi], "elastic_ecs")
    assert not in_chiaro(campi.values(), r["output"]), (r["verification"], r["output"])
    assert [set(x) for x in leggi(formato, r["output"])] == [set(campi)] * 2


# ---------- punto 3: campi Windows e user.target.name ----------
WIN = {
    "winlog.event_data.TargetUserName": ("zz.bersaglio", "user"),
    "winlog.event_data.SubjectUserName": ("zz.soggetto", "user"),
    "winlog.event_data.TargetUserSid": (SID, "sid"),
    "winlog.event_data.SubjectUserSid": (SID2, "sid"),
    "winlog.event_data.IpAddress": ("10.77.88.99", "ipv4"),
    "winlog.event_data.WorkstationName": ("WKS-ZQPOSTO07", "host"),
    "user.target.name": ("zz.destinatario", "user"),
}
# Per il nome NetBIOS il prefisso del token host e' accettato anche senza ".masked.local"
# Per i campi SID la doc (par. 9 e 10) ammette sia il SID sintetico sia il token utente
FORME_WIN = {"user": FORME["user"], "sid": FORMA_SID, "ipv4": FORME["ipv4"],
             "host": r"(?i:host)-[A-Za-z0-9.\-]+"}


@pytest.mark.parametrize("catalogo", CATALOGHI)
@pytest.mark.parametrize("formato", FORMATI)
def test_windows_pseudonimi_reversibili(api, formato, catalogo):
    record = [{**BASE, **{k: v for k, (v, _) in WIN.items()}}]
    r = maschera(api, formato, record, catalogo, f"win-{formato}-{catalogo}")
    riga = leggi(formato, r["output"])[0]
    errori = {k: riga.get(k) for k, (v, forma) in WIN.items()
              if not re.fullmatch(FORME_WIN[forma], str(riga.get(k))) or str(riga.get(k)).lower() == v.lower()}
    assert not errori, errori
    assert not in_chiaro([v for v, _ in WIN.values()], r["output"])
    assert r["verification"] == "pass" and not r["blocked"]
    tornato = leggi(formato, api.restore(r["output"], tenant=tn(f"win-{formato}-{catalogo}")))[0]
    assert {k: tornato[k] for k in WIN} == {k: v for k, (v, _) in WIN.items()}


@pytest.mark.parametrize("valore", ["ZQADMIN", "zq_svc-backup$", "Zq.Maiuscolo", "zqsenzapunto"])
def test_nomi_utente_insoliti(api, valore):
    record = [{**BASE, "winlog.event_data.TargetUserName": valore, "user.target.name": valore}]
    r = maschera(api, "annidato", record, tenant=f"ins-{valore}")
    riga = leggi("annidato", r["output"])[0]
    a, b = riga["winlog.event_data.TargetUserName"], riga["user.target.name"]
    assert a != "[ELIDED]" and b != "[ELIDED]" and not in_chiaro([valore], r["output"]), (a, b)
    tornato = leggi("annidato", api.restore(r["output"], tenant=tn(f"ins-{valore}")))[0]
    assert tornato["winlog.event_data.TargetUserName"] == valore and tornato["user.target.name"] == valore


# ---------- punto 4: coerenza ----------
@pytest.mark.parametrize("formato", FORMATI)
def test_stesso_valore_stesso_pseudonimo(api, formato):
    record = [{**BASE, "winlog.event_data.TargetUserName": BASE["user.name"],
               "winlog.event_data.SubjectUserName": BASE["user.name"], "user.target.name": BASE["user.name"],
               "winlog.event_data.IpAddress": BASE["source.ip"],
               "winlog.event_data.WorkstationName": BASE["host.name"]}]
    riga = leggi(formato, maschera(api, formato, record, tenant=f"coe-{formato}")["output"])[0]
    utenti = {riga[k] for k in ("user.name", "user.target.name", "winlog.event_data.TargetUserName",
                                "winlog.event_data.SubjectUserName")}
    assert len(utenti) == 1 and re.fullmatch(FORME["user"], utenti.pop()), riga
    assert riga["source.ip"] == riga["winlog.event_data.IpAddress"] != BASE["source.ip"], riga
    assert re.fullmatch(FORME["ipv4"], riga["source.ip"]), riga
    assert riga["host.name"] == riga["winlog.event_data.WorkstationName"] != BASE["host.name"], riga


# ---------- punto 5: campi operativi leggibili ----------
OPERATIVI = {
    "process.pid": 4712, "process.name": "svchost.exe", "network.bytes": 182736,
    "http.request.method": "POST", "http.response.status_code": 403, "source.geo.country_name": "Italy",
    "host.os.name": "Windows Server 2022", "dns.question.type": "AAAA",
    "threat.tactic.name": "Credential Access", "threat.technique.id": "T1110",
    "rule.name": "Multiple Failed Logons", "winlog.channel": "Security", "winlog.event_data.LogonType": "10",
    "cloud.provider": "aws", "cloud.region": "eu-south-1", "event.duration": 1500000, "tls.version": "1.3",
}


@pytest.mark.parametrize("catalogo", CATALOGHI)
@pytest.mark.parametrize("formato", FORMATI)
def test_operativi_leggibili(api, formato, catalogo):
    r = maschera(api, formato, [{**BASE, **OPERATIVI}], catalogo)
    riga = leggi(formato, r["output"])[0]
    errori = {k: riga.get(k) for k, v in OPERATIVI.items() if str(riga.get(k)) != str(v)}
    assert not errori, errori
    assert r["verification"] == "pass" and not r["blocked"]


def test_operativi_in_liste(api):
    doc = annida(BASE)
    doc["threat"] = {"tactic": {"name": ["Credential Access", "Lateral Movement"]},
                     "technique": {"id": ["T1110", "T1021"]}}
    doc["dns"] = {"question": [{"type": "A"}, {"type": "MX"}]}
    r = api.anonymize(json.dumps(doc), tenant=tn("oplist"), safe_mode=True, ip_mode="all")
    out = json.loads(r["output"])
    assert out["threat"] == doc["threat"] and out["dns"] == doc["dns"], out


# ---------- punto 6: campi di testo ----------
IDENTITA = ["10.99.3.4", "zq.posta@acme-corp.com", "srv-zqtesto09.acme-corp.com", "zqutente.testo"]
FRASE = ("failed logon from 10.99.3.4 mail zq.posta@acme-corp.com on srv-zqtesto09.acme-corp.com "
         "by ACMEDOM\\zqutente.testo retry scheduled")
TESTI = ["message", "process.command_line", "winlog.event_data.CommandLine", "registry.data.strings"]


@pytest.mark.parametrize("catalogo", CATALOGHI)
@pytest.mark.parametrize("formato", FORMATI)
def test_testo_leggibile_senza_identita(api, formato, catalogo):
    record = [{**BASE, **{k: FRASE for k in TESTI}}]
    r = maschera(api, formato, record, catalogo)
    riga = leggi(formato, r["output"])[0]
    for k in TESTI:
        v = riga[k]
        assert not in_chiaro(IDENTITA, v), (k, v)
        assert v.startswith("failed logon from ") and v.endswith(" retry scheduled"), (k, v)
        assert " mail " in v and " on " in v and " by " in v, (k, v)


@pytest.mark.parametrize("catalogo", CATALOGHI)
def test_testo_in_lista(api, catalogo):
    """registry.data.strings in ECS e' un array."""
    doc = annida(BASE)
    doc["registry"] = {"data": {"strings": [FRASE, "start type auto"]}}
    extra = {} if catalogo == "auto" else {"catalog": catalogo}
    r = api.anonymize(json.dumps(doc), tenant=tn("reglist"), safe_mode=True, ip_mode="all", **extra)
    s = json.loads(r["output"])["registry"]["data"]["strings"]
    assert len(s) == 2 and s[1] == "start type auto", s
    assert s[0].startswith("failed logon from ") and not in_chiaro(IDENTITA, s[0]), s


# ---------- punto 2: verifica su piu' valori insieme ----------
@pytest.mark.parametrize("formato", FORMATI)
def test_mai_pass_con_valori_in_chiaro(api, formato):
    record = [{**BASE, **IGNOTI, **{k: v for k, (v, _) in WIN.items()}, "message": FRASE}]
    r = maschera(api, formato, record)
    sentinelle = [*IGNOTI.values(), *(v for v, _ in WIN.values()), *IDENTITA, BASE["user.name"], BASE["host.name"],
                  BASE["source.ip"]]
    perse = in_chiaro(sentinelle, r["output"])
    assert not (r["verification"] == "pass" and perse), perse
    assert not perse, (r["verification"], perse)


# ---------- CLI ----------
@pytest.mark.parametrize("catalogo", CATALOGHI)
@pytest.mark.parametrize("formato", ["annidato", "ndjson", "csv"])
def test_cli(cli, formato, catalogo):
    record = [{**BASE, **IGNOTI, **OPERATIVI, **{k: v for k, (v, _) in WIN.items()}}]
    est = {"annidato": "json", "ndjson": "ndjson", "csv": "csv"}[formato]
    ingresso = cli.write(f"in.{est}", rendi(formato, record))
    extra = [] if catalogo == "auto" else ["--catalog", catalogo]
    r = cli.run("anonymize", "--tenant", "acme", "--format", "auto", "--safe", "--ip-mode", "all", *extra,
                ingresso, "-o", f"out.{est}")
    assert r.returncode == 0, (r.returncode, r.stderr[-1500:])
    uscita = cli.read(f"out.{est}")
    sentinelle = [*IGNOTI.values(), *(v for v, _ in WIN.values())]
    assert not in_chiaro(sentinelle, uscita), in_chiaro(sentinelle, uscita)
    riga = leggi(formato, uscita)[0]
    assert set(riga) == set(record[0])
    assert {k: str(riga[k]) for k in OPERATIVI} == {k: str(v) for k, v in OPERATIVI.items()}
    assert all(riga[k] != "[ELIDED]" for k in WIN), {k: riga[k] for k in WIN}
    r = cli.run("deanonymize", "--tenant", "acme", "--format", "auto", f"out.{est}", "-o", f"back.{est}")
    assert r.returncode == 0, r.stderr[-1500:]
    tornato = leggi(formato, cli.read(f"back.{est}"))[0]
    assert {k: tornato[k] for k in WIN} == {k: v for k, (v, _) in WIN.items()}

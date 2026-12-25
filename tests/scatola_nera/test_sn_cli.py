"""Riga di comando (cli_help.txt, DLP_POLICY.md 'CLI')."""
import json
import re

import pytest
from sn_aiuti import SEGRETO

TESTO = "user=mrossi src=10.1.2.3 dst=203.0.113.9 fine\n"


def anon(cli, testo, *opzioni, nome="in.log", tenant="acme"):
    """Lancia anonymize e restituisce (processo, percorso di uscita)."""
    uscita = cli.dir / "out.txt"
    r = cli.run("anonymize", "--tenant", tenant, *opzioni, cli.write(nome, testo), "-o", str(uscita))
    return r, uscita


def test_cli_andata_e_ritorno(cli):
    """cli_help: anonymize e deanonymize, uscita 0, ripristino esatto."""
    r, out = anon(cli, TESTO)
    assert r.returncode == 0, r.stderr
    mascherato = out.read_text(encoding="utf-8")
    assert "mrossi" not in mascherato and "10.1.2.3" not in mascherato and "fine" in mascherato
    r = cli.run("deanonymize", "--tenant", "acme", str(out), "-o", str(cli.dir / "back.txt"))
    assert r.returncode == 0, r.stderr
    assert cli.read("back.txt") == TESTO


def test_cli_stessa_uscita_e_tenant_diversi(cli):
    """Doc tecnica §8: deterministico per tenant; il tenant sbagliato non ripristina."""
    a = anon(cli, TESTO)[1].read_text(encoding="utf-8")
    assert anon(cli, TESTO)[1].read_text(encoding="utf-8") == a
    assert anon(cli, TESTO, tenant="globex")[1].read_text(encoding="utf-8") != a
    r = cli.run("deanonymize", "--tenant", "globex", cli.write("a.txt", a), "-o", str(cli.dir / "b.txt"))
    assert r.returncode == 0, r.stderr
    assert "mrossi" not in cli.read("b.txt") and "10.1.2.3" not in cli.read("b.txt")


@pytest.mark.parametrize("formato,testo", [
    ("csv", "username,severity\nmrossi,high\n"),
    ("json", '{"username":"mrossi","severity":"high"}'),
    ("ndjson", '{"username":"mrossi","severity":"high"}\n'),
    ("cef", "CEF:0|a|b|1|1|n|1|suser=mrossi"),
    ("leef", "LEEF:1.0|a|b|1|1|usrName=mrossi"),
    ("syslog", '<134>Jul 12 10:00:00 fw01 vpn: user="mrossi" action=login'),
])
def test_cli_formati(cli, formato, testo):
    """cli_help: --format per ogni formato strutturato."""
    r, out = anon(cli, testo, "--format", formato, "--safe", nome="in." + formato)
    assert r.returncode == 0, r.stderr
    assert "mrossi" not in out.read_text(encoding="utf-8") and "usr-" in out.read_text(encoding="utf-8")


@pytest.mark.parametrize("modo,interno,esterno", [("all", False, False), ("internal", False, True),
                                                  ("none", True, True)])
def test_cli_ip_mode(cli, modo, interno, esterno):
    """cli_help: --ip-mode."""
    r, out = anon(cli, TESTO, "--ip-mode", modo)
    assert r.returncode == 0, r.stderr
    s = out.read_text(encoding="utf-8")
    assert ("10.1.2.3" in s) is interno and ("203.0.113.9" in s) is esterno and "mrossi" not in s


def test_cli_preserve_subnet(cli):
    """cli_help: --preserve-subnet, stessa /24 nella stessa /24 sintetica."""
    r, out = anon(cli, "10.5.5.1 10.5.5.200", "--preserve-subnet")
    assert r.returncode == 0, r.stderr
    a, b = out.read_text(encoding="utf-8").split()
    assert a != b and a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0] and not a.startswith("10.")


def test_cli_keep_domain(cli):
    """cli_help: --keep-domain maschera solo la parte locale."""
    r, out = anon(cli, "mail mrossi@acme-corp.com ok", "--keep-domain")
    assert r.returncode == 0, r.stderr
    s = out.read_text(encoding="utf-8")
    assert "mrossi" not in s and "@acme-corp.com" in s


def test_cli_types(cli):
    """cli_help: --types limita i tipi in modalita' testo."""
    r, out = anon(cli, "ip 10.1.2.3 mac 00:1a:2b:3c:4d:5e", "--types", "ipv4")
    assert r.returncode == 0, r.stderr
    s = out.read_text(encoding="utf-8")
    assert "10.1.2.3" not in s and "00:1a:2b:3c:4d:5e" in s


@pytest.mark.parametrize("azione,presente", [("keep", True), ("redact", False), ("pseudonymize", False)])
def test_cli_dlp(cli, azione, presente):
    """DLP_POLICY.md CLI: --dlp CATEGORIA=AZIONE."""
    r, out = anon(cli, f"password={SEGRETO} user=mrossi", "--dlp", f"credentials={azione}")
    assert r.returncode == 0, r.stderr
    s = out.read_text(encoding="utf-8")
    assert (SEGRETO in s) is presente and "mrossi" not in s


def test_cli_dlp_policy_file(cli):
    """DLP_POLICY.md CLI: --dlp-policy con file JSON."""
    politica = cli.write("p.json", json.dumps({"credentials": "keep"}))
    r, out = anon(cli, f"password={SEGRETO} user=mrossi", "--dlp-policy", politica)
    assert r.returncode == 0, r.stderr
    s = out.read_text(encoding="utf-8")
    assert SEGRETO in s and "mrossi" not in s


@pytest.mark.parametrize("testo,opzioni", [
    (f"password={SEGRETO}", ("--dlp", "credentials=block")),
    ('{"username":"mrossi","zz_campo_ignoto":"PRATICA-7788"}', ("--format", "json")),
], ids=["dlp-block", "senza-safe"])
def test_cli_bloccato_niente_file(cli, testo, opzioni):
    """DLP_POLICY.md e VENDOR_KITS.md: output bloccato, uscita diversa da 0 e nessun file."""
    r, out = anon(cli, testo, *opzioni)
    assert r.returncode != 0, r.stdout
    assert not out.exists()
    assert SEGRETO not in r.stderr


@pytest.mark.parametrize("opzioni", [
    ("--dlp", "credentials=nascondi"), ("--dlp", "senza_uguale"), ("--format", "xml"),
    ("--ip-mode", "boh"), ("--catalog", "vendor_inesistente"), ("--dlp-policy", "non-esiste.json"),
])
def test_cli_opzioni_non_valide(cli, opzioni):
    """cli_help: valori non ammessi, uscita diversa da 0 e nessun file."""
    r, out = anon(cli, f"password={SEGRETO}", *opzioni)
    assert r.returncode != 0 and not out.exists()


def test_cli_ingresso_mancante_e_tenant_mancante(cli):
    """cli_help: input e --tenant obbligatori."""
    out = cli.dir / "out.txt"
    r = cli.run("anonymize", "--tenant", "acme", str(cli.dir / "non-esiste.log"), "-o", str(out))
    assert r.returncode != 0 and not out.exists()
    r = cli.run("anonymize", cli.write("in.log", TESTO), "-o", str(out))
    assert r.returncode == 2 and not out.exists()


def test_cli_lookup(cli):
    """cli_help, lookup: risolve un valore nei due versi."""
    token = re.search(r"usr-[a-z0-9]+", anon(cli, TESTO)[1].read_text(encoding="utf-8")).group(0)
    avanti = cli.run("lookup", "--tenant", "acme", "mrossi")
    indietro = cli.run("lookup", "--tenant", "acme", token)
    assert avanti.returncode == 0 and token in avanti.stdout
    assert indietro.returncode == 0 and "mrossi" in indietro.stdout
    assert "mrossi" not in cli.run("lookup", "--tenant", "globex", token).stdout


def test_cli_vault_cifrato(cli):
    """Doc tecnica §2: gli originali nel vault sono cifrati."""
    assert anon(cli, "user=utentesegretissimo")[0].returncode == 0
    for f in cli.data.glob("**/*"):
        if f.is_file() and f.suffix != ".log":
            assert b"utentesegretissimo" not in f.read_bytes(), f.name

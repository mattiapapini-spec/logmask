"""Attrezzi per i test a scatola nera (Q-BB-LM).

Qui non c'e' nessuna verifica: solo l'avvio di LogMask come lo usa una persona,
cioe' il servizio HTTP in un processo a parte e la CLI. Nessun test di questa
cartella importa i moduli di LogMask.
"""
import base64
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx2 as httpx
import pytest

REPO = Path(os.environ.get("LOGMASK_REPO", Path(__file__).resolve().parents[2]))
# Chiave fissa e finta: gli pseudonimi dipendono dalla chiave, e con una chiave
# casuale lo stesso test passerebbe o fallirebbe a seconda del giro.
CHIAVE = base64.b64encode(b"scatola-nera-chiave-finta-32byte").decode()
# Secondi oltre i quali il servizio si considera bloccato: i testi delle prove sono piccoli.
ATTESA = 20
PASSWORD = "Prova-Scatola-Nera-2026!"
CONFIG_FILES = ("client_terms", "host_terms", "tenant_networks", "person_terms", "keep_fields")

# Difetti gia' trovati da questi test, in attesa di correzione. Il test resta
# com'e' stato scritto dal comportamento promesso: qui si dice solo quale voce lo
# correggera'. Chi corregge toglie la riga (strict: se il test passa, la suite lo dice).
_DOCX = "test_sn_docx.py::test_docx_"
DIFETTI_NOTI = {
    "LM-7": [_DOCX + f"posti_nascosti[{n}]" for n in ("testo-eliminato", "destinazione-mailto")],
    "LM-9": ["test_sn_determinismo.py::test_tenant_sbagliato_non_rivela",
             "test_sn_determinismo.py::test_idempotenza[text]",
             _DOCX + "altri_tipi[persona]",
             "test_sn_safe_dlp.py::test_dlp_keep[person_name]",
             "test_sn_token.py::test_token_reversibile[persona]"],
    "LM-10": ["test_sn_token.py::test_token_reversibile[piva]"]
             + [f"test_sn_safe_dlp.py::test_dlp_{a}[vat_id]" for a in ("pseudonymize", "redact", "block", "default")],
    "LM-11": ["test_sn_determinismo.py::test_policy_url_nessuno",
              "test_sn_determinismo.py::test_policy_url_solo_cliente",
              "test_sn_cli.py::test_cli_keep_domain"],
    "LM-12": ["test_sn_cli.py::test_cli_dlp[keep-True]", "test_sn_cli.py::test_cli_dlp[pseudonymize-False]",
              "test_sn_cli.py::test_cli_dlp_policy_file", "test_sn_config.py::test_persona_in_campo_etichettato[csv]"]
             + [f"test_sn_safe_dlp.py::test_dlp_{a}[sensitive_url]" for a in ("pseudonymize", "block", "keep")],
    "LM-13": ["test_sn_config.py::test_person_terms_token_singolo"],
    "LM-14": ["test_sn_cli.py::test_cli_bloccato_niente_file[dlp-block]"],
    "LM-15": ["test_sn_indicatori.py::test_indicatori_nei_campi_strutturati"],
    "LM-16": ["test_sn_token.py::test_persona_due_token"],
    "LM-17": [_DOCX + f"posti_nascosti[{n}]" for n in (
        "core-titolo", "core-oggetto", "core-descrizione", "core-parole-chiave", "proprieta-personalizzate",
        "xml-personalizzato", "codice-di-campo", "campo-semplice", "testo-alternativo", "suggerimento-link",
        "glossario")] + [_DOCX + "nome_autore[elenco-persone]"],
    "LM-18": ["test_sn_token.py::test_testo_lungo_senza_blocco"],
    "LM-19": [f"test_sn_elastic.py::test_campo_sconosciuto_mai_in_chiaro[imitazioni_generali-{f}-{c}]"
              for f in ("piatto", "annidato", "ndjson", "ndjson_annidato", "csv") for c in ("auto", "elastic_ecs")],
}


# LM-9 dipende dalla chiave del tenant (circa due chiavi su tre), LM-18 dalla velocita'
# della macchina: se uno di questi test passa per caso, la suite non deve fallire.
NON_SEMPRE = {"LM-9", "LM-18"}


def pytest_collection_modifyitems(items):
    voci = {test: voce for voce, elenco in DIFETTI_NOTI.items() for test in elenco}
    for item in items:
        voce = voci.get(f"{item.path.name}::{item.name}")
        if voce:
            item.add_marker(pytest.mark.xfail(reason=voce, raises=AssertionError, strict=voce not in NON_SEMPRE))


def _env(data: Path, extra: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOGMASK_")}
    env.update(
        PYTHONPATH=str(REPO), PYTHONUTF8="1",
        LOGMASK_DATA=str(data), LOGMASK_KEY_FILE=str(data.parent / "chiave" / "master.key"),
        LOGMASK_ADMIN_PASSWORD=PASSWORD, LOGMASK_COOKIE_SECURE="false",
    )
    env.update(extra or {})
    return env


class Api:
    """Servizio LogMask con la sua cartella dati e una sessione admin aperta."""

    def __init__(self, base: Path, env: dict | None = None):
        self.data = base / "dati"
        self.data.mkdir(parents=True)
        (base / "chiave").mkdir()
        (base / "chiave" / "master.key").write_text(CHIAVE, encoding="utf-8")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.log_path = base / "server.log"
        with self.log_path.open("w") as log:
            self.proc = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(port)],
                cwd=REPO, env=_env(self.data, env), stdout=log, stderr=subprocess.STDOUT)
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=ATTESA, trust_env=False)
        for _ in range(150):
            try:
                self.http.get("/api/me")
                break
            except httpx.TransportError:
                if self.proc.poll() is not None:
                    break
                time.sleep(0.1)
        else:
            self.close()
        if self.proc.poll() is not None:
            raise RuntimeError("LogMask non parte:\n" + self.log_path.read_text())
        self._login(PASSWORD)
        nuova = PASSWORD + "-bis"
        self.post("/api/change-password", json={"current_password": PASSWORD, "new_password": nuova})
        self._login(nuova)

    def _login(self, password: str) -> None:
        r = self.http.post("/api/login", json={"username": "admin", "password": password})
        assert r.status_code == 200, r.text

    def post(self, path: str, **kw) -> httpx.Response:
        """POST con il token CSRF; restituisce la risposta HTTP cosi' com'e'."""
        try:
            return self.http.post(path, headers={"X-CSRF-Token": self.http.cookies.get("logmask_csrf") or ""}, **kw)
        except httpx.TimeoutException as e:
            raise AssertionError(f"{path}: nessuna risposta in {ATTESA} secondi") from e

    def anonymize(self, text: str, tenant: str = "acme", **options) -> dict:
        """POST /api/anonymize. Opzioni: format, safe_mode, ip_mode, url_mode, preserve_subnet,
        catalog, dlp_policy, mask_tenant_networks. Pretende HTTP 200 e restituisce il JSON:
        `output` (testo mascherato), `format`, `blocked` (bool), `verification` ("pass"|"blocked")."""
        r = self.post("/api/anonymize", json={"tenant": tenant, "text": text, **options})
        assert r.status_code == 200, (r.status_code, r.text)
        return r.json()

    def restore(self, text: str, tenant: str = "acme", format: str = "auto") -> str:
        """POST /api/deanonymize. Pretende HTTP 200 e restituisce il testo ripristinato."""
        r = self.post("/api/deanonymize", json={"tenant": tenant, "text": text, "format": format})
        assert r.status_code == 200, (r.status_code, r.text)
        return r.json()["output"]

    def _docx(self, path: str, content: bytes, tenant: str, options: dict) -> bytes:
        r = self.post(path, data={"tenant": tenant, **options}, files={"file": ("prova.docx", content)})
        assert r.status_code == 200, (r.status_code, r.text)
        self.last_docx_response = {k: v for k, v in r.json().items() if k != "document_b64"}
        return base64.b64decode(r.json()["document_b64"])

    def anonymize_docx(self, content: bytes, tenant: str = "acme", **options) -> bytes:
        """POST /api/anonymize-docx: byte del .docx in ingresso, byte del .docx mascherato in uscita.
        Il resto della risposta (per esempio `warnings`) e' in `last_docx_response`."""
        return self._docx("/api/anonymize-docx", content, tenant, options)

    def restore_docx(self, content: bytes, tenant: str = "acme") -> bytes:
        """POST /api/deanonymize-docx."""
        return self._docx("/api/deanonymize-docx", content, tenant, {})

    def close(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # richiesta ancora in corso
            self.proc.kill()
            self.proc.wait(timeout=10)


@pytest.fixture(scope="session")
def api(tmp_path_factory):
    """Servizio condiviso da tutti i test, senza file di configurazione."""
    servizio = Api(tmp_path_factory.mktemp("servizio"))
    yield servizio
    servizio.close()


@pytest.fixture
def api_with(tmp_path):
    """Servizio nuovo e isolato, con i file di configurazione di `data/`.

    api_with(client_terms=["Acme Spa"], person_terms=[...], host_terms=[...],
             tenant_networks=[...], keep_fields=[...], env={"LOGMASK_...": "..."})
    I file si possono riscrivere anche dopo, in `servizio.data`.
    """
    aperti = []

    def crea(env: dict | None = None, **files) -> Api:
        assert set(files) <= set(CONFIG_FILES)
        servizio = Api(tmp_path / f"servizio{len(aperti)}", env)
        aperti.append(servizio)
        for nome, righe in files.items():
            (servizio.data / f"{nome}.txt").write_text("\n".join(righe) + "\n", encoding="utf-8")
        return servizio

    yield crea
    for servizio in aperti:
        servizio.close()


class Cli:
    """CLI di LogMask con chiave e vault propri, gia' inizializzati."""

    def __init__(self, base: Path):
        self.dir = base
        self.data = base / "dati"
        self.data.mkdir(parents=True)
        (base / "chiave").mkdir()
        self.key = base / "chiave" / "master.key"
        self.vault = self.data / "vault.db"
        r = self.run("init")
        assert r.returncode == 0, r.stderr
        self.key.write_text(CHIAVE, encoding="utf-8")

    def run(self, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
        """Esegue `python logmask.py --key ... --vault ... <args>`; stdout e stderr sono testo."""
        return subprocess.run(
            [sys.executable, str(REPO / "logmask.py"), "--key", str(self.key), "--vault", str(self.vault), *args],
            check=False, cwd=self.dir, env=_env(self.data, env), capture_output=True, text=True, encoding="utf-8", timeout=120)

    def write(self, name: str, text: str) -> str:
        path = self.dir / name
        path.write_text(text, encoding="utf-8", newline="")
        return str(path)

    def read(self, name: str) -> str:
        return (self.dir / name).read_text(encoding="utf-8")


@pytest.fixture
def cli(tmp_path):
    return Cli(tmp_path / "cli")

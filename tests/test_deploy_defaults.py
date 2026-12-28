"""v0.28.0 - impostazioni predefinite sicure: solo questo PC, niente root, chiave
separata dai vault, cookie Secure, e nessuna chiave nuova sopra dati esistenti."""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PROBE = """
import app
from fastapi.testclient import TestClient
c = TestClient(app.app, base_url={base!r})
r = c.post("/api/login", json={{"username": "admin", "password": "Deploy-Bootstrap-2026!"}}, headers={headers!r})
print(r.status_code, "Secure" in str(r.headers.get_list("set-cookie")))
"""


class ComposeTests(unittest.TestCase):
    def test_both_compose_files(self):
        for name in ("docker-compose.yml", "docker-compose.offline.yml"):
            text = (REPO / name).read_text(encoding="utf-8")
            with self.subTest(name=name):
                self.assertIn("${LOGMASK_BIND:-127.0.0.1}", text)
                self.assertIn("${LOGMASK_COOKIE_SECURE:-true}", text)
                self.assertIn("LOGMASK_KEY_FILE: /keys/master.key", text)
                self.assertIn("- ./keys:/keys", text)
                self.assertRegex(text, r'user: "\$\{LOGMASK_UID:-1000\}')
                self.assertIn("read_only: true", text)
                self.assertIn("cap_drop: [ALL]", text)
                self.assertIn("no-new-privileges:true", text)

    def test_image_tag_is_never_older_than_the_key_guard(self):
        """Un'immagine prima della 0.28 creerebbe una chiave nuova in ./keys."""
        tags = [re.search(r"(?m)^    image: logmask:(\d+)\.(\d+)\.\d+$",
                          (REPO / name).read_text(encoding="utf-8")).groups()
                for name in ("docker-compose.yml", "docker-compose.offline.yml")]
        self.assertEqual(tags[0], tags[1])
        self.assertGreaterEqual(tuple(map(int, tags[0])), (0, 28))

    def test_image_is_not_root_and_ships_every_module(self):
        text = (REPO / "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^USER 1000")
        modules = re.search(r"py-modules = \[(.*?)\]", (REPO / "pyproject.toml").read_text(encoding="utf-8"), re.S)
        for module in re.findall(r'"(\w+)"', modules.group(1)):
            self.assertIn(f"{module}.py", text)

    def test_keys_stay_out_of_git_and_image(self):
        for name in (".gitignore", ".dockerignore"):
            self.assertRegex((REPO / name).read_text(encoding="utf-8"), r"(?m)^/?keys/$")


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name) / "data"
        self.key = Path(self.tmp.name) / "keys" / "master.key"
        self.data.mkdir()

    def run_app(self, code="import app", **env):
        base = {k: v for k, v in os.environ.items() if not k.startswith("LOGMASK_")}
        return subprocess.run(
            [sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True, encoding="utf-8",
            env={**base, "PYTHONIOENCODING": "utf-8", "LOGMASK_DATA": str(self.data),
                 "LOGMASK_KEY_FILE": str(self.key),
                 "LOGMASK_ADMIN_PASSWORD": "Deploy-Bootstrap-2026!", **env})

    def test_first_start_creates_the_key_outside_data(self):
        run = self.run_app()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(self.key.exists())
        self.assertFalse((self.data / "master.key").exists())
        self.assertEqual(self.run_app().returncode, 0)       # secondo avvio

    def test_old_key_not_moved_yet(self):
        old = self.data / "master.key"
        old.write_text("QUFB", encoding="utf-8")
        run = self.run_app()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("mv data/master.key keys/master.key", run.stderr)
        self.assertFalse(self.key.exists())
        self.assertEqual(old.read_text(encoding="utf-8"), "QUFB")

    def test_vault_without_key(self):
        for where in ("vault.db", "tenants/t-001/vault.db"):
            with self.subTest(where=where):
                vault = self.data / where
                vault.parent.mkdir(parents=True, exist_ok=True)
                vault.write_bytes(b"x")
                run = self.run_app()
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("vault cifrati", run.stderr)
                self.assertFalse(self.key.exists())
                vault.unlink()

    def login(self, base, headers=None, **env):
        run = self.run_app(PROBE.format(base=base, headers=headers or {}), **env)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout.split()

    def test_secure_cookie_by_default(self):
        local = "http://127.0.0.1:8090"
        self.assertEqual(self.login(local, {"origin": local}), ["200", "True"])

    def test_plain_http_from_the_network_is_explained(self):
        lan = "http://192.0.2.10:8090"
        self.assertEqual(self.login(lan, {"origin": lan})[0], "400")
        self.assertEqual(self.login(lan, {"origin": lan}, LOGMASK_COOKIE_SECURE="false"), ["200", "False"])

    def test_https_reverse_proxy_works(self):
        self.assertEqual(self.login("http://logmask.acme-corp.com",
                                    {"origin": "https://logmask.acme-corp.com"}), ["200", "True"])


if __name__ == "__main__":
    unittest.main()

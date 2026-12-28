"""Il TestClient parla http con "testserver": con il cookie Secure di default
(v0.28.0) la sessione andrebbe persa. Il default vero lo controlla
test_deploy_defaults.py in un processo a parte."""
import os

os.environ["LOGMASK_COOKIE_SECURE"] = "false"

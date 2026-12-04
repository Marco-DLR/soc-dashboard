"""Start FastAPI with verified TLS on its only published listener."""

import os
from pathlib import Path
import sys


def build_command(environ=None):
    values = os.environ if environ is None else environ
    cert = values.get("SENTINEL_API_TLS_CERT_PATH")
    key = values.get("SENTINEL_API_TLS_KEY_PATH")
    if not cert or not key:
        raise RuntimeError("API TLS certificate and key paths are required")
    if not Path(cert).is_file() or not Path(key).is_file():
        raise RuntimeError("API TLS certificate or key file is unavailable")
    if not os.access(cert, os.R_OK) or not os.access(key, os.R_OK):
        raise RuntimeError("API TLS certificate or key file is unreadable by the API user")
    return [
        sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0",
        "--port", "8443", "--ssl-certfile", cert, "--ssl-keyfile", key,
    ]


if __name__ == "__main__":
    try:
        os.execv(sys.executable, build_command())
    except RuntimeError as exc:
        print(f"API startup failed: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)

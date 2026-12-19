"""Offline test of the packaged SDK via the Python wrapper."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "python"))
from talos_sdk import Client, TalosError

pin = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
with tempfile.TemporaryDirectory() as tmp:
    app = Client("https://example.com", "tpt_test", pin, "1.0.0", state_dir=tmp)
    assert not app.is_activated()
    for call, expected in [(app.validate, "not_activated"),
                           (app.check, "not_activated"),
                           (lambda: app.activate(""), "invalid_request")]:
        try:
            call()
        except TalosError as error:
            assert error.error == expected
        else:
            raise AssertionError("unexpected success")
    try:
        app.activate("invalid\x00value")
    except ValueError:
        pass
    else:
        raise AssertionError("embedded NUL permitted")
    for p in sys.argv[1:]:
        # Status creates the state directory even before activation. A missing key
        # fails locally, so this verifies the exact path without network access.
        directory = Path(tmp) / ("Тест 🧪 " + Path(p).stem)
        result = subprocess.run([p], capture_output=True, timeout=15, env={
            **os.environ, "TALOS_SERVER_URL": "https://example.com", "TALOS_PRODUCT_TOKEN": "tpt_test",
            "TALOS_ANCHOR_PUBLIC_KEY": pin, "TALOS_LICENSE_KEY": "", "TALOS_STATE_DIR": str(directory)})
        assert result.returncode == 1 and b"invalid_request" in result.stdout, (p, result.returncode)
        assert directory.is_dir(), "State directory name changed"
        for args in [[], ["--public"]]:
            test = subprocess.run([p, *args], capture_output=True, timeout=15,
                                  env={**os.environ, "TALOS_SERVER_URL": "http://example.com"})
            assert test.returncode == 1 and b"invalid_server" in (test.stdout + test.stderr), (p, test.returncode)
print("Talos Native smoke passed")

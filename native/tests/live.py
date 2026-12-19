"""Run only with a local demo-license fixture and the native SDK loaded."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "python"))
from talos_sdk import Client, TalosError


def check():
    assert os.environ["TALOS_CONTRACT"] == "1"
    env = os.environ.copy()
    assert env["TALOS_SERVER_URL"].startswith("http://127.0.0.1:")
    with tempfile.TemporaryDirectory() as tmp:
        env["TALOS_STATE_DIR"] = tmp
        app = Client(env["TALOS_SERVER_URL"], env["TALOS_PRODUCT_TOKEN"],
                     env["TALOS_ANCHOR_PUBLIC_KEY"], env["TALOS_CURRENT_VERSION"], state_dir=tmp)
        assert not app.is_activated()
        try:
            app.validate()
        except TalosError as error:
            assert error.error == "not_activated"
        else:
            raise AssertionError("granted unactivated access")
        for cmd in [[sys.executable, root / "python/example.py"]] + [[p] for p in sys.argv[1:]]:
            result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30)
            assert result.returncode == 0 and result.stdout.strip() == "valid", (cmd, result.returncode)
            env.pop("TALOS_LICENSE_KEY", None)
        if os.environ.get("TALOS_TEST_ALL_BINDINGS") == "1":
            from samples import exercise
            settings = {k: env[k] for k in ("TALOS_SERVER_URL", "TALOS_PRODUCT_TOKEN",
                                           "TALOS_ANCHOR_PUBLIC_KEY", "TALOS_STATE_DIR")}
            exercise(settings, public=False, expect="valid")
        assert app.is_activated()
        state = app.validate()
        assert state.valid and not state.offline and state.features["seats"] == 5
        assert app.heartbeat().valid
        assert app.check().version == env["TALOS_UPDATE_VERSION"]
        path = Path(tmp) / "artifact.bin"
        update = app.download(path, "windows/x64/installer")
        assert update.fields["downloaded"] == "true"
        assert path.read_bytes() == b"TALOS-DEMO-ARTIFACT v1.2.0"
        app.deactivate()
        assert not app.is_activated()
        print("Native SDK: activation, restart across languages, heartbeat, update and deactivation passed")


if __name__ == "__main__":
    check()

"""Run the public examples in separate processes with a minimal environment."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "native/target/debug"


def commands():
    cp = os.pathsep.join(str(OUT / item) for item in ("jvm", "jna.jar", "example.jar"))
    return {
        "python": [sys.executable, ROOT / "python/example.py"],
        "c": [OUT / "client-c"],
        "cpp": [OUT / "client-cpp"],
        "go": [OUT / "talos-go"],
        "java": ["java", "-cp", cp, "Example"],
        "kotlin": ["java", "-cp", cp, "ExampleKt"],
        "php": ["php", "-d", "ffi.enable=1", ROOT / "php/example.php"],
        "ruby": ["ruby", ROOT / "ruby/example.rb"],
        "swift": [OUT / "talos-swift"],
        "dart": ["dart", ROOT / "dart/example.dart"],
    }


def exercise(settings, *, public, expect, reject=False):
    clients = commands()
    assert set(clients) == {e["lang"] for e in json.loads((ROOT / "native/languages.json").read_text())}
    env = {k: v for k, v in os.environ.items() if k in {
        "PATH", "HOME", "JAVA_HOME", "RUBYLIB", "LD_LIBRARY_PATH", "PUB_CACHE", "TALOS_LIBRARY",
        "DART_SUPPRESS_ANALYTICS", "LANG", "LC_ALL"}}
    env.update(settings)
    if sys.platform.startswith("linux"):
        # Workflow steps start fresh shells. Linked clients need the same build as ctypes.
        library = Path(env["TALOS_LIBRARY"])
        if not library.is_absolute() or not library.is_file():
            raise RuntimeError("Expected an absolute TALOS_LIBRARY path")
        paths = [str(library.parent)]
        if env.get("LD_LIBRARY_PATH"):
            paths.append(env["LD_LIBRARY_PATH"])
        env["LD_LIBRARY_PATH"] = os.pathsep.join(paths)
    for name, cmd in clients.items():
        p = subprocess.run([*cmd, *(["--public"] if public else [])], env=env,
                           capture_output=True, text=True, cwd=ROOT, timeout=20)
        lines = (p.stdout + p.stderr).splitlines() if reject else p.stdout.splitlines()
        if p.returncode != int(reject) or expect not in lines:
            raise AssertionError(f"{name} public={public}: unexpected response, exit {p.returncode}")
        print(f"{name} public={public}: OK", file=sys.stderr)


if __name__ == "__main__":
    for mode in (False, True):
        exercise({"TALOS_SERVER_URL": "http://example.com", "TALOS_PRODUCT_TOKEN": "demo",
                  "TALOS_ANCHOR_PUBLIC_KEY": "unused"}, public=mode, expect="invalid_server", reject=True)

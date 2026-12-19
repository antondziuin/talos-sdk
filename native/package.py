"""Build a portable zip with just the SDK, example sources and verified binaries."""
import sys
import json
import platform
import zipfile
import subprocess
import tempfile
import os
import hashlib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
target = root / "native/target/release"
lib = {"win32": "talos_native.dll", "darwin": "libtalos_native.dylib",
       "linux": "libtalos_native.so"}[sys.platform]
files = [root / "native/README.md", root / "native/LICENSE", root / "native/languages.json",
         root / "native/tests/smoke.py"]
for directory in ("native/include", "native/examples", "python", "php", "ruby", "go", "jvm", "swift", "dart"):
    for path in (root / directory).rglob("*"):
        if set(path.relative_to(root).parts) & {".dart_tool", "build", "dist", "__pycache__"}:
            continue
        if path.suffix in (".py", ".c", ".cpp", ".h", ".hpp", ".toml", ".go", ".java", ".kt", ".php",
                           ".rb", ".swift", ".dart", ".modulemap") or path.name in {
                "pubspec.yaml", "pubspec.lock", "go.mod"}:
            files.append(path)
machine = platform.machine().lower()
arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}[machine]
system = {"win32": "windows", "darwin": "macos", "linux": "linux"}[sys.platform]
if sys.argv[1] != f"{system}-{arch}":
    raise SystemExit("Archive target does not match the build host")
for entry in json.loads((root / "native/languages.json").read_text(encoding="utf-8")):
    if root / entry["file"] not in files:
        raise SystemExit(f"Missing example: {entry['lang']}")
bundle = Path("talos-native-" + sys.argv[1] + ".zip")
with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as z:
    for file in files:
        z.write(file, file.relative_to(root))
    z.write(target / lib, lib)
    if sys.platform == "win32":
        z.write(target / (lib + ".lib"), lib + ".lib")
with tempfile.TemporaryDirectory() as d:
    with zipfile.ZipFile(bundle) as z:
        z.extractall(d)
    env = {**os.environ, "TALOS_LIBRARY": str(Path(d).absolute() / lib)}
    subprocess.run([sys.executable, "native/tests/smoke.py"], cwd=d, env=env, check=True)
print(hashlib.sha256(bundle.read_bytes()).hexdigest(), bundle)

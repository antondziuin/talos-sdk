"""Build a portable zip with just the SDK, example sources and verified binaries."""
import sys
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
for directory in ("native/include", "native/examples", "python"):
    files.extend(f for f in (root / directory).glob("*") if f.suffix in (".py", ".h", ".hpp", ".toml"))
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

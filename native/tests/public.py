#!/usr/bin/env python3
"""Driver for the private server's real public-update fixture."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))
from talos_sdk import Client, TalosError

config, dest = map(Path, sys.argv[1:])
p = json.loads(config.read_bytes())
app = Client(p["server_url"], p["product_token"], p["anchor_public_key"],
             "0.0.0", state_dir=config.parent.absolute())
if os.environ.get("TALOS_TEST_ALL_BINDINGS") == "1":
    from samples import exercise
    exercise(dict(TALOS_SERVER_URL=p["server_url"], TALOS_PRODUCT_TOKEN=p["product_token"],
                  TALOS_ANCHOR_PUBLIC_KEY=p["anchor_public_key"], TALOS_STATE_DIR=str(config.parent.absolute())),
             public=True, expect="1.2.3")
info = app.check(public=True)
assert "windows/x64/archive" in info.targets
out = app.download(dest, "windows/x64/archive", public=True)
assert out.version == info.version
try:
    app.download(dest, "windows/x64/archive", public=True)
except TalosError as err:
    assert err.error == "destination_exists"
else:
    raise AssertionError("overwrote destination")
print(json.dumps(dict(version=out.version, release_seq=int(out.fields["sequence"]),
                      sha256=out.fields["sha256"], downloaded=out.fields["downloaded"] == "true")))

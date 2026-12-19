# Talos Native

Add classic activation or signed updates to a desktop application or CLI. The language clients call the same [Rust SDK](https://github.com/antondziuin/talos-sdk/tree/main/rust) in your process. They support saved activation, validation with offline grace, feature data, heartbeat, deactivation, licensed updates and public updates for free apps. Calls block. Schedule them off the UI thread. Use the dedicated SDKs for air-gapped files, floating seats, wallet licenses and Registry.

## Install

1. Download the archive matching your process architecture from [GitHub Releases](https://github.com/antondziuin/talos-sdk/releases). Compare its SHA-256 to the release's `SHA256SUMS` and extract into a trusted app directory. Commands below run from that directory. Linux x64 builds target Ubuntu 22.04, Windows x64 builds use MSVC, and macOS builds target Apple Silicon. These are desktop libraries.
2. In Talos open your product → **Integration**, select your language and copy the prefilled example. Or use the example file from this archive and set the following environment variables in its process. Replace the sample version `1.0.0` with your installed version.
3. For a licensed app, pass `TALOS_LICENSE_KEY` once through a private environment or replace the prompt in your own app. On the next launch omit the key. Only a valid verdict authorizes access. For a free product publish a signed release and append `--public` to the example command. No license key is used.

| Setting | Value |
| --- | --- |
| `TALOS_SERVER_URL` | `https://talos.dziuin.dev` or your own trusted HTTPS base URL |
| `TALOS_PRODUCT_TOKEN` | Your public product token |
| `TALOS_ANCHOR_PUBLIC_KEY` | Your product's anchor public key, pinned in the app |
| `TALOS_STATE_DIR` | Optional absolute path to a private writable directory. Defaults to the current user's data folder. Keep this stable. |
| `TALOS_LIBRARY` | For dynamically loaded bindings use the absolute path to the extracted DLL, dylib or shared object. |

Never embed a customer key, admin credentials, private signing key or dashboard session. Keep the public configuration independent of downloads and user input. Never load libraries from untrusted directories.

```sh
# Linux
export TALOS_LIBRARY="$PWD/libtalos_native.so"
# macOS
export TALOS_LIBRARY="$PWD/libtalos_native.dylib"
```

```powershell
# Windows
$env:TALOS_LIBRARY = (Resolve-Path .\talos_native.dll).Path
```

For a source checkout build once with `cargo build --locked --release --manifest-path native/Cargo.toml`. Copy the library from `native/target/release` into your working directory, including `talos_native.dll.lib` for MSVC. The package contains native code, so use the binary that matches your interpreter or process.

## Python

Python 3.10+ with ctypes. Run `python3 python/example.py` or `python3 python/example.py --public`. Windows can use `py`. For your own project copy `python/talos_sdk.py` or install the local package with `python -m pip install ./python`. Keep the native library with your application.

```python
import os
from talos_sdk import Client, TalosError

app = Client(os.environ["TALOS_SERVER_URL"], os.environ["TALOS_PRODUCT_TOKEN"],
             os.environ["TALOS_ANCHOR_PUBLIC_KEY"], "1.0.0")
try:
    state = app.validate() if app.is_activated() else app.activate(os.environ["TALOS_LICENSE_KEY"])
    if state.valid and state.features.get("pro") is True:
        print("Pro enabled")
    print(state.decision, state.offline)
except TalosError as exc:
    print(exc.error, exc.status, exc.code)
```

`app.heartbeat()` refreshes an active license. `app.deactivate()` releases its seat.

## C

Include `talos.h` and link the library. Free every reply exactly once with `talos_free_v1`. Read a field before freeing the reply. See [client.c](examples/client.c).

```sh
cc -std=c11 -Inative/include native/examples/client.c -L. -ltalos_native -o client-c
LD_LIBRARY_PATH="$PWD" DYLD_LIBRARY_PATH="$PWD" ./client-c
```

In an MSVC developer terminal run `cl /std:c11 /Inative\include native\examples\client.c talos_native.dll.lib /Fe:client-c.exe` and `.\client-c.exe`.

## Cpp

C++17. [client.cpp](examples/client.cpp) uses an owning RAII result from `talos.hpp`. Check `state.valid()` for authorization. A successful API call can still return a revoked license.

```sh
c++ -std=c++17 -Inative/include native/examples/client.cpp -L. -ltalos_native -o client-cpp
LD_LIBRARY_PATH="$PWD" DYLD_LIBRARY_PATH="$PWD" ./client-cpp
```

In an MSVC developer terminal run `cl /EHsc /std:c++17 /Inative\include native\examples\client.cpp talos_native.dll.lib /Fe:client-cpp.exe` and `.\client-cpp.exe`.

## Updates

```python
# Check and stage a public release, choosing a target listed in the signed offer.
offer = app.check(public=True)
target = "windows/x64/archive"
if offer.version and target in offer.targets:
    saved = app.download("staging/new.zip", target, public=True)
    if saved.fields["downloaded"] == "true":
        print(saved.version, saved.fields["sha256"])
```

For licensed updates omit `public=True`. Download rechecks the latest offer before staging and returns the actual version received. Use an existing, private directory on a filesystem supporting hard links, and a fresh filename. The client verifies the signed manifest, length and checksum, never overwrites the destination and never launches an installer. Handle a changed offer, missing target or unavailable update before using the file.

## ABI v1

[Header](include/talos.h) · [C++ wrapper](include/talos.hpp). Pass UTF-8 C strings. Use empty strings or null for unused values. Fields returned by `talos_read_v1` are borrowed strings, empty when absent. Boolean fields use `true` and `false`. Operations use the stable update channel.

| Operation | Inputs and output |
| --- | --- |
| `status` | `activated` means a binding exists. Validate it before granting access. |
| `activate`, `validate`, `heartbeat` | Only activate takes an argument, the license key. Read `decision`, `valid`, `offline`, optional epoch seconds `expires` and `grace_until`, and verified `features` as JSON. |
| `deactivate` | Releases the binding. |
| `check`, `public_check` | `available`, `version`, `sequence`, `mandatory` and JSON array `targets`. |
| `download`, `public_download` | Pass destination and exact `platform/arch/kind`. Require `downloaded` before using the file. `sha256` is the verified digest. |

Handle a nonempty `error` first. `api` includes HTTP `status` and a filtered server `code` when available. Other errors include `not_activated`, `configuration`, `network`, `verification`, `io`, `no_artifact`, `state_busy` and `destination_exists`. Serialize operations per state directory and product. On `state_busy` retry later. A missing or malformed response never grants access.

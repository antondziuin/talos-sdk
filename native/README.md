# Talos Native

Add classic activation or signed updates to a desktop application or CLI. The language clients call the same [Rust SDK](https://github.com/antondziuin/talos-sdk/tree/main/rust) in your process. They support saved activation, validation with offline grace, feature data, heartbeat, deactivation, licensed updates and public updates for free apps. Calls block. Schedule them off the UI thread. Use the dedicated SDKs for air-gapped files, floating seats, wallet licenses and Registry.

## Install

1. Download the archive matching your process architecture from [GitHub Releases](https://github.com/antondziuin/talos-sdk/releases). Compare its SHA-256 to the release's `SHA256SUMS` and extract into a trusted app directory. Commands below run from that directory. Linux x64 builds target Ubuntu 22.04, Windows x64 builds use MSVC, and macOS builds target Apple Silicon. These are desktop libraries.
2. In Talos open your product → **Integration**, select your language and copy the prefilled example. Or use the example file from this archive and set the following environment variables in its process. Replace the sample version `1.0.0` with your installed version.
3. For a licensed app, pass `TALOS_LICENSE_KEY` once through a private environment or ask for it in your own app. On the next launch omit the key. Only a valid verdict authorizes access. For a free product publish a signed release and append `--public` to the example command. No license key is used.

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

Include `talos.h` and link the library. Free every reply exactly once with `talos_free_v1`. Read a field before freeing the reply. Pass UTF-8 paths. The C and C++ examples use `talos_example.h` to read the optional state directory without losing Unicode characters on Windows. See [client.c](examples/client.c).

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

## Go

Go 1.18+ with cgo and a C compiler, on Linux or macOS. The [Go binding](../go/talos.go) expects the extracted SDK layout. The example is a local Go module, so there is no registry download.

```sh
(cd go && CGO_ENABLED=1 go build -o ../talos-go ./example)
LD_LIBRARY_PATH="$PWD" DYLD_LIBRARY_PATH="$PWD" ./talos-go
```

Use `state.Valid()` and parse `state["features"]` only for valid results. Use `app.Check(true)` or `app.Download(path, target, true)` for a free app.

## Java

JDK 17+ with JNA 5.17.0. Set `TALOS_LIBRARY` to the absolute library path. This example uses a POSIX shell. Use `;` instead of `:` between classpath entries on Windows.

```sh
curl -fsSL https://repo.maven.apache.org/maven2/net/java/dev/jna/jna/5.17.0/jna-5.17.0.jar -o jna.jar
echo "b3a9408e7c51e08ef0e3bfcc08f443f6ec0f6191ba8cd7c18d53d2b22e5bdbc0  jna.jar" | shasum -a 256 -c -
javac --release 17 -cp jna.jar -d out jvm/src/io/github/antondziuin/talos/TalosClient.java jvm/Example.java
java -cp "out:jna.jar" Example
```

To integrate the [Java client](../jvm/src/io/github/antondziuin/talos/TalosClient.java), include `net.java.dev.jna:jna:5.17.0` in your build. Use `state.valid()`, `app.check(true)` and `app.download(path, target, true)`.

## Kotlin

Kotlin/JVM 2+ with JDK 17+. Complete the [Java setup](#java) first. Use the JVM client and the lazy key provider in [Talos.kt](../jvm/src/io/github/antondziuin/talos/Talos.kt).

```sh
kotlinc -jvm-target 17 -cp "out:jna.jar" jvm/src/io/github/antondziuin/talos/Talos.kt jvm/Example.kt -include-runtime -d example.jar
java -cp "out:jna.jar:example.jar" ExampleKt
```

`app.validateOrActivate { askForKey() }` requests a key only when the app has no saved activation. Check `state.valid()` before enabling features.

## PHP

PHP 8.1+ CLI with the FFI extension. Set `TALOS_LIBRARY`. The example enables FFI for a single trusted process. Do not expose arbitrary library paths or enable unrestricted FFI on a shared web host.

```sh
php -d ffi.enable=1 php/example.php
```

[Client](../php/Talos.php) · Use `$state->valid()`, `$app->check(true)` and `$app->download($path, $target, true)`.

## Ruby

Ruby 3+ with Fiddle. Set `TALOS_LIBRARY`. If your distribution omits Fiddle, add the `fiddle` gem to your project.

```sh
ruby ruby/example.rb
```

[Client](../ruby/talos.rb) · Use `state.valid?`, `app.check(public_app: true)` and `app.download(path, target, public_app: true)`.

## Swift

Swift 6 for macOS or Linux. Include the CTalos module map, headers and [Swift binding](../swift/Talos.swift). Bundle the matching native library with your executable.

```sh
swiftc -I native/include -L . swift/Talos.swift swift/main.swift -o talos-swift
LD_LIBRARY_PATH="$PWD" DYLD_LIBRARY_PATH="$PWD" ./talos-swift
```

Use `state.valid`, `app.check(isPublic: true)` and `app.download(path, target: target, isPublic: true)`.

## Dart

Dart 3.7+ CLI or desktop with `package:ffi`. Set `TALOS_LIBRARY`. The lockfile pins the dependency used by the example.

```sh
(cd dart && dart pub get --enforce-lockfile)
dart dart/example.dart
```

[Client](../dart/lib/talos.dart) · Use `state.valid`, `app.check(public: true)` and `app.download(path, target, public: true)`. Run blocking calls on a worker isolate in GUI apps.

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

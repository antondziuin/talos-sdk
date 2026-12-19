#!/usr/bin/env bash
# Test the same local clients that are distributed in the GitHub SDK bundles.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/native/target/debug"
export TALOS_LIBRARY="$out/libtalos_native.so"
export LD_LIBRARY_PATH="$out:${LD_LIBRARY_PATH:-}"
export CGO_LDFLAGS="-L$out"
export DART_SUPPRESS_ANALYTICS=true
mkdir -p "$out/jvm"
jna="$out/jna.jar"
curl --proto '=https' -fsSL --retry 3 --max-time 60 https://repo.maven.apache.org/maven2/net/java/dev/jna/jna/5.17.0/jna-5.17.0.jar -o "$jna"
echo "b3a9408e7c51e08ef0e3bfcc08f443f6ec0f6191ba8cd7c18d53d2b22e5bdbc0  $jna" | sha256sum -c -
javac --release 17 -Xlint:all -Werror -cp "$jna" -d "$out/jvm" jvm/src/io/github/antondziuin/talos/TalosClient.java jvm/Example.java
kotlinc -jvm-target 17 -cp "$out/jvm:$jna" jvm/src/io/github/antondziuin/talos/Talos.kt jvm/Example.kt -include-runtime -d "$out/example.jar"
(cd go && go vet ./... && go build -o "$out/talos-go" ./example)
swiftc -warnings-as-errors -I native/include -L "$out" swift/Talos.swift swift/main.swift -o "$out/talos-swift"
php -d ffi.enable=1 -l php/Talos.php
ruby -c ruby/talos.rb
(cd dart && dart pub get --enforce-lockfile && dart analyze)
python3 native/tests/samples.py

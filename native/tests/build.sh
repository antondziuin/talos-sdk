#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo fmt --manifest-path native/Cargo.toml -- --check
cargo clippy --manifest-path native/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path native/Cargo.toml --locked
cargo build --manifest-path native/Cargo.toml --locked
out="$PWD/native/target/debug"
export TALOS_LIBRARY="$out/libtalos_native.so"
export LD_LIBRARY_PATH="$out:${LD_LIBRARY_PATH:-}"
cc -std=c11 -Wall -Wextra -Werror -Inative/include native/examples/client.c -L"$out" -ltalos_native -o "$out/client-c"
c++ -std=c++17 -Wall -Wextra -Werror -Inative/include native/examples/client.cpp -L"$out" -ltalos_native -o "$out/client-cpp"
python3 native/tests/smoke.py "$out/client-c" "$out/client-cpp"

#!/bin/sh
# Verify the two archives in a fresh external project before publishing either.
# Run after packaging with a Cargo that supports multi-package verification.
set -eu
cd "$(dirname "$0")/.."
artifacts=${CARGO_TARGET_DIR:-target}/package
tmp=$(mktemp -d "${TMPDIR:-/tmp}/picket-consumer.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
version=0.1.0
for crate in picket-core picket; do
    tar -xzf "$artifacts/$crate-$version.crate" -C "$tmp"
    grep -Fqx 'repository = "https://github.com/senthil1216/picket-core"' "$tmp/$crate-$version/Cargo.toml"
    test -s "$tmp/$crate-$version/LICENSE"
    test -s "$tmp/$crate-$version/README.md"
done
# Use a clean resolution, with only the two local archives substituted for
# unpublished registry packages. No repository source paths or workspace lock.
mkdir -p "$tmp/consumer/src"
cp "$tmp/picket-$version/examples/review.rs" "$tmp/consumer/src/main.rs"
cat > "$tmp/consumer/Cargo.toml" <<TOML
[package]
name = "picket-consumer"
version = "0.0.0"
edition = "2024"
rust-version = "1.88"

[dependencies]
picket = { path = "../picket-$version" }

[patch.crates-io]
picket-core = { path = "../picket-core-$version" }
TOML
output=$(cargo run --quiet --manifest-path "$tmp/consumer/Cargo.toml")
printf '%s\n' "$output"
test "$(printf '%s\n' "$output" | grep -c '^ALLOW  read guide$')" = 1
test "$(printf '%s\n' "$output" | grep -c '^DENY ')" = 4

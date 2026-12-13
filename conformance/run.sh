#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 -m unittest discover -s tests -p test_conformance.py
rs=${1:-../ACTP-RS}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/tests"
cp -R "$rs/src" "$rs/Cargo.toml" "$rs/Cargo.lock" "$tmp/"
cp conformance/shared.rs conformance/cases.json "$tmp/tests/"
cargo test --locked --manifest-path "$tmp/Cargo.toml" --test shared -- --nocapture

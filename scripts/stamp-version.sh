#!/usr/bin/env bash
# Writes a release's version where builds read it: the workspace manifest
# and both charts. The release workflow runs this on a checkout of the tag;
# the tag is the version of record, and the repository keeps whatever was
# last written by hand.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: stamp-version.sh <version>}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || { echo "not a version: $version" >&2; exit 1; }
sed -i.bak -E "s/^version = \".*\"/version = \"$version\"/" Cargo.toml
# Crates name each other by version too, and a new minor would not match.
sed -i.bak -E "s/(version = \")[^\"]*(\", path = )/\\1$version\\2/" crates/*/Cargo.toml
for chart in deploy/helm/warp deploy/helm/warp-operator; do
  sed -i.bak -E "s/^version: .*/version: $version/; s/^appVersion: .*/appVersion: \"$version\"/" "$chart/Chart.yaml"
done
rm -f Cargo.toml.bak crates/*/Cargo.toml.bak deploy/helm/*/Chart.yaml.bak
grep -m1 '^version = ' Cargo.toml

#!/usr/bin/env bash
# Downloads the official gitleaks release for Linux x64 over HTTPS, verifies it and puts the
# binary on the job's PATH. Used by the "Secret scan" job in ci.yml and by secret-scan.yml.
#
# Two checks, both must pass:
#   1. the release's own checksums file lists the pinned SHA-256 for the tarball;
#   2. the downloaded tarball has the pinned SHA-256.
# The pin is the digest GitHub reports for the release asset. A release whose tarball and
# checksums file were both replaced still fails check 2.
#
# Dependabot does not update this file. To move to a new gitleaks version, set both values
# from the release's gitleaks_<version>_checksums.txt and check them against the asset digest
# shown by `curl -s https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v<version>`.
set -euo pipefail

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

tarball="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
checksums="gitleaks_${GITLEAKS_VERSION}_checksums.txt"
base_url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
install_dir="${RUNNER_TEMP:?RUNNER_TEMP is not set}/gitleaks"

mkdir -p "$install_dir"
cd "$install_dir"
curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 \
  --remote-name "$base_url/$tarball" --remote-name "$base_url/$checksums"

if ! grep -qxF "$GITLEAKS_SHA256  $tarball" "$checksums"; then
  echo "::error::$checksums does not list the pinned SHA-256 for $tarball"
  exit 1
fi
echo "$GITLEAKS_SHA256  $tarball" | sha256sum --check --strict

tar -xzf "$tarball" gitleaks
rm -f "$tarball" "$checksums"
installed=$(./gitleaks version)
if [ "$installed" != "$GITLEAKS_VERSION" ]; then
  echo "::error::gitleaks reports version $installed, expected $GITLEAKS_VERSION"
  exit 1
fi
echo "$install_dir" >> "$GITHUB_PATH"
echo "gitleaks $installed installed and verified"

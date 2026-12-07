#!/usr/bin/env bash
# Installs age from its release tarball, checked against the pinned sha256. The pin lives here, in
# these two lines, so pin-drift.yml can propose a new one (its token cannot change workflow files).
set -euo pipefail
# age v1.4.0, linux-amd64 release tarball (sha256 recorded 7 Dec 2026).
AGE_URL=https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz
AGE_SHA256=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
d="$RUNNER_TEMP/age-dl"
mkdir -p "$d"
curl -fsSL --retry 3 -o "$d/age.tgz" "$AGE_URL"
echo "$AGE_SHA256  $d/age.tgz" | sha256sum -c --quiet -
tar -xzf "$d/age.tgz" -C "$d"
echo "$d/age" >> "$GITHUB_PATH"
"$d/age/age" --version >/dev/null

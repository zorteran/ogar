#!/usr/bin/env bash
# Verify an OGAR offline bundle against its SHA256SUMS. Works offline, on Linux and macOS.
#   verify.sh [bundle-dir]      (default: the directory this script lives in)
set -euo pipefail
cd "${1:-$(dirname "$0")}"
[[ -f SHA256SUMS ]] || { echo "SHA256SUMS missing" >&2; exit 1; }
if command -v sha256sum >/dev/null; then
  sha256sum -c --quiet SHA256SUMS
else
  shasum -a 256 -c --quiet SHA256SUMS
fi
# every file must be listed (an unlisted extra file is as suspicious as a modified one)
extra="$(find . -type f ! -name SHA256SUMS -print | sed 's|^\./||' | sort |
  comm -23 - <(awk '{print $2}' SHA256SUMS | sed 's|^\./||' | sort))"
[[ -z "$extra" ]] || { echo "files not in SHA256SUMS:" >&2; echo "$extra" >&2; exit 1; }
echo "bundle OK ($(wc -l < SHA256SUMS | tr -d ' ') files)"

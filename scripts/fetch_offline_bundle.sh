#!/usr/bin/env bash
# The ONLY place OGAR touches the internet. Run on a connected machine, carry the resulting
# archive into the isolated network. Nothing at runtime downloads anything.
#
#   scripts/fetch_offline_bundle.sh [--no-images] [--with-atomics] [--platform linux/amd64|linux/arm64] [--out DIR]
#   scripts/fetch_offline_bundle.sh --atomics-only [--out DIR]   add atomics/ to an existing bundle
#
# Defaults: --platform linux/amd64 (the isolated site), --out var/offline-bundle (or $OGAR_BUNDLE_DIR).
# The wheelhouse and the saved container images are built for the TARGET platform, not for the
# machine that runs this script (e.g. an arm64 Mac can build a linux/amd64 bundle).
#
# Produces <out>/ and <out>.tar:
#   attack/enterprise-attack.json   MITRE ATT&CK STIX bundle (pinned version)
#   wheels/                         wheelhouse for `pip install --no-index` (incl. the ogar wheel)
#   images/*.tar                    container images for the target platform (docker load -i)
#   images/IMAGES.txt               tag, platform and index digest of every saved image
#   requirements.txt                pinned runtime dependencies (uv export)
#   atomics/T*/T*.yaml              Atomic Red Team test definitions (--with-atomics; YAML only,
#                                   commit in atomics/COMMIT; point emulation.atomics_path here)
#   verify.sh                       checks SHA256SUMS (also usable at the isolated site)
#   SHA256SUMS                      checksums of everything above
set -euo pipefail
cd "$(dirname "$0")/.."

ATTACK_VERSION="${ATTACK_VERSION:-20.1}"
ELASTIC_VERSION="${ELASTIC_VERSION:-9.3.0}"
OUT="${OGAR_BUNDLE_DIR:-var/offline-bundle}"
PLATFORM="linux/amd64"
WITH_IMAGES=1
WITH_ATOMICS=0
ATOMICS_ONLY=0
# Atomic Red Team (MIT licence): test definitions only (no payload binaries); the commit that
# was fetched is recorded in atomics/COMMIT. ATOMICS_REF takes a branch or a tag.
ATOMICS_REPO="https://github.com/redcanaryco/atomic-red-team.git"
ATOMICS_REF="${ATOMICS_REF:-master}"
IMAGES=(
  "pgvector/pgvector:pg16"
  "python:3.12-slim"
  "docker.elastic.co/elasticsearch/elasticsearch:${ELASTIC_VERSION}"
  "docker.elastic.co/kibana/kibana:${ELASTIC_VERSION}"
  "docker.elastic.co/beats/filebeat:${ELASTIC_VERSION}"
  "zeek/zeek:lts"
  "jasonish/suricata:latest"
  "ghcr.io/arkime/arkime/arkime:v5-latest"
)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-images) WITH_IMAGES=0 ;;
    --with-atomics) WITH_ATOMICS=1 ;;
    --atomics-only) ATOMICS_ONLY=1 ;;
    --platform) PLATFORM="${2:?--platform needs a value}"; shift ;;
    --out) OUT="${2:?--out needs a value}"; shift ;;
    -h | --help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

fetch_atomics() {
  echo "== Atomic Red Team test definitions (${ATOMICS_REF})"
  local tmp
  tmp="$(mktemp -d)"
  git clone --quiet --depth 1 --filter=blob:none --sparse --branch "$ATOMICS_REF" "$ATOMICS_REPO" "$tmp/art"
  git -C "$tmp/art" sparse-checkout set --no-cone '/atomics/T*/T*.yaml' '/LICENSE.txt'
  rm -rf "$OUT/atomics"
  mkdir -p "$OUT/atomics"
  (cd "$tmp/art/atomics" && find . -name 'T*.yaml' -path './T*/*' -print0 | xargs -0 -I{} cp --parents {} "$OLDPWD/$OUT/atomics/" 2>/dev/null) ||
    (cd "$tmp/art/atomics" && find . -name 'T*.yaml' -path './T*/*' | while read -r f; do mkdir -p "$OLDPWD/$OUT/atomics/$(dirname "$f")"; cp "$f" "$OLDPWD/$OUT/atomics/$f"; done)
  cp "$tmp/art/LICENSE.txt" "$OUT/atomics/LICENSE.txt"
  git -C "$tmp/art" rev-parse HEAD > "$OUT/atomics/COMMIT"
  rm -rf "$tmp"
  echo "   $(find "$OUT/atomics" -name 'T*.yaml' | wc -l | tr -d ' ') technique files, commit $(cat "$OUT/atomics/COMMIT")"
}

write_checksums() {
  cp scripts/verify_offline_bundle.sh "$OUT/verify.sh"
  chmod +x "$OUT/verify.sh"
  (cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z |
    xargs -0 shasum -a 256 > SHA256SUMS)
  "$OUT/verify.sh"
}

if [[ "$ATOMICS_ONLY" == 1 ]]; then
  mkdir -p "$OUT"
  fetch_atomics
  write_checksums
  exit 0
fi

case "$PLATFORM" in
  linux/amd64) PIP_PLATFORMS=(--platform manylinux2014_x86_64 --platform manylinux_2_28_x86_64) ;;
  linux/arm64) PIP_PLATFORMS=(--platform manylinux2014_aarch64 --platform manylinux_2_28_aarch64) ;;
  *) echo "unsupported platform: $PLATFORM (use linux/amd64 or linux/arm64)" >&2; exit 2 ;;
esac

rm -rf "$OUT"
mkdir -p "$OUT/attack" "$OUT/wheels" "$OUT/images"

echo "== ATT&CK STIX v${ATTACK_VERSION}"
curl -fsSL --retry 3 -o "$OUT/attack/enterprise-attack.json" \
  "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-${ATTACK_VERSION}.json"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); assert b["type"]=="bundle"; print(len(b["objects"]), "STIX objects")' \
  "$OUT/attack/enterprise-attack.json"

echo "== Python wheelhouse (${PLATFORM}, cp312)"
# NOTE: pip evaluates environment markers on THIS machine; the lock only has win32/emscripten/PyPy
# markers, which resolve identically for linux. The offline install test (see docs) is the real proof.
uv export --no-dev --no-emit-project --format requirements-txt -o "$OUT/requirements.txt" >/dev/null
uv run --with pip python -m pip download -q -r "$OUT/requirements.txt" -d "$OUT/wheels" \
  --only-binary=:all: --python-version 3.12 --implementation cp "${PIP_PLATFORMS[@]}"
# build backend (for `docker build` from source) and the project wheel itself
uv run --with pip python -m pip download -q hatchling -d "$OUT/wheels" \
  --only-binary=:all: --python-version 3.12 --implementation cp "${PIP_PLATFORMS[@]}"
uv build --wheel -q -o "$OUT/wheels"
ls "$OUT"/wheels/ogar-*.whl >/dev/null

if [[ "$WITH_IMAGES" == 1 ]]; then
  echo "== container images (${PLATFORM})"
  : > "$OUT/images/IMAGES.txt"
  for image in "${IMAGES[@]}"; do
    docker pull -q --platform "$PLATFORM" "$image" >/dev/null
    digest="$(docker buildx imagetools inspect "$image" 2>/dev/null | awk '/^Digest:/{print $2; exit}')"
    # --platform export needs the containerd image store (Docker >= 25); it keeps the tag intact.
    docker save --platform "$PLATFORM" -o "$OUT/images/$(echo "$image" | tr '/:' '__').tar" "$image"
    printf '%s\t%s\t%s\n' "$image" "$PLATFORM" "${digest:-unknown}" >> "$OUT/images/IMAGES.txt"
    echo "  $image"
  done
fi

echo "== checksums"
[[ "$WITH_ATOMICS" == 1 ]] && fetch_atomics
write_checksums

ARCHIVE="${OUT%/}.tar"
COPYFILE_DISABLE=1 tar -cf "$ARCHIVE" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo "done: $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1)), platform ${PLATFORM}"

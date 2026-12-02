#!/usr/bin/env bash
# Build Fritkot and install the pinned external tools into .cache/.
#
#   scripts/setup.sh                  Go tools + MulVAL Docker image
#   scripts/setup.sh --with-codeql    also CodeQL 2.27.3 and its query packs (needed by scripts/analyze.sh)
#
# Nothing is installed system-wide; the MulVAL image is the only thing added to Docker.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="$ROOT/.cache"
MULVAL_IMAGE="sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d"   # wilbercui/mulval (MulVAL 1.1)
CODEQL_VERSION="2.27.3"
CODEQL="$TOOLS/codeql-comparison/cli-v$CODEQL_VERSION/codeql/codeql"
say() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

WITH_CODEQL=0
for a in "$@"; do
  case "$a" in
    --with-codeql) WITH_CODEQL=1 ;;
    *) die "unknown option $a" ;;
  esac
done

say "Checking required tools"
for t in go docker git; do command -v "$t" >/dev/null || die "$t not found"; done
go version
docker version --format 'docker {{.Server.Version}}' || die "Docker daemon not reachable"

say "Building Go tools into .cache/ (vendored modules, no network)"
mkdir -p "$TOOLS"
export GOFLAGS=-mod=vendor GOTOOLCHAIN=local
(cd "$ROOT" && go build -trimpath -o "$TOOLS/fritkot-ui" ./cmd/fritkot \
  && go build -trimpath -o "$TOOLS/fritkot-plan-yaml" ./prototypes/codeql-planner/yamltool \
  && go build -trimpath -o "$TOOLS/fritkot-authorization-yaml" ./prototypes/authorization/yamlast \
  && go build -trimpath -o "$TOOLS/fritkot-authorization-patch" ./prototypes/authorization/patch \
  && go build -trimpath -o "$TOOLS/fritkot-research" ./cmd/fritkot-research)
ls -1 "$TOOLS" | grep -v codeql | sed 's/^/  /'

say "MulVAL Docker image"
if docker image inspect "$MULVAL_IMAGE" >/dev/null 2>&1; then
  echo "  present"
else
  docker pull --platform linux/amd64 "wilbercui/mulval@$MULVAL_IMAGE"
  docker image inspect "$MULVAL_IMAGE" >/dev/null 2>&1 || die "pulled image does not have the pinned ID $MULVAL_IMAGE"
fi

if [ "$WITH_CODEQL" = 1 ]; then
  say "CodeQL CLI $CODEQL_VERSION"
  case "$(uname -s)" in
    Darwin) asset=codeql-osx64.zip; sum=67732b562bfda6ae2617cf143a496b0f72f4bed0532df966db933917a10b01e8 ;;
    Linux)  asset=codeql-linux64.zip; sum=845075a2fa2fdf72629adc6cbde6264691b698d1f294bd27f10c6b579cd750a4 ;;
    *) die "CodeQL bundle for $(uname -s) is not pinned" ;;
  esac
  dir="$TOOLS/codeql-comparison"
  if [ -x "$CODEQL" ]; then
    echo "  present"
  else
    command -v curl >/dev/null && command -v unzip >/dev/null || die "curl and unzip are needed"
    mkdir -p "$dir/download" "$dir/cli-v$CODEQL_VERSION"
    curl -fL --retry 3 -o "$dir/download/$asset" \
      "https://github.com/github/codeql-cli-binaries/releases/download/v$CODEQL_VERSION/$asset"
    got=$( (command -v sha256sum >/dev/null && sha256sum "$dir/download/$asset" || shasum -a 256 "$dir/download/$asset") | cut -d' ' -f1)
    [ "$got" = "$sum" ] || die "checksum mismatch for $asset: $got"
    unzip -q "$dir/download/$asset" -d "$dir/cli-v$CODEQL_VERSION"
  fi
  "$CODEQL" version | head -1
  say "CodeQL query packs (pinned by codeql-pack.lock.yml)"
  rm -rf "$dir/common-cache" && mkdir -p "$dir/common-cache"
  tar -xJf "$ROOT/data/codeql-common-cache.tar.xz" -C "$dir/common-cache"
  ls "$dir/common-cache/packages/codeql" | tr '\n' ' '; echo
  command -v gh >/dev/null || echo "  note: scripts/analyze.sh also needs the GitHub CLI, logged in (gh auth login)"
fi

say "Setup complete"

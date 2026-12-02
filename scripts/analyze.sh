#!/usr/bin/env bash
# Analyse one GitHub repository with Fritkot.
#
#   scripts/analyze.sh OWNER/NAME [--revision SHA] [--scope prospective|historical] [--out DIR]
#
# Fetches only the repository's .github/ folder at the given revision (default:
# the tip of the default branch), then runs the full pipeline: CodeQL finds
# candidate flows, read-only GitHub API calls collect the repository settings,
# and MulVAL derives one attack-path explanation per flow. Repository code is
# never executed. Results go to DIR (default out/OWNER-NAME); DIR must not exist.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="$ROOT/.cache"
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage() { sed -n 4p "$0" | sed 's/^# *//' >&2; exit 2; }

[ $# -ge 1 ] || usage
REPO=$1; shift
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "expected OWNER/NAME, got $REPO"
REV="" SCOPE=prospective OUT="$ROOT/out/${REPO/\//-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --revision) REV=$2; shift 2 ;;
    --scope) SCOPE=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    *) usage ;;
  esac
done
case "$SCOPE" in prospective|historical) ;; *) die "--scope must be prospective or historical" ;; esac

[ -x "$TOOLS/fritkot-research" ] || die "tools not built; run scripts/setup.sh --with-codeql"
[ -x "$TOOLS/codeql-comparison/cli-v2.27.3/codeql/codeql" ] || die "CodeQL missing; run scripts/setup.sh --with-codeql"
gh auth status >/dev/null 2>&1 || die "the GitHub CLI is not logged in; run gh auth login"
[ -e "$OUT" ] && die "$OUT exists; remove it or pass --out"

echo "==> Fetching .github/ of $REPO ${REV:-(default branch)}"
SRC="$OUT/repository"
mkdir -p "$SRC"
git -C "$SRC" init -q
git -C "$SRC" remote add origin "https://github.com/$REPO.git"
git -C "$SRC" sparse-checkout set --no-cone /.github/
git -C "$SRC" fetch -q --depth 1 --filter=blob:none origin "${REV:-HEAD}"
git -C "$SRC" checkout -q FETCH_HEAD
REV=$(git -C "$SRC" rev-parse HEAD)
WORKFLOWS=$( { find "$SRC/.github/workflows" -maxdepth 1 -type f \( -name "*.yml" -o -name "*.yaml" \) 2>/dev/null || true; } | wc -l | tr -d " ")
echo "    revision $REV, $(find "$SRC/.github" -type f 2>/dev/null | wc -l | tr -d ' ') files, $WORKFLOWS workflow files"
if [ "$WORKFLOWS" = 0 ]; then
  echo "No GitHub Actions workflow in .github/workflows at this revision: nothing to analyse."
  exit 0
fi

echo "==> Running CodeQL, collecting GitHub settings, reasoning with MulVAL"
FRITKOT_PROJECT_ROOT="$ROOT" "$TOOLS/fritkot-research" context gui --root "$SRC" --repository "$REPO" \
  --revision "$REV" --analysis-scope "$SCOPE" --out "$OUT/analysis" 2>&1 | tee "$OUT/analysis.log" \
  || die "analysis failed; see $OUT/analysis.log and the logs it names"

A="$OUT/analysis"
rel() { echo "${1#"$ROOT"/}"; }
echo
cat "$A/assessment-summary.txt"
echo
echo "==> Files to check (see README, \"What to check after a run\")"
echo "  1. overview:            $(rel "$A/assessment-summary.txt")"
if [ -d "$A/cases" ] && [ -n "$(ls -A "$A/cases")" ]; then
  for c in "$A"/cases/*/; do
    f=$(basename "$c")
    printf '  2. %s: %s\n' "$f" "$(sed -n 's/^Flow: //p' "$c/assessment-summary.txt")"
    printf '       %-21s %s\n' "summary" "$(rel "$c")assessment-summary.txt" \
      "verdict (JSON)" "$(rel "$c")case.json" \
      "attack graph" "$(rel "$A/context/platform-lag/$f/proof/AttackGraph.pdf")"
    printf '       %-21s %s\n' "context state" "$(sed -n 's/^Context state: //p' "$c/assessment-summary.txt")"
  done
  echo "  Browse all cases:     .cache/fritkot-ui ui --analysis-dir $(rel "$A/cases")   (then open http://127.0.0.1:8082)"
else
  echo "  No CodeQL flow: there is nothing for Fritkot to explain (this is not a safety verdict)."
fi

#!/usr/bin/env bash
# Run golangci-lint v2 against the repository.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

LINT="$(tool golangci-lint)"
lint_parallel="${GOLANGCI_LINT_CONCURRENCY:-$(go_test_parallelism)}"
case "$lint_parallel" in
  '' | *[!0-9]*) die "GOLANGCI_LINT_CONCURRENCY must be a positive integer (got: $lint_parallel)" ;;
esac
if [ "$lint_parallel" -lt 1 ]; then
  die "GOLANGCI_LINT_CONCURRENCY must be a positive integer (got: $lint_parallel)"
fi
go_max_procs="${GOMAXPROCS:-$lint_parallel}"
log "lint parallelism: workers=$lint_parallel, GOMAXPROCS=$go_max_procs (override GOLANGCI_LINT_CONCURRENCY or GOMAXPROCS)"

log "$($LINT version 2>/dev/null || true)"
failed=()
# lint_module runs the linter over one module and records a finding instead of
# stopping, so one run reports every module.
lint_module() {
  local mod="$1" workspace="$2"
  shift 2
  log "golangci-lint run $* ./... ($mod)"
  (
    cd "$mod" || exit 1
    [ "$workspace" = auto ] || export GOWORK="$workspace"
    # Wait for another linter's machine-wide lock: giving up on it exits
    # nonzero, which would read as a finding.
    GOMAXPROCS="$go_max_procs" "$LINT" run --allow-serial-runners --concurrency "$lint_parallel" "$@" ./...
  ) || failed+=("${mod#"$REPO_ROOT"/}")
}

# Read before linting: a failure inside a process substitution goes unseen.
modules="$(analysed_modules)"
while IFS=$'\t' read -r mod workspace tags; do
  if [ -n "$tags" ]; then
    lint_module "$mod" "$workspace" "--build-tags=$tags"
  else
    lint_module "$mod" "$workspace"
  fi
done <<<"$modules"

# The build tools behind the repository's own gates. --config is explicit
# because golangci-lint resolves a relative config against the directory
# it runs in, and these modules sit two levels below the one that holds it.
while IFS=$'\t' read -r mod _; do
  lint_module "$mod" off --config "$REPO_ROOT/.golangci.yml"
done < <(tool_modules)

[ "${#failed[@]}" -eq 0 ] || die "golangci-lint failed in ${#failed[@]} module(s): ${failed[*]}"

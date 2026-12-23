#!/usr/bin/env bash
# Run go vet against every module in the repository.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

test_parallel="$(go_test_parallelism)"
go_max_procs="${GOMAXPROCS:-$test_parallel}"

failed=()
# vet_module vets one module and records a finding instead of stopping, so one
# run reports every module.
vet_module() {
  local mod="$1" workspace="$2"
  shift 2
  log "go vet $* ./... ($mod)"
  (
    cd "$mod" || exit 1
    [ "$workspace" = auto ] || export GOWORK="$workspace"
    GOMAXPROCS="$go_max_procs" go vet -p "$test_parallel" "$@" ./...
  ) || failed+=("${mod#"$REPO_ROOT"/}")
}

# Read before vetting: a failure inside a process substitution goes unseen.
modules="$(analysed_modules)"
while IFS=$'\t' read -r mod workspace tags; do
  if [ -n "$tags" ]; then
    vet_module "$mod" "$workspace" "-tags=$tags"
  else
    vet_module "$mod" "$workspace"
  fi
done <<<"$modules"

while IFS=$'\t' read -r mod _; do
  vet_module "$mod" off
done < <(tool_modules)

[ "${#failed[@]}" -eq 0 ] || die "go vet failed in ${#failed[@]} module(s): ${failed[*]}"

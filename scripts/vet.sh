#!/usr/bin/env bash
# Run go vet against every module in the repository.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

test_parallel="$(go_test_parallelism)"
go_max_procs="${GOMAXPROCS:-$test_parallel}"

while IFS=$'\t' read -r mod pkgs tags; do
  args="$(go_args_for "$tags")"
  log "go vet $args $pkgs ($mod)"
  if [ -n "$args" ]; then
    (cd "$mod" && GOWORK=off GOMAXPROCS="$go_max_procs" go vet -p "$test_parallel" "$args" "$pkgs")
  else
    (cd "$mod" && GOMAXPROCS="$go_max_procs" go vet -p "$test_parallel" "$pkgs")
  fi
done < <(public_modules)

while IFS=$'\t' read -r mod pkgs; do
  log "go vet $pkgs ($mod)"
  (cd "$mod" && GOWORK=off GOMAXPROCS="$go_max_procs" go vet -p "$test_parallel" "$pkgs")
done < <(tool_modules)

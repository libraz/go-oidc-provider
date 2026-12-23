#!/usr/bin/env bash
# Run the gate tools' own tests. A gate is only worth as much as the tool
# behind it, and the tools live in modules the shipping inventory excludes,
# so scripts/test.sh never reaches them.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

test_parallel="$(go_test_parallelism)"
go_max_procs="${GOMAXPROCS:-$test_parallel}"

failed=()
while IFS=$'\t' read -r mod pkgs; do
  log "go test $pkgs ($mod)"
  (cd "$mod" && GOWORK=off GOMAXPROCS="$go_max_procs" go test -p "$test_parallel" "-parallel=$test_parallel" "$pkgs") || failed+=("${mod#"$REPO_ROOT"/}")
done < <(tool_modules)

[ "${#failed[@]}" -eq 0 ] || die "go test failed in ${#failed[@]} module(s): ${failed[*]}"

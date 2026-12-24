#!/usr/bin/env bash
# Run all Fuzz* targets for the requested duration (default 30s).
#
# Every module in the shipping inventory is scanned, not just the root: the
# storage adapters are separate modules, so a root-level `go list ./...` never
# sees them and their fuzz targets — the identifier validator that guards
# embedder-supplied table and schema names, for one — would never run. The build
# tags come from the tree, so a tagged fuzz target runs too.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

duration="${1:-30s}"
test_parallel="$(go_test_parallelism)"
go_max_procs="${GOMAXPROCS:-$test_parallel}"
log "fuzz parallelism: workers=$test_parallel, GOMAXPROCS=$go_max_procs (override GO_TEST_PARALLEL or GOMAXPROCS)"

# mod_go runs a go subcommand inside a module, with every build tag its files
# carry and with the workspace setting analysed_modules gives it.
mod_go() {
  local mod="$1" workspace="$2" tags="$3" sub="$4"
  shift 4
  local -a args=()
  [ -z "$tags" ] || args=( "-tags=$tags" )
  (
    cd "$mod" || exit 1
    [ "$workspace" = auto ] || export GOWORK="$workspace"
    GOMAXPROCS="$go_max_procs" go "$sub" "${args[@]}" "$@"
  )
}

# fuzz_targets emits "<package>\t<FuzzName>" for every fuzz target in a module.
# `go test -list` is asked per package because its output carries no package
# attribution when several packages are listed at once, and its result is read
# through a variable rather than piped into a matcher: `set -o pipefail` turns
# the SIGPIPE that an early-exiting `grep -q` sends the producer into a failed
# pipeline, which silently reads as "this package has no fuzz targets". A
# package that does not list or build fails the scan for the same reason.
fuzz_targets() {
  local mod="$1" workspace="$2" tags="$3" packages pkg listing fn
  packages="$(mod_go "$mod" "$workspace" "$tags" list ./...)" || return 1
  # `go list` only warns when the pattern matches nothing.
  [ -n "$packages" ] || { warn "no package in $mod"; return 1; }
  while read -r pkg; do
    [ -n "$pkg" ] || continue
    listing="$(mod_go "$mod" "$workspace" "$tags" test -list 'Fuzz.*' "$pkg" </dev/null)" || { printf '%s\n' "$listing" >&2; return 1; }
    while read -r fn; do
      case "$fn" in
        Fuzz*) printf '%s\t%s\n' "$pkg" "$fn" ;;
      esac
    done <<<"$listing"
  done <<<"$packages"
}

total=0
failed=()

# Read before fuzzing: a failure inside a process substitution goes unseen.
modules="$(analysed_modules)"
while IFS=$'\t' read -r mod workspace tags; do
  targets="$(fuzz_targets "$mod" "$workspace" "$tags")" || { failed+=("${mod#"$REPO_ROOT"/} (targets not listed)"); continue; }
  [ -n "$targets" ] || continue
  while IFS=$'\t' read -r pkg fn; do
    log "fuzz $pkg.$fn for $duration"
    mod_go "$mod" "$workspace" "$tags" test -p "$test_parallel" "-parallel=$test_parallel" -run='^$' -fuzz="^${fn}\$" -fuzztime="$duration" "$pkg" </dev/null || failed+=("$pkg.$fn")
    total=$((total + 1))
  done <<<"$targets"
done <<<"$modules"

[ "${#failed[@]}" -eq 0 ] || die "fuzz failed for ${#failed[@]} target(s) or module(s): ${failed[*]}"

if [ "$total" -eq 0 ]; then
  warn "no Fuzz targets found"
  exit 0
fi

log "ran $total fuzz target(s) for $duration each"

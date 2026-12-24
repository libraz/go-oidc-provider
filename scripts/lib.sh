#!/usr/bin/env bash
# Shared shell helpers for scripts/.
# shellcheck shell=bash

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO_ROOT

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m==>\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m==>\033[0m %s\n' "$*" >&2; exit 1; }

# An empty array expands under `set -u` from bash 4.4 on. Every script sources
# this file first, and what stands above this line runs on older versions too.
if [ "${BASH_VERSINFO[0]}" -lt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -lt 4 ]; }; then
  die "bash 4.4 or newer is required, found $BASH_VERSION at $BASH (macOS ships 3.2; install a newer one and put it first in PATH)"
fi

# Test commands must stay usable on a developer workstation as well as in CI.
# `go test` otherwise defaults both its package work and t.Parallel scheduling
# to the machine CPU count, which makes a -race run capable of monopolising a
# large workstation. Keep the local default deliberately conservative; CI (or
# a developer who has measured their machine) can opt into a higher value.
go_test_parallelism() {
  local value="${GO_TEST_PARALLEL:-2}"
  case "$value" in
    '' | *[!0-9]*) die "GO_TEST_PARALLEL must be a positive integer (got: $value)" ;;
  esac
  if [ "$value" -lt 1 ]; then
    die "GO_TEST_PARALLEL must be a positive integer (got: $value)"
  fi
  printf '%s\n' "$value"
}

require_cmd() {
  local cmd="$1"
  command -v "$cmd" >/dev/null 2>&1 || die "required command not found: $cmd"
}

# Print "<module> <version>" for the tool name that tools/tools.go imports,
# as required by tools/go.mod.
tool_pin() {
  awk -v name="$1" '
    FNR == NR {
      if ($1 == "_") {
        gsub(/"/, "", $2)
        n = split($2, part, "/")
        if (part[n] == name) pkg = $2
      }
      next
    }
    pkg == "" { exit }
    { sub(/^require[[:space:]]+/, "") }
    index(pkg "/", $1 "/") == 1 && $2 ~ /^v/ { print $1, $2; exit }
  ' "$REPO_ROOT/tools/tools.go" "$REPO_ROOT/tools/go.mod"
}

# Resolve a tool installed via tools/tools.go. The install directory wins
# over PATH, which stays as a fallback so a container image that ships the
# tools without `make tools` still works. Either copy must be the version
# tools/go.mod pins: another version reports different findings and says
# nothing about it.
tool() {
  local name="$1"
  local gobin bin pin built
  pin="$(tool_pin "$name")"
  [ -n "$pin" ] || die "tool not pinned in tools/: $name"
  gobin="$(go env GOBIN)"
  [ -z "$gobin" ] && gobin="$(go env GOPATH)/bin"
  if [ -x "$gobin/$name" ]; then
    bin="$gobin/$name"
  elif ! bin="$(command -v "$name")"; then
    die "tool not installed: $name (run 'make tools')"
  fi
  built="$(go version -m "$bin" 2>/dev/null | awk '$1 == "mod" { print $2, $3; exit }')" || true
  if [ "$built" != "$pin" ]; then
    die "wrong tool version: $bin is ${built:-of unknown origin}, tools/go.mod pins $pin (run 'make tools')"
  fi
  printf '%s\n' "$bin"
}

# List every Go module that ships from this repository, excluding the
# tools/ helper module (which is intentionally separate so its
# linter/build-tool dependencies do not bleed into runtime go.sum).
#
# Each line of output is "<path>\t<packages>\t<tags>":
#
#   <path>      directory to run the go command from
#   <packages>  package pattern to pass to it (usually "./...")
#   <tags>      comma-separated build-tag list, empty for the host
#               module and the storage adapters, "example" for the
#               examples and the reference application
#
# An entry is printed whether or not the module exists, so a script stops on a
# listed module that is gone instead of passing over it.
#
# The same path may appear more than once with a different pattern and
# tag set; nothing downstream assumes one line per directory. The tag
# field is last because a tab is IFS whitespace, so `read` collapses a
# run of tabs: an empty field is only representable at end of line.
public_modules() {
  printf '%s\t./...\t\n' "$REPO_ROOT"
  printf '%s\t./...\t\n' "$REPO_ROOT/op/storeadapter/sql"
  printf '%s\t./...\t\n' "$REPO_ROOT/op/storeadapter/redis"
  printf '%s\t./...\t\n' "$REPO_ROOT/op/storeadapter/dynamodb"
  # op-demo is its own module so the storage drivers it links for
  # -store=composite stay out of the library's dependency list. It carries
  # no build tag: the conformance harness builds it unconditionally.
  printf '%s\t./...\t\n' "$REPO_ROOT/cmd/op-demo"
  example_modules
  # The reference application is its own module and carries the same build
  # tag as the examples. It builds against the working tree, so a change
  # that breaks an embedder-facing seam breaks it in the same commit.
  printf '%s\t./...\t%s\n' "$REPO_ROOT/sample" "example"
  verify_harness_modules
}

# Every entry that carries the "example" build tag, in the same
# "<path>\t<packages>\t<tags>" shape public_modules emits.
#
# It is a function of its own because two commands need exactly this set
# and must not drift: `make verify` reaches it through public_modules,
# and scripts/verify_examples.sh — the target a contributor runs while
# editing an example — iterates it directly. A single `./examples/...`
# pattern from the repository root is NOT that set: `go` does not
# descend into a nested module, so most of the tree would go
# uncompiled.
example_modules() {
  if compgen -G "$REPO_ROOT/examples/*/go.mod" >/dev/null; then
    for f in "$REPO_ROOT"/examples/*/go.mod; do
      printf '%s\t./...\t%s\n' "$(dirname "$f")" "example"
    done
  fi
  # Not every example is its own module: an example that needs no
  # dependency beyond the library is a package of the host module gated
  # behind the "example" tag, as are the helpers those examples import
  # (examples/internal/{devkeys,serve,webui}). The host module's
  # untagged entry cannot see a single one of them — every file is
  # excluded by the build constraint — so they need a pass of their own,
  # narrowed to the subtree that carries the tag rather than
  # re-analysing the whole module.
  printf '%s\t./examples/...\t%s\n' "$REPO_ROOT" "example"
  # Shared example helpers are independent modules too. They are not shipped
  # as tutorials, but a regression in either fans out to many examples, so the
  # normal vet/lint/build/test inventory must exercise them with the same tag.
  for d in "$REPO_ROOT/examples/internal/rpkit" "$REPO_ROOT/examples/internal/seedkit"; do
    printf '%s\t./...\t%s\n' "$d" "example"
  done
}

# use_checkout_workspace writes a go.work into the directory $1 and exports
# GOWORK to it, so the storage adapters resolve the root module from the
# checkout. Their manifests name a published root tag, which lacks a package
# they already import, or the tag the release commit is about to get, which no
# proxy has yet. That a published adapter resolves on its own is what the
# external-consumer smoke of the release script checks.
#
# The directory is the caller's scratch: a go.work left at the repository root
# would silently change how a later command resolves modules.
use_checkout_workspace() {
  local dir="$1" listed
  local -a members
  listed="$("$REPO_ROOT/scripts/workspace.sh" --members)"
  mapfile -t members <<< "$listed"
  ( cd "$dir" && go work init "${members[@]/#/$REPO_ROOT/}" )
  export GOWORK="$dir/go.work"
}

# The example verification harnesses. Both modules consist entirely of
# build-tagged test files: apiverify boots each non-browser example over plain
# HTTP, browserverify drives the browser examples through a headless Chrome.
#
# They belong in the vet/lint/build inventory so a harness that stops
# compiling fails like any other code in the tree. Their *tests* are a
# different matter: running them builds and boots every example as a real
# process, which takes minutes and (for browserverify) needs a browser. So
# scripts/test.sh skips them and scripts/verify_example_harness.sh — `make
# verify-examples-api` / `-browser` / `-harness` — runs them instead.
#
# The build tag also keeps them out of the go.work member list, which
# scripts/workspace.sh derives from the untagged entries of this inventory.
verify_harness_modules() {
  printf '%s\t./...\t%s\n' "$REPO_ROOT/examples/internal/apiverify" "apiverify"
  printf '%s\t./...\t%s\n' "$REPO_ROOT/examples/internal/browserverify" "browserverify"
}

# The build tools that back the repository's own gates: the
# declared-but-unreached gate, the scenario catalog validator, the
# stability reporter, the gate-topology check and the fail-open
# check. They are separate modules
# so their parsing dependencies stay out of the library's go.sum, and they
# are deliberately not part of public_modules — nothing here ships, and an
# untagged entry there would also enrol them in go.work.
#
# They are still first-class code: a gate is worth no more than the tool
# behind it, so they carry the same lint and vet bar as everything else.
# The inventory is a function rather than a literal list at each call site
# so a tool added later is picked up by every consumer at once.
#
# Output format matches public_modules, minus the tag field; analysed_modules
# reads the tags of these modules off the tree. Callers must run
# `go`/golangci-lint with GOWORK=off: go.work lists none of these modules, and
# in a workspace that does not contain the directory golangci-lint reports no
# findings at all rather than fail.
tool_modules() {
  local d
  for d in reachtool scenariotool stabilitytool gatetool failopentool internal/gatekit; do
    printf '%s\t./...\n' "$REPO_ROOT/tools/$d"
  done
}

# module_tags prints the comma-separated build tags the Go files of the module
# in directory $1 carry, leaving out the modules nested below it.
module_tags() {
  local gomod nested found top
  local -a files=('*.go')
  # Without git, or inside a repository that ignores this tree, the list is
  # empty, and tagged files would go unread unnoticed.
  top="$(git -C "$REPO_ROOT" rev-parse --show-toplevel)" || die "cannot read $REPO_ROOT with git"
  [ "$top" -ef "$REPO_ROOT" ] || die "$REPO_ROOT is not the top level of a git repository, $top is"
  nested="$(cd "$1" && git ls-files '*/go.mod')" || die "cannot list the files of $1 with git"
  while IFS= read -r gomod; do
    [ -z "$gomod" ] || files+=(":(exclude)${gomod%/go.mod}")
  done <<<"$nested"
  found="$(cd "$1" && { git grep -hE --untracked '^//go:build ' -- "${files[@]}" || [ "$?" -eq 1 ]; } | sed 's,^//go:build ,,' | LC_ALL=C sort -u)" ||
    die "cannot search the files of $1 with git"
  case "$found" in
    *[!A-Za-z0-9_$'\n']*) die "module_tags reads single build tags only, $1 has: $found" ;;
  esac
  printf '%s' "$found" | tr '\n' ','
}

# analysed_modules lists each public and tool module once, as
# "<path>\t<workspace>\t<tags>", for the static analysers and the fuzz run. The
# tags are read off the tree, because the go command passes over a file whose
# tag it is not given and says nothing about it.
# <workspace> is "off" for a module go.work does not list and "auto" otherwise.
analysed_modules() {
  local mod declared workspace tags seen=$'\n'
  while IFS=$'\t' read -r mod _ declared; do
    case "$seen" in *$'\n'"$mod"$'\n'*) continue ;; esac
    seen+="$mod"$'\n'
    workspace=auto
    [ -z "$declared" ] || workspace=off
    tags="$(module_tags "$mod")" || exit 1
    printf '%s\t%s\t%s\n' "$mod" "$workspace" "$tags"
  done < <(public_modules)
  while IFS=$'\t' read -r mod _; do
    tags="$(module_tags "$mod")" || exit 1
    printf '%s\toff\t%s\n' "$mod" "$tags"
  done < <(tool_modules)
}

# is_verify_harness_module reports whether a module directory is one of the
# entries verify_harness_modules emits.
is_verify_harness_module() {
  local want="$1" mod
  while IFS=$'\t' read -r mod _; do
    [ "$mod" = "$want" ] && return 0
  done < <(verify_harness_modules)
  return 1
}

# go_args_for echoes "-tags=<csv>" when the second argument is
# non-empty, suitable for unquoted expansion in `go` commands.
go_args_for() {
  local tags="$1"
  [ -z "$tags" ] && return 0
  printf '%s' "-tags=$tags"
}

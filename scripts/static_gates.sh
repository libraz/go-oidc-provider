#!/usr/bin/env bash
# The catalog, stability and documentation gates: everything verify.sh
# checks without building the shipped modules or running their tests. CI
# runs this script too, so the two cannot check different sets.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

log "scenariotool validate"
"$SCRIPT_DIR/scenario.sh" validate

# Fails on every way a catalog row and its test can disagree: a row
# with no test, a test with no row, a test that runs under a row
# declared out-of-scope, a covered_by naming a test that no longer
# exists, and a row bound only to a skip stub. --strict is a superset
# of --check-bindings, so running both would only repeat the same
# `go test -list`; the tolerant mode stays available as
# `make scenario-coverage-bindings` for a tree mid-change.
log "scenariotool coverage --strict"
"$SCRIPT_DIR/scenario.sh" coverage --strict

# Coverage above answers whether every row has a test. This answers
# whether the rows say enough: a file made only of "the claim is
# present" rows sits at 100% while nothing pins the value, which is the
# hole a wrong auth_time claim lived in.
log "scenariotool shape --check"
"$SCRIPT_DIR/scenario.sh" shape --check

log "scenariotool advisories --check"
# The dashboard is only worth printing when the gate fails: it names the
# drifted and orphaned advisories the one-line failure summary leaves out.
if ! advisories_out="$("$SCRIPT_DIR/scenario.sh" advisories --check 2>&1)"; then
  printf '%s\n' "$advisories_out" >&2
  die "scenariotool advisories --check failed"
fi

log "stabilitytool --check"
"$SCRIPT_DIR/stability.sh" --check

# Nothing above notices a declaration that stopped being reached: the
# compiler is satisfied by a constant nobody reads, and an audit event
# no handler emits is indistinguishable, on the stream, from one whose
# situation never arose.
log "reachtool"
"$SCRIPT_DIR/reach.sh"

# And nothing above notices a surface that every gate merely compiles.
# The gates below this line each answer one narrow question; this one
# asks whether, between them, anything actually runs each shipped area.
log "gatetool"
"$SCRIPT_DIR/gates.sh" --check

# nilerr catches a branch that returns a nil error after testing one.
# It does not catch a branch that returns `false`, or an empty record,
# or nothing at all — which is the shape a storage failure takes when
# it is reported as a record that does not exist.
log "failopentool"
"$SCRIPT_DIR/failopen.sh"

"$SCRIPT_DIR/check_doc_refs.sh"

"$SCRIPT_DIR/check_version_refs.sh"

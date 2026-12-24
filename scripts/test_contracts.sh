#!/usr/bin/env bash
# Run the real-engine store contract suites. Unlike ordinary tagged tests,
# this release gate treats an unavailable container runtime as a failure.
# Every suite runs whichever of them fails. CONTRACT_TEST_TIMEOUT replaces the
# time limit of each, for a machine under load.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

# The storage adapters are independently published modules. On a release commit
# their manifests already require the root tag that commit will create, so no
# proxy can resolve it and a standalone `GOWORK=off` run fails with "unknown
# revision". Every suite below therefore runs inside a workspace that supplies
# the root module from the checkout, exactly as the other verify scripts do.
# Standalone resolvability is not what this gate proves anyway — the release
# script's external-consumer smoke does that, against the real published tag.
#
# The workspace is built in a temporary directory rather than at the repository
# root so running this gate never leaves a go.work behind that would silently
# change how a later command resolves modules.
workspace_dir="$(mktemp -d)"
trap 'rm -rf "$workspace_dir"' EXIT
mapfile -t members < <("$SCRIPT_DIR/workspace.sh" --members)
(
  cd "$workspace_dir"
  go work init "${members[@]/#/$REPO_ROOT/}"
)
export GOWORK="$workspace_dir/go.work"

test_parallel="$(go_test_parallelism)"
go_max_procs="${GOMAXPROCS:-$test_parallel}"
log "contract-test parallelism: packages=$test_parallel, GOMAXPROCS=$go_max_procs (Dynamo subtests=1)"

failed=()
run_contracts() {
  local module="$1"
  local subtest_parallel="${2:-$test_parallel}"
  # The SQL module migrates a fresh MySQL database per sub-test (about 0.6s
  # each) across two full MySQL runs; CI has measured 590s to over 900s.
  local -a args=(-count=1 "-timeout=${CONTRACT_TEST_TIMEOUT:-30m}" -p "$test_parallel" "-parallel=$subtest_parallel" -tags=testcontainers ./...)
  log "go test -tags=testcontainers ./... ($module; required containers)"
  (
    cd "$module" || exit 1
    RELEASE_CONTRACT_REQUIRED=1 \
      GOMAXPROCS="$go_max_procs" go test "${args[@]}"
  ) || failed+=("${module#"$REPO_ROOT"/}")
}

run_contracts "$REPO_ROOT/op/storeadapter/sql"
run_contracts "$REPO_ROOT/op/storeadapter/redis"
# DynamoDB Local serializes table-definition work internally. The full
# contract suite creates isolated table sets, so unrestricted Go test
# parallelism can starve the emulator and hit the release-gate timeout.
run_contracts "$REPO_ROOT/op/storeadapter/dynamodb" 1

# The composite RFC 7592 HTTP E2E additionally imports the root module's
# internal endpoint, which the shared workspace above already provides.
log "go test -tags=compositee2e ./... ($REPO_ROOT/op/storeadapter/sql; composite RFC 7592 HTTP E2E)"
(
  cd "$REPO_ROOT/op/storeadapter/sql" || exit 1
  GOMAXPROCS="$go_max_procs" go test -count=1 "-timeout=${CONTRACT_TEST_TIMEOUT:-5m}" -p "$test_parallel" "-parallel=$test_parallel" -tags=compositee2e ./...
) || failed+=("op/storeadapter/sql(compositee2e)")

[ "${#failed[@]}" -eq 0 ] || die "contract tests failed in ${#failed[@]} suite(s): ${failed[*]}"

#!/usr/bin/env bash
# Verify dependency licenses against the project allowlist, and
# regenerate THIRD_PARTY.md across the host module and every
# storage-adapter sub-module.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

# go-licenses is pinned here rather than in tools/go.mod: `go run
# <pkg>@<version>` builds it in its own module graph, so its dependencies do not
# raise the ones the lint tools are built with.
GOLICENSES_VERSION="v2.0.1"
GO_LICENSES_PKG="github.com/google/go-licenses/v2@${GOLICENSES_VERSION}"

# A scan sees only the dependencies of one platform, so each one an embedder
# commonly builds for is scanned, whichever platform runs this script.
SCANNED_OS=(linux darwin windows)
SCANNED_ARCH=(amd64 arm64)

# The licenses this project accepts, as SPDX identifiers, matched exactly.
#
# The gate is an allowlist rather than a list of forbidden families, because
# the failure that matters is not "a dependency arrived under a license we
# named" — it is "a dependency arrived under a license nobody classified".
# A denylist passes the unclassified case, passes a spelling nobody
# anticipated (`GPL-1.0` is not `GPL-2` or `GPL-3`), and cannot be told apart
# from a pattern that matches nothing at all. Requiring a positive match
# turns every one of those into a failure that names the module.
#
# Everything here is permissive or file-scoped copyleft, so linking the
# library imposes no obligation on the embedder's own sources beyond notice
# retention. Adding an entry is a licensing decision, not a build fix.
ALLOWED_LICENSES=(
  Apache-2.0
  BSD-2-Clause
  BSD-3-Clause
  ISC
  MIT
  MPL-2.0
)

# The repository's own modules, as a line anchor for the report. The storage
# adapters ship no license file of their own — the root LICENSE states the
# terms for every module in the tree — so the scanner cannot classify them,
# and they are not a third-party question to begin with. Both the gate and
# the generated index drop them through the same filter, so neither can
# start judging rows the other leaves out.
SELF_MODULE_RE='^github\.com/libraz/go-oidc-provider'

# third_party_rows writes a report to stdout with the project's own modules
# removed.
third_party_rows() {
  grep -v "$SELF_MODULE_RE" "$1" || true
}

# is_allowed_license reports whether an SPDX identifier is on the allowlist.
# The comparison is exact: a substring or prefix test is how an unrelated
# column, or a version suffix nobody expected, decides the gate.
is_allowed_license() {
  local want="$1" allowed
  for allowed in "${ALLOWED_LICENSES[@]}"; do
    [ "$want" = "$allowed" ] && return 0
  done
  return 1
}

# check_report measures every row of a go-licenses report against the
# allowlist and reports failure if any row is left unaccounted for.
#
# The report's columns are module path, license URL and license, in that
# order, so the license is the third field. Reading it positionally is what
# keeps the decision on the license: a pattern applied to the whole line
# matches module paths and URLs too, and one anchored to the start of a line
# never reaches the license column at all.
check_report() {
  local report="$1" mod lic rejected=0
  while IFS=, read -r mod _ lic || [ -n "$mod" ]; do
    [ -z "$mod" ] && continue
    if ! is_allowed_license "$lic"; then
      warn "license not on the allowlist: $mod is classified as ${lic:-<empty>}"
      rejected=1
    fi
  done < <(third_party_rows "$report" | LC_ALL=C sort -u)
  return "$rejected"
}

# require_rows stops on a report without a single dependency: every module this
# script scans has some, so an empty report is a scan that did not work.
require_rows() {
  [ -n "$(third_party_rows "$1")" ] || die "no dependency in the license report of $2"
}

# gate_report fails the run unless every dependency a report lists is
# positively allowed.
gate_report() {
  require_rows "$1" "$1"
  if ! check_report "$1"; then
    die "dependency license is not on the project allowlist (see above)"
  fi
  log "All dependencies pass the license allowlist."
}

# `--check <report>` runs the classification half of this script over an
# existing go-licenses report: every row is measured against the allowlist, and
# nothing is scanned or rewritten. Collecting the report needs the full module
# graph and a network fetch; deciding on it needs neither. Without this split the gate could only ever be exercised by
# the run it guards, which is to say never against an input that must fail.
if [ "${1:-}" = "--check" ]; then
  [ "$#" -eq 2 ] || die "usage: licenses.sh --check <go-licenses.csv>"
  [ -f "$2" ] || die "report not found: $2"
  gate_report "$2"
  exit 0
fi

# A directory of this run's own: two runs that share a report mix their rows.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
MERGED="$WORK/go-licenses.csv"
SCAN="$WORK/go-licenses-scan.csv"
SCAN_LOG="$WORK/go-licenses-scan.log"
DRAFT="$WORK/go-licenses-index.md"
: > "$MERGED"
use_checkout_workspace "$WORK"

run_module() {
  local mod="$1"
  local tags="${2:-}" os arch
  # Without it go would answer for the module around the directory.
  [ -f "$mod/go.mod" ] || die "no go.mod in $mod"
  for os in "${SCANNED_OS[@]}"; do
    for arch in "${SCANNED_ARCH[@]}"; do
      log "go-licenses csv ./... ($mod, $os/$arch${tags:+, tags=$tags})"
      # -exec hands the platform to the scanner only; go run builds it for the host.
      ( cd "$mod" && go run -exec "env GOOS=$os GOARCH=$arch GOFLAGS=${tags:+-tags=$tags}" "$GO_LICENSES_PKG" csv ./... 2>"$SCAN_LOG" ) > "$SCAN" || {
        tail -n 20 "$SCAN_LOG" >&2
        die "go-licenses failed ($mod, $os/$arch)"
      }
      require_rows "$SCAN" "$mod ($os/$arch)"
      cat "$SCAN" >> "$MERGED"
    done
  done
}

# Host module is always inspected. Storage-adapter sub-modules are
# inspected too, so their driver dependencies (mysql, pgx,
# sqlite, go-redis) appear in the canonical THIRD_PARTY.md. Example
# sub-modules are deliberately skipped: they pull in the same drivers
# transitively through the adapters they import, so adding them would
# only duplicate rows and surface tooling-only deps that the user
# never imports.
run_module "$REPO_ROOT"
# The SQL adapter does not import any driver itself — embedders
# pick the engine and pass an open *sql.DB. The drivers
# (modernc.org/sqlite, mysql, pgx) are surfaced via a build-tagged
# licenses_drivers.go file gated by `//go:build licenses`, which is
# compiled only by this script so the driver licenses appear in the
# canonical THIRD_PARTY index without polluting regular builds.
run_module "$REPO_ROOT/op/storeadapter/sql" licenses
run_module "$REPO_ROOT/op/storeadapter/redis"
run_module "$REPO_ROOT/op/storeadapter/dynamodb"

gate_report "$MERGED"

# Regenerate THIRD_PARTY.md from the merged report so the committed
# index never drifts from go.mod across the public modules. Rows are
# deduplicated and sorted lexicographically for a stable diff.
# Regeneration is a manual step (`make licenses`); no CI job runs it,
# so the committed index is only as fresh as the last run. The gate
# above is what refuses an unclassifiable dependency, and it runs on
# the freshly-collected report rather than on the committed file.
INDEX="$REPO_ROOT/THIRD_PARTY.md"
{
  printf '# Third-Party Licenses\n\n'
  printf 'This file is generated by `scripts/licenses.sh` from `go-licenses csv ./...` runs '
  printf 'for Linux, macOS and Windows across the host module and every storage-adapter sub-module '
  printf '(`op/storeadapter/sql`, `op/storeadapter/redis`, `op/storeadapter/dynamodb`). '
  printf 'Do not edit by hand — run `make licenses` to regenerate.\n\n'
  printf 'The project itself is licensed under Apache-2.0 (see `LICENSE` and `NOTICE` at the repo root).\n\n'
  printf '## Go module dependencies\n\n'
  printf '| Module | License | Source |\n'
  printf '|---|---|---|\n'
  third_party_rows "$MERGED" \
    | LC_ALL=C sort -u \
    | while IFS=, read -r mod link lic; do
        printf '| `%s` | %s | <%s> |\n' "$mod" "$lic" "$link"
      done
} > "$DRAFT"
# Written aside first, so a run that fails leaves the committed index alone.
cp "$DRAFT" "$INDEX"
log "Wrote $INDEX"

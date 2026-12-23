#!/usr/bin/env bash
# Run govulncheck against every module a release tags: the host module and
# the storage adapters. The adapters resolve the host module through go.work
# (scripts/workspace.sh), so the checkout is what gets scanned.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

VULN="$(tool govulncheck)"
for gomod in "$REPO_ROOT"/go.mod "$REPO_ROOT"/op/storeadapter/*/go.mod; do
  mod="$(dirname "$gomod")"
  log "govulncheck ./... ($mod)"
  (cd "$mod" && "$VULN" ./...)
done

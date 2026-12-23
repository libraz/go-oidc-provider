#!/usr/bin/env bash
# Run govulncheck against every module in the repository that has code to
# scan. The untagged modules resolve the host module through go.work
# (scripts/workspace.sh), so the checkout is what gets scanned.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

VULN="$(tool govulncheck)"

# The example harnesses hold only test files, which govulncheck does not read.
while IFS=$'\t' read -r mod pkgs tags; do
  is_verify_harness_module "$mod" && continue
  args="$(go_args_for "$tags")"
  if [ -n "$args" ]; then
    log "govulncheck $args $pkgs ($mod)"
    (cd "$mod" && GOWORK=off "$VULN" "$args" "$pkgs")
  else
    log "govulncheck $pkgs ($mod)"
    (cd "$mod" && "$VULN" "$pkgs")
  fi
done < <(public_modules)

# tools/ itself only imports commands to pin them, so it has no package to load.
while IFS=$'\t' read -r mod pkgs; do
  log "govulncheck $pkgs ($mod)"
  (cd "$mod" && GOWORK=off "$VULN" "$pkgs")
done < <(tool_modules)

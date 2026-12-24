#!/usr/bin/env bash
# Assert the two development opt-ins stay honest, and the README example
# count with them.
#
# 1. No example carries an opt-in it does not need. A dead
#    WithAllowLocalhostRedirectURIs() teaches by example that the option is
#    part of the boilerplate, when it belongs only in wiring the
#    validator would otherwise reject. The option compiles and boots
#    either way, so nothing but a static check notices.
# 2. Each README states how many examples there are, and the number matches
#    the tree. A README whose sentence no longer has the expected form
#    fails too: a check that found no claim has checked nothing.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

cd "$REPO_ROOT"

# Example directories are numbered; examples/internal/ holds shared
# helpers and verification harnesses, which are not tutorials.
total="$(find examples -maxdepth 1 -type d -name '[0-9]*' | wc -l | tr -d ' ')"

# users <call> — example directory names calling op.<call>, one per line.
# The call carries its arguments, e.g. WithAllowInsecureOutboundForDev(op.OutboundBackchannel).
users() {
  grep -rlF "op.$1" examples --include='*.go' | cut -d/ -f2 | LC_ALL=C sort -u
}

# evidence <dir> <regex> — non-comment lines in the example matching the
# regex, i.e. wiring rather than a mention in prose. Comment lines are
# dropped because every one of these examples explains the option right
# above the call, so a prose-only match proves nothing.
evidence() {
  grep -rhE "$2" "examples/$1" --include='*.go' | grep -vE '^[[:space:]]*//' || true
}

loopback_users="$(users "WithAllowLocalhostRedirectURIs()")"
bcl_users="$(users "WithAllowInsecureOutboundForDev(op.OutboundBackchannel)")"

fail=0
for dir in $loopback_users; do
  # A FAPI profile refuses any loopback http redirect URI of a web client.
  if [ -z "$(evidence "$dir" 'localhost')" ] && [ -z "$(evidence "$dir" 'op\.WithProfile\(profile\.FAPI')" ]; then
    warn "examples/$dir calls WithAllowLocalhostRedirectURIs but neither spells a host \"localhost\" nor declares a FAPI profile"
    fail=1
  fi
done
for dir in $bcl_users; do
  if [ -z "$(evidence "$dir" 'BackchannelLogoutURI.*http://')" ]; then
    warn "examples/$dir calls WithAllowInsecureOutboundForDev(op.OutboundBackchannel) but registers no plain-http backchannel_logout_uri"
    fail=1
  fi
done
[ "$fail" -eq 0 ] || die "drop the opt-in from the example, or wire what it exists to admit"

loopback_count="$(printf '%s\n' "$loopback_users" | grep -c . || true)"
bcl_count="$(printf '%s\n' "$bcl_users" | grep -c . || true)"

# check_count <file> <sed-body> — the sed body prints the number of examples
# the README states.
check_count() {
  local stated
  stated="$(sed -nE "$2" "$1")"
  [ -n "$stated" ] || die "$1: no example count in the form this check reads"
  [ "$stated" = "$total" ] || die "$1: states $stated examples but the tree has $total"
}

check_count README.md 's/.* holds ([0-9]+) runnable demos.*/\1/p'
check_count README_ja.md 's/.*動作デモが ([0-9]+) 本.*/\1/p'

log "example dev opt-ins OK ($loopback_count loopback, $bcl_count insecure-backchannel, of $total examples; README counts match)"

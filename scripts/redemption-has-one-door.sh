#!/usr/bin/env bash
# Invariant 56: an approval is claimed in one place, approval.Keys.Redeem.
#
# WHY A TEXT GATE
#
# Store.TryRedeem takes any string. A handler that called it with a key of its
# own, a hash of the token string for instance, would compile, allow once for
# that string, and pass every test that shows the token the way it was issued.
# TryRedeemAs, which claims for a cancellation, is the same door.
# So outside internal/store, which implements it, only
# internal/approval/redeem.go may call it, and internal/api must go through
# Redeem.
#
# WHY IT REFUSES RATHER THAN PASSES WHEN IT FINDS NOTHING
#
# If redeem.go is renamed away or TryRedeem is renamed, the search below finds
# no caller and would report OK. So a missing subject is an error with its own
# exit code, never a pass.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
door="$root/internal/approval/redeem.go"
# A file without its comment lines. Read through a process substitution: a
# pipe into grep -q under pipefail fails when grep stops at the first match.
code() { grep -vE '^[[:space:]]*//' "$1"; }

if [ ! -f "$door" ] || ! grep -q '\.TryRedeem(' <(code "$door"); then
	echo "measured nothing: $door does not call TryRedeem"
	exit 2
fi

status=0

# 1. No other non-test caller outside the store package. A comment is not a call.
while IFS= read -r f; do
	case "$f" in "$door" | "$root"/internal/store/* | *_test.go) continue ;; esac
	if grep -qE '\.TryRedeem(As)?([^A-Za-z0-9_]|$)' <(code "$f"); then
		echo "FAIL: ${f#"$root"/} calls TryRedeem; a redemption goes through approval.Keys.Redeem"
		status=1
	fi
done < <(find "$root/internal" "$root/cmd" -name '*.go')

# 2. The decision route claims through the door.
if ! grep -q 'approvals\.Redeem(' <(code "$root/internal/api/api.go"); then
	echo "FAIL: internal/api/api.go does not claim the token with approvals.Redeem"
	status=1
fi

if [ "$status" -eq 0 ]; then
	echo "OK: only internal/approval/redeem.go calls TryRedeem, and the decision route claims through it"
fi
exit "$status"

#!/usr/bin/env bash
# Breaks invariant 59 one named fault at a time and requires a test to say so.
#
# usage: scripts/grant-mutants.sh [memory|postgres]
#
#   memory    (default) the faults every backend shares and those of the memory store
#   postgres  the faults of the Postgres store; needs DATABASE_URL
#
# It works on a copy of the tree in a temporary directory, so it never touches yours.
# GRANT_MUTANTS="M06 M13" runs only those.
#
# A MUTANT COUNTS AS KILLED ONLY WHEN A TEST FAILED ON IT. One whose text is not found
# exactly once, that does not build, or whose tests did not run proves nothing and is an
# error; so is a baseline that is red before anything is broken.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
mode="${1:-memory}"
if [ "$mode" != memory ] && [ "$mode" != postgres ]; then
	echo "usage: $0 [memory|postgres]"
	exit 2
fi
if [ "$mode" = postgres ] && [ -z "${DATABASE_URL:-}" ]; then
	echo "measured nothing: DATABASE_URL is not set, and the postgres faults need a database"
	exit 2
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM
git ls-files -co --exclude-standard -z | while IFS= read -r -d '' f; do
	[ -f "$f" ] || continue
	mkdir -p "$work/$(dirname "$f")"
	cp "$f" "$work/$f"
done
cd "$work" || exit 1

MODE="$mode" python3 - <<'PY'
import os
import pathlib
import re
import subprocess
import sys

API, APPROVAL, STORE = "./internal/api", "./internal/approval", "./internal/store"
G, KEY, MEM, PG, SRV = "internal/api/grants.go", "internal/approval/grant.go", "internal/store/grants_memory.go", "internal/store/grants_postgres.go", "internal/api/api.go"
KEYPARTS = "for _, f := range []string{org, agentID, runID, toolCallDigest} {"

# id, fault, file, text, replacement, package, tests
MEMORY = [
    ("M01", "the lookup leaves out the agent", KEY, KEYPARTS, KEYPARTS.replace("agentID, ", ""), APPROVAL, "TestTheGrantKeyTellsEveryPartApart"),
    ("M02", "the lookup leaves out the run", KEY, KEYPARTS, KEYPARTS.replace("runID, ", ""), APPROVAL, "TestTheGrantKeyTellsEveryPartApart"),
    ("M03", "the lookup leaves out the call", KEY, KEYPARTS, KEYPARTS.replace(", toolCallDigest", ""), APPROVAL, "TestTheGrantKeyTellsEveryPartApart"),
    ("M04", "the lookup leaves out the org", KEY, KEYPARTS, KEYPARTS.replace("org, ", ""), API, "TestTheSameCallInAnotherOrgIsNotOpened"),
    ("M05", "the lookup leaves out the principal", KEY, "for _, p := range onBehalfOf {", "for _, p := range onBehalfOf[:0] {", API, "TestAnyOtherCallIsHeld"),
    ("M06", "a repeat is allowed without claiming the use", G, "won, err := s.approvals.Redeem(ctx, s.store, g.Token)", "won, err := true, error(nil)", API, "TestATokenPresentedByHandAndARetry|TestAUseThatCannotBeSettled"),
    ("M07", "a used token stays in the row", MEM, 'k.Token, k.state, k.settledBy, k.settledAt = "", state, by, at', "k.state, k.settledBy, k.settledAt = state, by, at", STORE, "TestTheMemoryStoreKeepsAGrant"),
    ("M08", "an expired grant is handed out", MEM, ' && k.Token != "" && k.ExpiresAt.After(now) {', ' && k.Token != "" && !now.IsZero() {', STORE, "TestTheMemoryStoreKeepsAGrant"),
    ("M09", "a presented token gets the kept grant as a second chance", SRV, ' && dto.ApprovalToken == "" {', " {", API, "TestAPresentedTokenNeverReadsTheKeptGrant"),
    ("M10", "a grant is kept with single-use off", G, "return s.approvalSingleUse && s.grantDelivery == deliveryRetry", "return s.grantDelivery == deliveryRetry", API, "TestNothingIsKept"),
    ("M11", "a grant is kept with delivery by token", G, "return s.approvalSingleUse && s.grantDelivery == deliveryRetry", "return s.approvalSingleUse", API, "TestNothingIsKept"),
    ("M12", "a grant is kept for a hold with no call", KEY, """	if !ok {
		return "", false
	}
	if truncated""", """	if !ok {
		org, _ := a.Context["org"].(string)
		return GrantKey(org, a.AgentID, a.RunID, nil, "none"), true
	}
	if truncated""", API, "TestAHoldWithNoCallOrATruncatedOne"),
    ("M13", "a grant is kept for a call with no digest", KEY, "if !ok || !validToolCallDigest(digest) {", "if !ok && digest != \"\" {", APPROVAL, "TestOnlyAWholeDigestedCallIsKept"),
    ("M14", "a grant is kept for a truncated call", KEY, "!ok || truncated {", "!ok && !truncated {", API, "TestAHoldWithNoCallOrATruncatedOne"),
    ("M15", "a call that does not say whether it was truncated is kept", KEY, "!ok || truncated {", "ok && truncated {", APPROVAL, "TestOnlyAWholeDigestedCallIsKept"),
    ("M16", "a grant that does not fit turns the hold into a deny", G, "if resp.Decision != pdp.Allow || !resp.ApprovalTokenRequired {", "if resp.Decision == pdp.Hold {", API, "TestAKeptGrantThatDoesNotFit"),
    ("M17", "the first grant that does not fit ends the search", G, """!resp.ApprovalTokenRequired {
			continue""", """!resp.ApprovalTokenRequired {
			break""", API, "TestAGrantThatFitsIsFound"),
    ("M18", "only the first four grants are returned", MEM, """	return out, nil
}

// SettleGrant""", """	return out[:min(4, len(out))], nil
}

// SettleGrant""", API, "TestAGrantThatFitsIsFound"),
    ("M19", "a cancellation leaves the token usable", G, "won, err := s.approvals.Redeem(r.Context(), s.store, token)", "won, err := true, error(nil)", API, "TestACancelledGrantOpensNothing"),
    ("M20", "an admin of another org cancels", G, "org != principal.Org && !s.allow.acrossOrgs(principal)", "org != principal.Org && false", API, "TestOnlyAnAdminOfTheOrgCancels"),
    ("M21", "an enforcement point's key cancels", SRV, "cancel-grant\", s.requireAdmin(", "cancel-grant\", s.requireAuth(", API, "TestOnlyAnAdminOfTheOrgCancels"),
    ("M22", "a repeated call held by another rule is a row each time", SRV, """	if req.ToolCall == nil {
		return written()""", """	if req.ToolCall == nil || resp.HoldKind != pdp.HoldKindNoGrant {
		return written()""", API, "TestTenRepeats"),
    ("M23", "the floor's cap leaves another rule's hold with nobody to ask", SRV, "limit = math.MaxInt32", "limit = min(limit, math.MaxInt32)", API, "TestWithNoFloorThePendingCap"),
    ("M24", "a hold promises a grant its repeat will not find", G, "!ok || key != requestGrantKey(req) {", "!ok || key == \"\" {", API, "TestARepeatForAnotherPrincipal"),
    ("M25", "a token used by hand is never purged", MEM, 'm.status(k, now).State != GrantWaiting {', 'm.status(k, now).State == GrantExpired {', STORE, "TestTheMemoryStoreKeepsAGrant"),
    ("M26", "the record does not name the approval that opened the call", SRV, 'allowed["approval_id"] = resp.ApprovalID', "", API, "TestTheRecordNamesTheApproval"),
    ("M27", "the row outlives its token", "internal/approval/keys.go", "ExpiresAt: expiresAt}", "ExpiresAt: expiresAt.Add(time.Hour)}", APPROVAL, "TestAKeptGrantExpiresWithItsToken"),
    ("M28", "the log of a failed settle carries the token", G, "could not be settled: %v\", g.ApprovalID, err)", "could not be settled: %v\", g.Token, err)", API, "TestTheKeptTokenIsInNoAnswer"),
    ("M29", "a used approval is applied again when its claim is lost", G, """		if !won {
			continue
		}""", "		_ = won", API, "TestATokenPresentedByHandAndARetry"),
]
POSTGRES = [
    ("P01", "a used token stays in the row", PG, "SET token = NULL, state = $2", "SET state = $2", STORE, "TestPgKeepsAGrant"),
    ("P02", "an expired grant is handed out", PG, "token IS NOT NULL AND expires_at > now()", "token IS NOT NULL", STORE, "TestPgKeepsAGrant"),
    ("P03", "only the first four grants are returned", PG, "ORDER BY expires_at, approval_id`", "ORDER BY expires_at, approval_id LIMIT 4`", STORE, "TestPgReturnsEveryWaitingGrant"),
    ("P04", "a settled grant is settled again", PG, "WHERE approval_id = $1 AND state IS NULL`", "WHERE approval_id = $1`", STORE, "TestPgKeepsAGrant"),
    ("P05", "a token used by hand is never purged", PG, "EXISTS (SELECT 1 FROM approval_redemptions r WHERE r.redemption_key = g.redemption_key))`", "FALSE)`", STORE, "TestPgKeepsAGrant"),
    ("P06", "the lookup ignores the key", PG, "WHERE grant_key = $1 AND", "WHERE $1::text IS NOT NULL AND", STORE, "TestPgKeepsAGrant"),
    ("P07", "two instances each allow the repeat", G, "won, err := s.approvals.Redeem(ctx, s.store, g.Token)", "won, err := true, error(nil)", STORE, "TestPgAGrantedCallRepeated"),
    ("P08", "a grant is decided although it could not be kept", "internal/store/pgstore.go", "if err := keepGrant(ctx, tx, id, *keep); err != nil {", "if err := tx.Commit(); err != nil {", STORE, "TestPgAGrantThatCannotBeKept|TestPgKeepsAGrant"),
]
postgres = os.environ["MODE"] == "postgres"
mutants = POSTGRES if postgres else MEMORY
only = os.environ.get("GRANT_MUTANTS", "").split()
if only:
    unknown = set(only) - {m[0] for m in mutants}
    if unknown:
        print(f"measured nothing: no mutant is called {', '.join(sorted(unknown))}")
        sys.exit(2)
    mutants = [m for m in mutants if m[0] in only]
tags = ["-tags", "integration"] if postgres else []


def test(pkg, pattern):
    p = subprocess.run(["go", "test", "-count=1", "-v", *tags, "-run", "^(" + pattern + ")", pkg], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


for pkg in sorted({m[5] for m in mutants}):
    pattern = "|".join(sorted({m[6] for m in mutants if m[5] == pkg}))
    rc, out = test(pkg, pattern)
    if rc != 0 or "--- SKIP" in out:
        print(f"measured nothing: the tests of {pkg} are not green before anything is broken\n{out[-3000:]}")
        sys.exit(2)
    for part in pattern.split("|"):
        if f"--- PASS: {part}" not in out:
            print(f"measured nothing: no test of {pkg} is called {part}")
            sys.exit(2)

bad = 0
for mid, fault, file, old, new, pkg, pattern in mutants:
    path = pathlib.Path(file)
    src = path.read_text(encoding="utf-8")
    if src.count(old) != 1:
        print(f"BROKEN    {mid} {fault}: its text is in {file} {src.count(old)} time(s), want once")
        bad += 1
        continue
    path.write_text(src.replace(old, new), encoding="utf-8")
    try:
        rc, out = test(pkg, pattern)
    finally:
        path.write_text(src, encoding="utf-8")
    failed = re.findall(r"^--- FAIL: (\w+)", out, re.M)
    if rc == 0:
        print(f"SURVIVED  {mid} {fault}")
        bad += 1
    elif not failed or "panic:" in out:
        print(f"BROKEN    {mid} {fault}: it did not build or did not run\n{out[-1200:]}")
        bad += 1
    else:
        print(f"killed    {mid} {fault} ({', '.join(sorted(set(failed)))})")
if bad:
    print(f"{bad} of {len(mutants)} mutants were not killed.")
    sys.exit(1)
print(f"OK: {len(mutants)} of {len(mutants)} mutants killed, each by a test that failed on it.")
PY

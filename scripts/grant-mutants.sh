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

POOL = "internal/store/pool.go"
API, APPROVAL, STORE = "./internal/api", "./internal/approval", "./internal/store"
G, KEY, MEM, PG, SRV, CIRC = "internal/api/grants.go", "internal/approval/grant.go", "internal/store/grants_memory.go", "internal/store/grants_postgres.go", "internal/api/api.go", "internal/approval/circumstances.go"
COVER, ASKED = "TestAGrantCoversTheSameAndTheBetter", "TestThePendingKeySeparatesTheCircumstances"
KEYPARTS = "for _, f := range []string{org, agentID, runID, toolCallDigest} {"

# id, fault, file, text, replacement, package, tests
MEMORY = [
    ("M01", "the lookup leaves out the agent", KEY, KEYPARTS, KEYPARTS.replace("agentID, ", ""), APPROVAL, "TestTheGrantKeyTellsEveryPartApart"),
    ("M02", "the lookup leaves out the run", KEY, KEYPARTS, KEYPARTS.replace("runID, ", ""), APPROVAL, "TestTheGrantKeyTellsEveryPartApart"),
    ("M03", "the lookup leaves out the call", KEY, KEYPARTS, KEYPARTS.replace(", toolCallDigest", ""), APPROVAL, "TestTheGrantKeyTellsEveryPartApart"),
    ("M04", "the lookup leaves out the org", KEY, KEYPARTS, KEYPARTS.replace("org, ", ""), API, "TestTheSameCallInAnotherOrgIsNotOpened"),
    ("M05", "the lookup leaves out the principal", KEY, "for _, p := range onBehalfOf {", "for _, p := range onBehalfOf[:0] {", APPROVAL, "TestTheGrantKeyTellsEveryPartApart"),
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
    ("M16", "a grant that does not fit turns the hold into a deny", G, "if resp.Decision != pdp.Allow || !resp.ApprovalTokenRequired || resp.PolicyVersion != held.PolicyVersion {", "if resp.Decision == pdp.Hold || resp.PolicyVersion != held.PolicyVersion {", API, "TestAKeptTokenThatDoesNotVerify"),
    ("M17", "the first grant that does not fit ends the search", G, """if !covers(approved, now) {
			continue""", """if !covers(approved, now) {
			break""", API, "TestAGrantThatFitsIsFound"),
    ("M18", "only the first four grants are returned", MEM, """	return out, nil
}

// SettleGrant""", """	return out[:min(4, len(out))], nil
}

// SettleGrant""", API, "TestAGrantThatFitsIsFound"),
    ("M19", "a cancellation leaves the token usable", G, "won, err := s.approvals.Cancel(r.Context(), s.store, token, approverID(principal))", "won, err := true, error(nil)", API, "TestACancelledGrantOpensNothing"),
    ("M20", "an admin of another org cancels", G, "org != principal.Org && !s.allow.acrossOrgs(principal)", "org != principal.Org && false", API, "TestOnlyAnAdminOfTheOrgCancels"),
    ("M21", "an enforcement point's key cancels", SRV, "cancel-grant\", s.requireAdmin(", "cancel-grant\", s.requireAuth(", API, "TestOnlyAnAdminOfTheOrgCancels"),
    ("M22", "a repeated call held by another rule is a row each time", SRV, """	if req.ToolCall == nil || !readable {
		return written()""", """	if req.ToolCall == nil || !readable || resp.HoldKind != pdp.HoldKindNoGrant {
		return written()""", API, "TestTenRepeats"),
    ("M23", "the floor's cap leaves another rule's hold with nobody to ask", SRV, "limit = math.MaxInt32", "limit = min(limit, math.MaxInt32)", API, "TestWithNoFloorThePendingCap"),
    ("M24", "a hold promises a grant its repeat will not find", G, "!ok || !covers(held, now) {", "!ok || held.ApprovalID == \"\" {", API, "TestARepeatThatCostsMore"),
    ("M25", "a token used by hand is never purged", MEM, 'm.status(k, now).State != GrantWaiting {', 'm.status(k, now).State == GrantExpired {', STORE, "TestTheMemoryStoreKeepsAGrant"),
    ("M26", "the record does not name the approval that opened the call", SRV, 'allowed["approval_id"] = resp.ApprovalID', "", API, "TestTheRecordNamesTheApproval"),
    ("M27", "the row outlives its token", "internal/approval/keys.go", "ExpiresAt: expiresAt}", "ExpiresAt: expiresAt.Add(time.Hour)}", APPROVAL, "TestAKeptGrantExpiresWithItsToken"),
    ("M28", "the log of a failed settle carries the token", G, "could not be settled: %v\", g.ApprovalID, err)", "could not be settled: %v\", g.Token, err)", API, "TestTheKeptTokenIsInNoAnswer"),
    ("M29", "a used approval is applied again when its claim is lost", G, """		if !won {
			continue
		}""", "		_ = won", API, "TestATokenPresentedByHandAndARetry"),
    ("C01", "a grant is applied whatever became of the circumstances", G, "if !covers(approved, now) {", "if approved.ApprovalID == \"\" {", API, "TestAGrantIsNotAppliedWhenTheCircumstances"),
    ("C02", "another rule is the reported reason", CIRC, "now.HoldRules[0] != c.HoldRules[0] || ", "", APPROVAL, COVER),
    ("C03", "one more rule holds the call", CIRC, " || !within(now.HoldRules, c.HoldRules) {", " {", APPROVAL, COVER),
    ("C04", "a preview is now required", CIRC, "if now.RequirePreview && !c.RequirePreview {", "if false {", APPROVAL, COVER),
    ("C05", "a signal is new, surer or has another answer", CIRC, "for _, s := range now {", "for _, s := range now[:0] {", APPROVAL, COVER),
    ("C06", "a clean verdict is gone, turned or less sure", CIRC, "for _, s := range was {", "for _, s := range was[:0] {", APPROVAL, COVER),
    ("C07", "a probability is not looked at", CIRC, "seen[k] = t", "seen[k] = 0 * t", APPROVAL, COVER),
    ("C33", "the all-clear of the burn signal is lost", CIRC, "(s.name != BurnSignalName || !slices.Contains(BurnSignalAlarms(), s.value))", "s.name != BurnSignalName", APPROVAL, COVER),
    ("C34", "a burn that ended asks again", CIRC, " && (s.name != BurnSignalName || !slices.Contains(BurnSignalAlarms(), s.value))", "", APPROVAL, COVER),
    ("C35", "a hold lists the rules of another policy set", SRV, "version == resp.PolicyVersion {", "version != \"\" {", API, "TestAHoldListsItsRulesOnly"),
    ("C36", "a grant no repeat can be compared with is kept", KEY, "	c, ok := CircumstancesOf(a.Context)\n	if !ok {", "	c, ok := CircumstancesOf(a.Context)\n	if !ok && c.HoldRules != nil {", APPROVAL, "TestOnlyAWholeDigestedCallIsKept"),
    ("C37", "a cancellation reads as a call that was opened", "internal/store/grants_memory.go", "m.cancelledBy[key] = by", "delete(m.cancelledBy, by)", API, "TestACancellationWhoseRow"),
    ("C38", "a cancellation is logged only when its row is written", G, "	// The token opens nothing from here on, whatever happens to the row.\n	slog.Info(", "	defer func() {}()\n	slog.Debug(", API, "TestACancellationWhoseRow"),
    ("C39", "the listing asks for every org's grants", SRV, "s.store.ListGrants(r.Context(), granted)", "s.store.ListGrants(r.Context(), append(granted, \"ap_other\"))", API, "TestTheListingAsksOnly"),
    ("C40", "a grant's row stays for ever", "internal/store/grants_memory.go", "if !k.ExpiresAt.Add(GrantKeptFor).After(now) {", "if now.IsZero() {", STORE, "TestTheMemoryStoreKeepsAGrant"),
    ("C08", "the tools differ", CIRC, "!slices.Equal(now.Tools, c.Tools) || ", "", APPROVAL, COVER),
    ("C09", "a domain is new", CIRC, "!within(now.Domains, c.Domains) || ", "", APPROVAL, COVER),
    ("C10", "the model differs", CIRC, "now.Model != c.Model || ", "", APPROVAL, COVER),
    ("C11", "the cost is higher", CIRC, " || now.CostUSD > c.CostUSD {", " {", APPROVAL, COVER),
    ("C12", "the principal differs", CIRC, "if !slices.Equal(now.OnBehalfOf, c.OnBehalfOf) || ", "if ", APPROVAL, COVER),
    ("C13", "the chain is no longer proven", CIRC, " || c.ChainProven && !now.ChainProven {", " {", APPROVAL, COVER),
    ("C14", "the attestation is gone or another", CIRC, 'if c.Attested != "" && now.Attested != c.Attested {', "if false {", APPROVAL, COVER),
    ("C15", "the identity source is weaker", CIRC, "return identityRank(now.IdentitySource) >= identityRank(c.IdentitySource)", "return true", APPROVAL, COVER),
    ("C16", "better circumstances are asked about again", CIRC, "return identityRank(now.IdentitySource) >= identityRank(c.IdentitySource)", "return now.IdentitySource == c.IdentitySource", APPROVAL, COVER),
    ("C17", "a row that cannot be read is compared", CIRC, "if !ok || !read || len(c.HoldRules) == 0 {", "if len(c.HoldRules) == 0 {", APPROVAL, "TestCircumstancesThatCannotBeRead"),
    ("C18", "a grant checked under one policy set is applied under another", G, " || resp.PolicyVersion != held.PolicyVersion {", " {", API, "TestAPolicySetSwapped"),
    ("C19", "the hold lists only the rule it reports", "internal/pdp/hold_rules.go", "return rules, set.Version()", "return rules[:min(1, len(rules))], set.Version()", API, "TestAGrantIsNotAppliedWhenTheCircumstances"),
    ("C20", "the pending key leaves out the signals", CIRC, "for _, s := range c.Signals {", "for _, s := range c.Signals[:0] {", APPROVAL, ASKED),
    ("C21", "the pending key leaves out how sure a signal is", CIRC, "		number(s.tenths)\n", "", APPROVAL, ASKED),
    ("C22", "the pending key leaves out the rules", CIRC, "[][]string{c.HoldRules, ", "[][]string{", APPROVAL, ASKED),
    ("C23", "the pending key leaves out the principals", CIRC, "c.Domains, c.OnBehalfOf} {", "c.Domains} {", APPROVAL, ASKED),
    ("C24", "the pending key leaves out the domains", CIRC, "c.Tools, c.Domains, c.OnBehalfOf} {", "c.Tools, c.OnBehalfOf} {", APPROVAL, ASKED),
    ("C25", "the pending key leaves out the tools", CIRC, "c.HoldRules, c.Tools, ", "c.HoldRules, ", APPROVAL, ASKED),
    ("C26", "the pending key leaves out the model", CIRC, "toolCallDigest, c.Model, ", "toolCallDigest, ", APPROVAL, ASKED),
    ("C27", "the pending key leaves out the attestation", CIRC, "c.Model, c.Attested, ", "c.Model, ", APPROVAL, ASKED),
    ("C28", "the pending key leaves out the identity source", CIRC, "c.Attested, c.IdentitySource} {", "c.Attested} {", APPROVAL, ASKED),
    ("C29", "the pending key leaves out the chain's proof", CIRC, "	flag(c.ChainProven)\n", "", APPROVAL, ASKED),
    ("C30", "the pending key leaves out the preview", CIRC, "	flag(c.RequirePreview)\n", "", APPROVAL, ASKED),
    ("C31", "the pending key moves with the cost", CIRC, "	flag(c.ChainProven)\n", "	flag(c.ChainProven)\n	number(int(c.CostUSD))\n", APPROVAL, ASKED),
    ("C32", "one call fills the queue", "internal/store/memory.go", "if sameCall >= MaxPendingPerCall {", "if sameCall < 0 {", API, "TestOneCallWaitsInABounded"),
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
    ("P09", "one call fills the queue", "internal/store/pgstore.go", "chain, MaxPendingPerCall)", "chain, 1000000)", STORE, "TestPgBoundsTheQuestions"),
    ("P11", "a cancellation reads as a call that was opened", PG, "WHEN r.cancelled_by IS NOT NULL THEN 'cancelled'", "WHEN FALSE THEN 'cancelled'", STORE, "TestPgKeepsAGrant"),
    ("P12", "a grant's row stays for ever", PG, "`DELETE FROM approval_grants WHERE expires_at <=", "`DELETE FROM approval_grants WHERE FALSE AND expires_at <=", STORE, "TestPgKeepsAGrant"),
    ("P13", "the listing returns every grant", PG, "WHERE g.approval_id = ANY($1::text[]) ORDER", "WHERE $1::text[] IS NOT NULL ORDER", STORE, "TestPgKeepsAGrant"),
    ("P14", "a dead connection casts no doubt on the rest", POOL, "seen != deaths", "seen > deaths", STORE, "TestPgOneDeadConnection"),
    ("P15", "a connection that died under a statement is not noted", POOL, "if conn.IsClosed() {", "if conn == nil {", STORE, "TestPgOneDeadConnection"),
    ("P16", "a connection that died under a readiness ping is not noted", "internal/store/pgstore.go", "		p.health.noteDeath()\n", "", STORE, "TestPgOneDeadConnection"),
    ("P17", "a claim whose outcome is unknown is sent again", "internal/store/pgstore.go", """		key, until)
	if err != nil {
		return false, fmt.Errorf("store: record proof""", """		key, until)
	if err != nil {
		res, err = p.db.ExecContext(ctx, `INSERT INTO agent_proof_replays (proof_key, expires_at) VALUES ($1, $2) ON CONFLICT (proof_key) DO NOTHING`, key, until)
	}
	if err != nil {
		return false, fmt.Errorf("store: record proof""", STORE, "TestPgAClaimWithALostReply"),
    ("P10", "one principal's questions stop another's", "internal/store/pgstore.go", "ELSE '[]'::jsonb END = ` + chain + `::jsonb`", "ELSE '[]'::jsonb END IS NOT NULL AND ` + chain + `::jsonb IS NOT NULL`", STORE, "TestPgBoundsTheQuestions"),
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

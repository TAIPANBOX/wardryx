#!/usr/bin/env bash
# Invariant 59: the token of a kept grant has one reader in the store, is used in one
# file of the API, and has no field to leave through.
#
# WHY A TEXT GATE
#
# approval_grants.token is a live credential. A test reads the answers, events and log
# lines that exist; the one that leaks it is written later, by a status query that
# selects the whole row or a DTO that gains a field, and every behaviour test stays
# green. A LIMIT on the reader is as quiet: it hides the grant that fits.
#
# WHAT IT READS
#
#   1. internal/store: only WaitingGrants returns a Grant; only its SQL names the token
#      in what a query returns, and it has no LIMIT; GrantStatus has no token.
#   2. Outside the store: WaitingGrants is called only in applyWaitingGrant and
#      waitingToken of internal/api/grants.go, waitingToken only in handleCancelGrant,
#      and the token is only presented to Decide, claimed with Redeem or Cancel, or returned to
#      handleCancelGrant.
#   3. grantDTO, cancelGrantResponseDTO, decideResponseDTO and approvalDTO have no field
#      for a token.
#   4. GrantApproval is called only behind GrantKeyOf and KeepGrants.
#
# WHAT IT CANNOT DO
#
# It reads source text one declaration at a time: a token copied through a helper it
# does not know, or SQL built at run time, is not seen. TestTheKeptTokenIsInNoAnswerEventOrLog
# reads what is really written. Comment lines are skipped.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

python3 - <<'PY'
import pathlib
import re
import sys


def nothing(why):
    print(f"FAIL: {why}, so this measured nothing.")
    sys.exit(2)


def code(path):
    return "\n".join(l for l in path.read_text(encoding="utf-8").splitlines() if not l.lstrip().startswith("//"))


def decls(text):
    """(first line, text) of every top-level declaration."""
    heads = [m.start() for m in re.finditer(r"^(?:func|type|const|var)\b", text, re.M)] + [len(text)]
    return [(text[a:b].split("\n", 1)[0], text[a:b]) for a, b in zip(heads, heads[1:])]


def name(head):
    m = re.match(r"func (?:\([^)]*\) )?(\w+)|(?:type|const|var) (\w+)", head)
    return (m[1] or m[2]) if m else head


files = {p: code(p) for r in ("internal", "cmd") for p in sorted(pathlib.Path(r).rglob("*.go")) if not p.name.endswith("_test.go")}
api = pathlib.Path("internal/api/grants.go")
if api not in files:
    nothing(f"{api} is not here")
faults = []

# 1. The store.
readers = 0
for p, text in files.items():
    if p.parts[:2] != ("internal", "store"):
        continue
    for head, body in decls(text):
        fn = name(head)
        if head.startswith("func") and re.search(r"\)\s*\(?\s*(?:\[\])?\*?Grant\b", head):
            if fn != "WaitingGrants":
                faults.append(f"{p}: {fn} returns a Grant, so it hands out a token; only WaitingGrants does")
        for q in re.findall(r"`([^`]*approval_grants[^`]*)`", body):
            returned = " ".join(re.findall(r"(?is)\bSELECT\b(.*?)\bFROM\b", q) + re.findall(r"(?is)\bRETURNING\b(.*)", q))
            if re.search(r"\btoken\b|(?:^|\s|\.)\*", returned):
                if fn == "WaitingGrants":
                    readers += 1
                    if re.search(r"(?i)\blimit\b", q):
                        faults.append(f"{p}: WaitingGrants has a LIMIT, which can hide the grant that fits")
                else:
                    faults.append(f"{p}: {fn} selects the token of approval_grants; only WaitingGrants may")
        if fn == "GrantStatus" and re.search(r"(?i)token", body):
            faults.append(f"{p}: GrantStatus has a token")
if readers != 1:
    nothing(f"{readers} WaitingGrants query was found reading the token, want one")

# 2. Who asks, and what the token is used for.
calls = 0
allowed = {
    "applyWaitingGrant": {"withToken.ApprovalToken = g.Token", "won, err := s.approvals.Redeem(ctx, s.store, g.Token)"},
    "waitingToken": {"return g.Token, nil"},
}
for p, text in files.items():
    if p.parts[:2] == ("internal", "store"):
        continue
    for head, body in decls(text):
        fn = name(head)
        if re.search(r"\.WaitingGrants\b", body):
            calls += 1
            if p != api or fn not in allowed:
                faults.append(f"{p}: {fn} calls WaitingGrants; only applyWaitingGrant and waitingToken of {api} may")
        if re.search(r"\.waitingToken\b", body) and fn != "handleCancelGrant":
            faults.append(f"{p}: {fn} calls waitingToken; only handleCancelGrant may")
        if p == api:
            for line in body.splitlines():
                line = line.strip()
                if re.search(r"\.Token\b", line) and line not in allowed.get(fn, set()):
                    faults.append(f"{p}: {fn} uses the kept token in a way this gate does not know: {line}")
                if fn == "applyWaitingGrant" and re.search(r"\bwithToken\b", line) and line not in (
                    "withToken := req", "withToken.ApprovalToken = g.Token", "resp := s.engine.Decide(withToken)"):
                    faults.append(f"{p}: applyWaitingGrant uses the request that holds the token beyond Decide: {line}")
                if fn == "handleCancelGrant" and re.search(r"\btoken\b", re.sub(r'"[^"]*"', "", line)) and line not in (
                    "token, err := s.waitingToken(r.Context(), existing)", 'if token == "" {', "won, err := s.approvals.Cancel(r.Context(), s.store, token, approverID(principal))"):
                    faults.append(f"{p}: handleCancelGrant uses the kept token beyond Cancel: {line}")
        if re.search(r"\.GrantApproval\(", body):
            if fn != "DecideWith" or "if key, ok := GrantKeyOf(pre); ok && keys.KeepGrants {" not in body:
                faults.append(f"{p}: {fn} keeps a grant without asking GrantKeyOf and KeepGrants")
if calls == 0:
    nothing("nothing outside the store calls WaitingGrants")

# 3. No field to leave through.
seen = set()
for p, text in files.items():
    if p.parts[:2] != ("internal", "api"):
        continue
    for head, body in decls(text):
        fn = name(head)
        if fn in ("grantDTO", "cancelGrantResponseDTO", "decideResponseDTO", "approvalDTO") and head.startswith("type"):
            seen.add(fn)
            for tag in re.findall(r'json:"([^",]*)', body):
                if "token" in tag.lower() and tag != "approval_token_required":
                    faults.append(f"{p}: {fn} has a field {tag}")
if len(seen) != 4:
    nothing(f"only {sorted(seen)} of the four answers were found")

if faults:
    print("FAIL: the token of a kept grant can leave some other way than invariant 59 names:")
    for f in faults:
        print(f"  - {f}")
    sys.exit(1)
print(f"OK: one query reads the kept token, with no limit; {calls} caller(s) in {api} present it to Decide or claim it; "
      "four answers have no field for it; a grant is kept only behind GrantKeyOf and KeepGrants.")
PY

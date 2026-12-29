#!/usr/bin/env bash
# Checks that the gates in `scripts/` still FAIL on the faults they exist to
# catch, still PASS on what they must not catch, and REFUSE to report success
# when they measured nothing at all.
#
# WHY
#
# Every gate here parses text, and a text parser does not break loudly: it
# stops matching and reports success. The mutants that proved each one existed
# as prose, in commit messages and in the `*(gate: ...)*` markers in CLAUDE.md,
# which is a record of what was true once. Nothing ran them again.
#
# A gate that has quietly stopped catching anything looks exactly like a gate
# with nothing to catch, and stays that way until the fault it guards ships.
#
# WHY THE THIRD PROPERTY IS SEPARATE FROM THE FIRST
#
# `readme-numbers.sh` already refuses in three distinct ways when its subject is
# absent: no test functions at all, no badge to compare against, and a module
# that did not build. The first two sentences were true, were established by
# hand once in the session that wrote it, and nothing re-ran them.
#
# The third was added on 2026-08-31 because it was MISSING and cost something.
# `go test -list` enumerates only packages that compile; one that does not
# contributes zero test functions and writes to stderr, which the gate
# discarded. A broken test build made the count fall from 237 to 230, the gate
# read that as a stale badge, and following its own advice made it report
# success on a tree where a whole package did not compile.
#
# `decision-path-purity.sh` is the one with the sharper edge. It reads `go
# list` output and matches each import against two lists. A list that stops
# being consulted, or a `go list` that returns nothing, produces exactly the
# same output as a clean tree: silence, then OK. The decision path is where
# this repository answers allow or deny, so a purity check that has quietly
# stopped looking is worse here than almost anywhere else in the estate.
#
# HOW IT MUTATES WITHOUT LEAVING A MESS
#
# It edits tracked files in place, so it refuses to start unless the tree is
# clean, restores with `git checkout` after every case, restores again from a
# trap on any exit path including a kill, and asserts the tree is clean before
# reporting success.
#
#
# A GATE THAT IS ALREADY FAILING CANNOT BE JUDGED
#
# No case proves anything if the gate was already failing before the mutation.
# So every case runs the gate on the UNMUTATED tree first and reports
# UNJUDGEABLE. Found on 2026-08-09 in it-rat, where one gate was legitimately
# red and a case against it would have been indistinguishable from a working
# one.
#
# It covered only the fail-cases at first, which left the mirror of the same
# bug: on a red gate a pass-case reports OVEREAGER, "the gate failed on
# something it must not catch", and sends the reader to look at a harmless
# mutation. The verdict was being given without the predicate it depends on.
#
# A MUTATION THAT DID NOT APPLY PROVES NOTHING
#
# Every edit asserts it changed the file. A case whose edit applied nothing is
# a failure here, not a pass. That is not hypothetical: five such mutations
# were caught across idryx and tokenfuse on 2026-08-09, and three of the five
# had been verified BY HAND against the same gate minutes earlier. The hand
# version and the harness version differ only in how many layers of quoting sit
# between the text and python, which is exactly the difference nobody sees.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

if [ -n "$(git status --porcelain)" ]; then
	printf 'this script mutates tracked files, so it needs a clean tree.\n'
	printf 'commit or stash first; it restores with `git checkout` and cannot\n'
	printf 'tell your edits from its own.\n'
	exit 1
fi

# Untracked files too: a mutation may RENAME a tracked file, and `git checkout`
# restores the original while leaving the new name behind. And the INDEX, since
# a gate may read `git ls-files` rather than the disk, so a mutation has to move
# the file in both. Safe because this
# script refuses to start unless the tree is clean, so anything untracked
# during a run was created by the run. `-x` is deliberately absent: ignored
# build output is not ours to delete.
restore() {
	git reset -q --hard HEAD 2>/dev/null
	git clean -fdq 2>/dev/null
}
baseline_dir="$(mktemp -d)"

# One trap for both, because a second `trap ... EXIT` REPLACES the first
# rather than adding to it. Writing them separately disarmed `restore` on
# every interrupt path, which would leave a mutated tree behind on Ctrl-C.
cleanup() {
	restore
	rm -rf "$baseline_dir"
}
trap cleanup EXIT INT TERM


failures=0
cases=0

# run_case <name> <expect: fail|pass> <gate> <python edit> [required output]
#
# The needle separates "it failed" from "it failed for the reason this case is
# about". Without it, a case expecting failure is satisfied by any failure,
# including one this harness caused itself.
run_case() {
	local name="$1" expect="$2" gate="$3" edit="$4" needle="${5:-}"
	cases=$((cases + 1))

	# The baseline applies to EVERY case, not only the ones expecting a failure.
	# It was `fail`-only until 2026-08-09, which left the mirror of the bug it was
	# written for: on a gate that is already red, a `pass` case reports OVEREAGER,
	# "the gate failed on something it must not catch", and sends the reader to
	# look at a harmless mutation while the gate was failing without it. Neither
	# verdict means anything on a red gate, so neither is given.
	skip_baseline=0
	if [ "$expect" = fail_env ]; then
		# `fail` with the baseline skipped, for cases whose fault IS the command
		# rather than a mutation: red before and after is the point there.
		expect=fail
		skip_baseline=1
	fi

	if [ "$skip_baseline" = 0 ]; then
		local key base_out
		key="$baseline_dir/$(printf '%s' "$gate" | cksum | tr -d ' ')"
		if [ ! -f "$key" ]; then
			if eval "$gate" >/dev/null 2>&1; then printf 'green' >"$key"; else printf 'red' >"$key"; fi
		fi
		base_out="$(cat "$key")"
		if [ "$base_out" = red ]; then
			printf 'UNJUDGEABLE  %s\n             the gate is already failing on a clean tree, so neither a\n             failure nor a pass after the mutation would prove anything\n' "$name"
			failures=$((failures + 1))
			return
		fi
	fi

	if ! python3 -c "$edit"; then
		printf 'BROKEN  %s\n        its mutation did not apply, so this case proved nothing\n' "$name"
		failures=$((failures + 1))
		restore
		return
	fi

	local out rc
	out=$(eval "$gate" 2>&1)
	rc=$?
	restore

	# Exit code first, then wording. Checking the needle before the expectation
	# turns "it did not fail at all" into "it failed for the wrong reason",
	# which sends the reader to look at prose when the gate is toothless.
	# A here-string and not a pipe: under pipefail, grep -q closing the pipe at its
	# first match can make the writer die of SIGPIPE, and a needle that was found
	# then reads as missing (seen on a loaded machine, 2026-11-04).
	if [ "$expect" = fail ] && [ "$rc" -ne 0 ] && [ -n "$needle" ] &&
		! grep -qF -- "$needle" <<<"$out"; then
		printf 'WRONG REASON  %s\n              it failed, but not saying: %s\n' "$name" "$needle"
		failures=$((failures + 1))
		return
	fi
	if [ "$expect" = fail ] && [ "$rc" -eq 0 ]; then
		printf 'TOOTHLESS  %s\n           the gate passed on a fault it exists to catch\n' "$name"
		failures=$((failures + 1))
	elif [ "$expect" = pass ] && [ "$rc" -ne 0 ]; then
		printf 'OVEREAGER  %s\n           the gate failed on something it must not catch\n' "$name"
		failures=$((failures + 1))
		printf '%s\n' "$out" | head -4 | sed 's/^/           /'
	else
		printf 'ok  %-58s (%s)\n' "$name" "$expect"
	fi
}

py() { printf 'def edit(p, a, b):\n    s = open(p).read()\n    assert a in s, "pattern not found in " + p\n    open(p, "w").write(s.replace(a, b, 1))\n%s\n' "$1"; }

echo "=== faults each gate must catch ==="

# A clock on the decision path is the canonical impurity: the same input stops
# producing the same verdict, and a verdict that cannot be reproduced is not
# evidence.
run_case "decision-path-purity: the PDP reads the clock" fail \
	'./scripts/decision-path-purity.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "import (", "import (\n\t_ \"time\"")')" \
	"imports 'time' directly"

run_case "decision-path-purity: the PDP reaches the network" fail \
	'./scripts/decision-path-purity.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "import (", "import (\n\t_ \"net/http\"")')" \
	"imports 'net/http' directly"

run_case "decision-path-purity: the PDP takes randomness" fail \
	'./scripts/decision-path-purity.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "import (", "import (\n\t_ \"crypto/rand\"")')" \
	"imports 'crypto/rand' directly"

# A decision's replay that could reach code making an outbound call could not
# reproduce a recorded decision with the outside world unreachable, which is
# what the recorded signals are for. internal/otel is a real package of this
# module that posts over HTTP.
run_case "decision-path-purity: replay reaches a package that makes outbound calls" fail \
	'./scripts/decision-path-purity.sh' \
	"$(py 'edit("internal/replay/replay.go", "import (", "import (\n\t_ \"github.com/TAIPANBOX/wardryx/internal/otel\"")')" \
	"which imports 'net/http'"

run_case "no-raw-error-in-response: a driver error written into a body" fail \
	'./scripts/no-raw-error-in-response.sh' \
	"$(py 'edit("internal/api/api.go", "writeInternalError(w, \"listing policies\", err)", "writeError(w, http.StatusInternalServerError, err.Error())")')" \
	"err.Error()"

# The second shape of the same leak, added 2026-09-06: the error text folded
# into an fmt.Sprintf %v verb instead of a bare err.Error() call. The first
# version of this gate only grepped for the literal ".Error()" text and
# walked straight past this one.
run_case "no-raw-error-in-response: a driver error folded into an fmt.Sprintf %v verb" fail \
	'./scripts/no-raw-error-in-response.sh' \
	"$(py 'edit("internal/api/api.go", "writeInternalError(w, \"listing policies\", err)", "writeError(w, http.StatusInternalServerError, fmt.Sprintf(\"failed to list policies: %v\", err))")')" \
	"failed to list policies"

# The negative control for the same check: a Sprintf %d verb over a plain
# count has nothing to do with an error and must not trip it. Without this,
# a gate that fires on any Sprintf near StatusInternalServerError would be
# indistinguishable from one that fires only on a leaked error.
run_case "no-raw-error-in-response: a Sprintf verb over a count, not an error" pass \
	'./scripts/no-raw-error-in-response.sh' \
	"$(py 'edit("internal/api/api.go", "writeInternalError(w, \"listing policies\", err)", "n := len(all)\n\t\twriteError(w, http.StatusInternalServerError, fmt.Sprintf(\"failed after %d attempts\", n))")')"

run_case "store-hands-out-copies: a read method that stops copying" fail \
	'./scripts/store-hands-out-copies.sh' \
	"$(py 'edit("internal/store/memory.go", "\treturn copyOut(a)", "\treturn a, nil")')" \
	"does not copy"

# The one the gate exists for: not a method that stopped copying, but a NEW
# one that never did. Nothing about it produces a symptom, and no test would
# be missing, because nobody wrote one.
run_case "store-hands-out-copies: a new read method that never copied" fail \
	'./scripts/store-hands-out-copies.sh' \
	"$(py 'p = "internal/store/memory.go"
s = open(p).read()
open(p, "w").write(s + """
func (m *Memory) GetSomethingNew(id string) (Approval, error) {
\tm.mu.Lock()
\tdefer m.mu.Unlock()
\treturn m.byID[id], nil
}
""")')" \
	"does not copy"

run_case "readme-numbers: a stale test badge" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"badge/tests-(\d+)-", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "badge/tests-%d-" % (int(m.group(1))+7), 1))')" \
	"badge"

echo
echo "=== and what they must NOT catch ==="

# A new read method that DOES copy must pass. The first version of this gate
# matched the shape of a return statement and fired on the two copy helpers,
# which are exactly right. A gate that is wrong about correct code is a gate
# somebody deletes.
run_case "store-hands-out-copies: a new read method that copies properly" pass \
	'./scripts/store-hands-out-copies.sh' \
	"$(py 'p = "internal/store/memory.go"
s = open(p).read()
open(p, "w").write(s + """
func (m *Memory) GetSomethingNew(id string) (Approval, error) {
\tm.mu.Lock()
\tdefer m.mu.Unlock()
\treturn copyOut(m.byID[id])
}
""")')"


# The decision path may still use the standard library for pure work. A gate
# that flagged this would be flagging the code it exists to protect.
# Logging an error is not returning one. The check is about what leaves the
# process in a RESPONSE, and a gate that also refused the log line would push
# people to stop logging, which is the opposite of what the fix did.
run_case "no-raw-error-in-response: an error logged and not returned" pass \
	'./scripts/no-raw-error-in-response.sh' \
	"$(py 'edit("internal/api/api.go", "func writeError(w http.ResponseWriter", "func loggedNotReturned(err error) { log.Printf(\"x: %v\", err.Error()) }\n\nfunc writeError(w http.ResponseWriter")')"

# Another internal package is not an outbound call. A gate that flagged any
# internal import would be flagging the structure it exists to protect.
run_case "decision-path-purity: replay imports another internal package" pass \
	'./scripts/decision-path-purity.sh' \
	"$(py 'edit("internal/replay/replay.go", "import (", "import (\n\t_ \"github.com/TAIPANBOX/wardryx/internal/store\"")')"

run_case "decision-path-purity: a pure stdlib import on the decision path" pass \
	'./scripts/decision-path-purity.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "import (", "import (\n\t_ \"sort\"")')"

echo
echo "=== and the one this estate learned the hard way ==="
echo "    a gate whose subject is gone must SAY so, not report OK on nothing"

run_case "decide-order: a rule is added to the code and not to the comment" fail \
	'./scripts/decide-order-is-documented.sh' \
	"$(py 'edit("internal/pdp/pdp.go",
        "\tif pol, ok := unattestedDenied(",
        "\tif pol, ok := brandNewRule(matched); ok {\n\t\t_ = pol\n\t}\n\tif pol, ok := unattestedDenied(")')" \
	"no policy-field name for it"

run_case "decide-order: the comment loses a rule and renumbers over it" fail \
	'./scripts/decide-order-is-documented.sh' \
	"$(py 'import re
s = open("internal/pdp/pdp.go").read()
before = s
s = re.sub(r"//  5\. a matched policy.s require_root_principal, with a chain whose root is\n//     not one it names, denies;\n", "", s, count=1)
assert s != before, "the require_root_principal item is not where this expects it"
open("internal/pdp/pdp.go", "w").write(s)')" \
	"and the comment"

run_case "decide-order: the doc comment is gone" fail \
	'./scripts/decide-order-is-documented.sh' \
	"$(py 'edit("internal/pdp/pdp.go",
        "// Decide evaluates req against",
        "// Decide handles the request")')" \
	"measured nothing"

run_case "decision-path-purity: a package of the decision's closure is gone" fail \
	'./scripts/decision-path-purity.sh' \
	"$(py 'import shutil; shutil.rmtree("internal/archive")')" \
	"measured nothing"

run_case "no-raw-error-in-response: no internal/api left to read" fail \
	'./scripts/no-raw-error-in-response.sh' \
	"$(py 'import shutil; shutil.rmtree("internal/api")')" \
	"measured nothing"

run_case "store-hands-out-copies: no memory store left to read" fail \
	'./scripts/store-hands-out-copies.sh' \
	"$(py 'import os; os.remove("internal/store/memory.go")')" \
	"measured nothing"

# The gate discarded stderr and the exit status of `go test -list`, so a
# package that would not compile simply stopped contributing tests. This case
# plants exactly that. The needle matters more than usual here: before the fix
# the gate DID fail on this mutation, with "the badge says N and counts fewer",
# which is a wrong diagnosis that sends the reader to edit the README.
run_case "readme-numbers: a test package that does not compile" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'open("internal/policy/policy_test.go","a").write("\nfunc init() { thisSymbolDoesNotExist() }\n")')" \
	"did not build"

run_case "readme-numbers: no badge left to compare against" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"badge/tests-\d+-", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "badge/nothing-", 1))')" \
	"nothing to compare against"

# The two directions of the scenario/test binding, and the empty measurement.
# A scenario that names no test is prose; a binding naming a test that is gone
# reads as coverage. Both are silent, which is why both have a case here.
run_case "scenarios-bind-to-tests: a scenario that names no test" fail \
	'./scripts/scenarios-bind-to-tests.sh' \
	"$(py 'import re
s = open("features/policy-replay.feature").read()
m = re.search(r"\n    # -> [^\n]+\n", s)
assert m, "no binding comment in the feature file"
open("features/policy-replay.feature","w").write(s.replace(m.group(0), "\n", 1))')" \
	"names no test"

run_case "scenarios-bind-to-tests: a binding pointing at a test that is gone" fail \
	'./scripts/scenarios-bind-to-tests.sh' \
	"$(py 'edit("features/policy-replay.feature",
    "internal/api:TestARecordedDenialReplaysToTheSameVerdict",
    "internal/api:TestThisTestWasRenamedAwayLongAgo")')" \
	"does not exist"

run_case "scenarios-bind-to-tests: no scenarios left to bind" fail \
	'./scripts/scenarios-bind-to-tests.sh' \
	"$(py 'import shutil; shutil.rmtree("features")')" \
	"measured nothing"

echo
echo "=== compat-surface: the 1.0 promise is present in the code and rendered ==="

# A frozen route renamed in the router. The one place `http.routes` says it
# lives; a route the code stops serving is the plainest way a promise breaks.
run_case "compat-surface: a frozen route gone from the router" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("internal/api/api.go", "\"GET /v1/status\"", "\"GET /v1/state\"")')" \
	"'GET /v1/status' is promised"

# A wire field renamed in its struct tag. This repository keeps its wire
# fields in Go struct tags, many with `,omitempty`, which is why the gate
# accepts a comma where the closing quote would be. `cacheable` is the one
# response field that appears exactly once in api.go, as a tag, so renaming it
# there is the whole of the drift; a field named in more than one literal
# (`approval_id` is also a JSON key in an event's data) would need every
# occurrence renamed before the gate could see it leave, which is the same
# property trailryx's harness notes about a binary name.
run_case "compat-surface: a frozen wire field renamed in its struct tag" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("internal/api/api.go", "json:\"cacheable\"", "json:\"reusable\"")')" \
	"'cacheable' is promised"

# An environment name the config reader stops reading.
run_case "compat-surface: an env name gone from the config reader" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("internal/config/config.go", "\"WARDRYX_POLICY_ARCHIVE\"", "\"WARDRYX_ARCHIVE\"")')" \
	"'WARDRYX_POLICY_ARCHIVE' is promised"

# The human form edited by hand rather than rendered.
run_case "compat-surface: COMPATIBILITY.md edited by hand" fail \
	'./scripts/compat-surface.sh' \
	"$(py 'edit("COMPATIBILITY.md", "# Compatibility", "# Compatibility (hand-edited)")')" \
	"is not the rendering of"

# An additive name is documentation and is never checked against the code.
run_case "compat-surface: an additive name added" pass \
	'./scripts/compat-surface.sh' \
	"$(cat <<'PY'
import json
import subprocess

p = "compat/1.0.json"
m = json.load(open(p))
m["additive"].append("a teeth-test additive name, never checked against the code")
json.dump(m, open(p, "w"), indent=2)
open(p, "a").write("\n")
r = subprocess.run(["./scripts/compat-surface.sh", "--write"], capture_output=True, text=True)
assert r.returncode == 0, "regenerating after the additive edit failed:\n" + r.stdout + r.stderr
PY
)"

# The manifest itself gone: measured nothing, never a pass on an absent promise.
run_case "compat-surface: the manifest is gone" fail \
	'./scripts/compat-surface.sh' \
	"$(cat <<'PY'
import os
os.remove("compat/1.0.json")
PY
)" \
	"measured nothing"

echo "=== agent-is-bound-to-its-key: the agent, the org and the approver come from the key ==="

# The fault the gate exists for (F-001): a handler that reads the agent from
# the body and never asks whether the key may speak for it. It still answers
# 200 with a correct-looking decision, which is why no test would notice a
# handler added later without the check.
run_case "agent-is-bound-to-its-key: decide stops checking the key may speak for the agent" fail \
	'./scripts/agent-is-bound-to-its-key.sh' \
	"$(py 'edit("internal/api/api.go", "if !s.allow.speaksFor(principal, dto.AgentID) {\n\t\ts.refuseAgent(w, principal, \"/v1/decide\"", "if false {\n\t\ts.refuseAgent(w, principal, \"/v1/decide\"")')" \
	"handleDecide reads dto.AgentID and never checks"

# The same check on the second handler, so the gate reads every handler and
# not only the first it meets.
run_case "agent-is-bound-to-its-key: filter-tools stops checking" fail \
	'./scripts/agent-is-bound-to-its-key.sh' \
	"$(py 'edit("internal/api/api.go", "if !s.allow.speaksFor(principal, dto.AgentID) {\n\t\ts.refuseAgent(w, principal, \"/v1/filter-tools\"", "if false {\n\t\ts.refuseAgent(w, principal, \"/v1/filter-tools\"")')" \
	"handleFilterTools reads dto.AgentID and never checks"

# F-012's policy half: the org taken from anywhere but the key.
run_case "agent-is-bound-to-its-key: a filter request without the key's org" fail \
	'./scripts/agent-is-bound-to-its-key.sh' \
	"$(py 'edit("internal/api/api.go", "\t\tOrg:       principal.Org,\n\t\tRunID:     dto.RunID,", "\t\tRunID:     dto.RunID,")')" \
	"does not set Org: principal.Org"

# F-012's approval half: the free text recorded as who decided.
run_case "agent-is-bound-to-its-key: the request's text recorded as the approver" fail \
	'./scripts/agent-is-bound-to-its-key.sh' \
	"$(py 'edit("internal/api/api.go", "dto.Decision, approver, dto.DecidedBy,", "dto.Decision, dto.DecidedBy, dto.DecidedBy,")')" \
	"does not record the approver"

# A comment that names dto.AgentID is not code that reads it, and a gate
# that flagged it would flag the explanation of the check it holds.
run_case "agent-is-bound-to-its-key: a comment naming dto.AgentID" pass \
	'./scripts/agent-is-bound-to-its-key.sh' \
	"$(py 'edit("internal/api/api.go", "func (s *Server) handleListApprovals(", "// handleListApprovals never reads dto.AgentID.\nfunc (s *Server) handleListApprovals(")')"

run_case "agent-is-bound-to-its-key: no handler left that reads an agent" fail \
	'./scripts/agent-is-bound-to-its-key.sh' \
	"$(py 'import shutil; shutil.rmtree("internal/api")')" \
	"measured nothing"

echo "=== decision-record-is-checked: an allow or a hold is refused when its record cannot be written ==="

# The fault the gate exists for (F-011): the allow's record written and its
# result thrown away, so the allow goes out whatever the write did. It still
# answers 200 with the right decision, which is why no test on a healthy record
# would notice the drop.
run_case "decision-record-is-checked: an allow written and its result ignored" fail \
	'./scripts/decision-record-is-checked.sh' \
	"$(py 'edit("internal/api/api.go", "if !s.recordDecision(evPolicyAllow", "s.recordDecision(evPolicyAllow")')" \
	"its result is not checked"

# The same fault on the allow's refusal: the check is there, the answer is not
# refused when it fails.
run_case "decision-record-is-checked: an allow that is not refused when its write fails" fail \
	'./scripts/decision-record-is-checked.sh' \
	"$(py 'edit("internal/api/api.go", "writeRecordUnavailable(w)", "_ = w")')" \
	"is not refused when the write fails"

# The hold's refusal, the second of the two answers the gate reads.
run_case "decision-record-is-checked: a hold that is not refused when its write fails" fail \
	'./scripts/decision-record-is-checked.sh' \
	"$(py 'edit("internal/api/api.go", "\t\t\theldInput) {\n\t\t\twriteRecordUnavailable(w)", "\t\t\theldInput) {\n\t\t\t_ = w")')" \
	"is not refused when the write fails"

# An allow written through emit, the fail-open path, skips the check entirely.
run_case "decision-record-is-checked: an allow written through emit" fail \
	'./scripts/decision-record-is-checked.sh' \
	"$(py 'edit("internal/api/api.go", "\tcase pdp.Deny:\n\t\ts.emit(evPolicyDeny,", "\tcase pdp.Deny:\n\t\ts.emit(evPolicyAllow, event.SeverityInfo, req.AgentID, req.RunID, req.OnBehalfOf, nil)\n\t\ts.emit(evPolicyDeny,")')" \
	"bypasses the check"

# A comment that names the call is not code, and a gate that flagged it would
# flag the explanation of the check it holds.
run_case "decision-record-is-checked: a comment naming the record call" pass \
	'./scripts/decision-record-is-checked.sh' \
	"$(py 'edit("internal/api/api.go", "\tswitch resp.Decision {\n\tcase pdp.Allow:", "\t// s.recordDecision(evPolicyAllow, ...) is the call this gate reads; a comment is not code.\n\tswitch resp.Decision {\n\tcase pdp.Allow:")')"

run_case "decision-record-is-checked: the handler renamed away" fail \
	'./scripts/decision-record-is-checked.sh' \
	"$(py 'edit("internal/api/api.go", "func (s *Server) handleDecide(", "func (s *Server) handleDecideRenamed(")')" \
	"measured nothing"

# Invariant 41: the v3 verifier never reads a key from the token, never calls the
# HMAC, pins ES256, and the decision path never imports the Keyryx client.
run_case "approval-verifier-trusts-its-keys: a header that brings its own key" fail \
	'./scripts/approval-verifier-trusts-its-keys.sh' \
	"$(py 'edit("internal/approval/v3.go", "const (\n\tjwsAlg", "var _ = \"jwk\"\n\nconst (\n\tjwsAlg")')" \
	"reads a key or a key location"

run_case "approval-verifier-trusts-its-keys: the HMAC checks a v3 token" fail \
	'./scripts/approval-verifier-trusts-its-keys.sh' \
	"$(py 'edit("internal/approval/v3.go", "const (\n\tjwsAlg", "var _ = hmac.Equal\n\nconst (\n\tjwsAlg")')" \
	"calls the HMAC"

run_case "approval-verifier-trusts-its-keys: the algorithm pin removed" fail \
	'./scripts/approval-verifier-trusts-its-keys.sh' \
	"$(py 'edit("internal/approval/v3.go", "jwsAlg         = \"ES256\"", "jwsAlg         = \"ES512\"")')" \
	"does not pin ES256"

run_case "approval-verifier-trusts-its-keys: the decision path imports the client" fail \
	'./scripts/approval-verifier-trusts-its-keys.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "import (", "import (\n\t_ \"github.com/TAIPANBOX/wardryx/internal/keyryx\"")')" \
	"imports the Keyryx client"

# A comment that names the header member is prose, not a key read.
run_case "approval-verifier-trusts-its-keys: a comment naming a jwk header" pass \
	'./scripts/approval-verifier-trusts-its-keys.sh' \
	"$(py 'edit("internal/approval/v3.go", "// Nothing in this file touches the HMAC secret.", "// Nothing in this file touches the HMAC secret. A jwk header member is never read.")')"

# Invariant 56: one door to the redemption record. The fault is the line the
# decision route had before it.
run_case "redemption-has-one-door: the route claims by a key of its own" fail \
	'./scripts/redemption-has-one-door.sh' \
	"$(py 'edit("internal/api/api.go", "s.approvals.Redeem(r.Context(), s.store, dto.ApprovalToken)", "s.store.TryRedeem(r.Context(), approval.RedemptionKey(dto.ApprovalToken))")')" \
	"calls TryRedeem"

run_case "redemption-has-one-door: a second caller beside the door" fail \
	'./scripts/redemption-has-one-door.sh' \
	"$(py 'edit("internal/api/api.go", "s.approvals.Redeem(r.Context(), s.store, dto.ApprovalToken)", "s.approvals.Redeem(r.Context(), s.store, dto.ApprovalToken)\n\t\t_, _ = s.store.TryRedeem(r.Context(), dto.ApprovalToken)")')" \
	"calls TryRedeem"

run_case "redemption-has-one-door: a comment naming TryRedeem" pass \
	'./scripts/redemption-has-one-door.sh' \
	"$(py 'edit("internal/api/api.go", "package api\n", "package api\n\n// s.store.TryRedeem is not called here.\n")')"

run_case "redemption-has-one-door: the door claims nothing" fail \
	'./scripts/redemption-has-one-door.sh' \
	"$(py 'edit("internal/approval/redeem.go", "return st.TryRedeem(ctx, RedemptionKey(token))", "return st.claim(ctx, RedemptionKey(token))"); edit("internal/approval/redeem.go", "claimed, err := st.TryRedeem(ctx, key)", "claimed, err := st.claim(ctx, key)")')" \
	"measured nothing"

# Invariant 42, finding F-023: the key store is keyed by digest, and the bearer
# is looked up by its digest. The fault is the lookup by the presented value,
# the shape the store had before the change.
run_case "no-raw-secret-lookup: the store indexed by the presented bearer" fail \
	'./scripts/no-raw-secret-lookup.sh' \
	"$(py 'edit("internal/api/api.go", "for stored, principal := range s.keys {", "if _, ok := s.keys[token]; ok {\n\t\t_ = ok\n\t}\n\tfor stored, principal := range s.keys {")')" \
	"indexes a map by the presented bearer"

# Invariant 42 as #121 left it: the presented digest is compared with every
# configured digest, so an index of the store by the digest is the same lookup
# under another name, and the gate refuses it too.
run_case "no-raw-secret-lookup: the store indexed by the presented digest" fail \
	'./scripts/no-raw-secret-lookup.sh' \
	"$(py 'edit("internal/api/api.go", "for stored, principal := range s.keys {", "if _, ok := s.keys[digest]; ok {\n\t\t_ = ok\n\t}\n\tfor stored, principal := range s.keys {")')" \
	"indexes the key store"

# A comment that names the old lookup is prose, not a lookup.
run_case "no-raw-secret-lookup: a comment naming the old lookup" pass \
	'./scripts/no-raw-secret-lookup.sh' \
	"$(py 'edit("internal/api/api.go", "\t// The presented bearer is digested, and the digest is compared with every", "\t// s.keys[token] was the old lookup, see invariant 42.\n\t// The presented bearer is digested, and the digest is compared with every")')"

# An index by the bearer's length is an index by a number, not by the bearer.
run_case "no-raw-secret-lookup: an index by the bearer length" pass \
	'./scripts/no-raw-secret-lookup.sh' \
	"$(py 'edit("internal/api/api.go", "digest := keyDigest(token)", "digest := keyDigest(token)\n\t_ = keyDigest(token)[len(token)%64]")')"

# No code reads the bearer from the header any more: the gate measured nothing,
# and must say so rather than report success.
run_case "no-raw-secret-lookup: no code reads the Authorization header" fail \
	'./scripts/no-raw-secret-lookup.sh' \
	"$(py 'edit("internal/api/api.go", "r.Header.Get(\"Authorization\")", "r.Header.Get(\"X-Authz\")")')" \
	"measured nothing"

# Invariant 44, G3.10. Each fault below keeps a healthy suite green and answers
# 200 with a correct-looking decision.
run_case "proof-record-is-shared: serve keeps the database from the verifier" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("cmd/wardryx/main.go", "\t\tproofRecord = pg\n", "")')" \
	"does not hand the database to the verifier"

run_case "proof-record-is-shared: the claim loses its ON CONFLICT" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/store/pgstore.go", "\n\t\t ON CONFLICT (proof_key) DO NOTHING`,\n\t\tkey, until)", "`,\n\t\tkey, until)")')" \
	"not an atomic INSERT"

run_case "proof-record-is-shared: the claim reads before it writes" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/store/pgstore.go", "\tres, err := p.db.ExecContext(ctx,\n\t\t`INSERT INTO agent_proof_replays", "\t_ = p.db.QueryRowContext(ctx, `SELECT 1 FROM agent_proof_replays`)\n\tres, err := p.db.ExecContext(ctx,\n\t\t`INSERT INTO agent_proof_replays")')" \
	"reads before it writes"

run_case "proof-record-is-shared: every claim reports success" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/store/pgstore.go", "return n == 1, nil\n}\n\n// PurgeProofs", "return true, nil\n}\n\n// PurgeProofs")')" \
	"from the row it inserted"

run_case "proof-record-is-shared: a failed record passes the proof" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/agenttoken/verifier.go", "return fmt.Errorf(\"%w: %w\", ErrProofRecord, err)", "return nil")')" \
	"a failed record passes the proof"

run_case "proof-record-is-shared: the process stands in for the shared record" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/agenttoken/verifier.go", "within its window\", ErrProof)\n\t\t}\n\t\treturn nil\n\t}\n\tv.proofMu.Lock()", "within its window\", ErrProof)\n\t\t}\n\t}\n\tv.proofMu.Lock()")')" \
	"falls through"

run_case "proof-record-is-shared: a held proof is accepted" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/agenttoken/verifier.go", "\t\tif !claimed {\n\t\t\treturn fmt.Errorf(\"%w: the proof'"'"'s jti was already used within its window\", ErrProof)\n\t\t}\n\t\treturn nil\n\t}\n\tv.proofMu.Lock()", "\t\t_ = claimed\n\t\treturn nil\n\t}\n\tv.proofMu.Lock()")')" \
	"already holds"

run_case "proof-record-is-shared: the record is not the last check" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/agenttoken/verifier.go", "\treturn v.recordProof(ctx, thumb, jti, int64(iat), now)\n", "\t_ = v.recordProof(ctx, thumb, jti, int64(iat), now)\n\treturn nil\n")')" \
	"does not end with the record"

run_case "proof-record-is-shared: the check has no store deadline" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/api/agent_token.go", "context.WithTimeout(context.WithoutCancel(ctx), s.storeTimeout)", "context.WithCancel(ctx)")')" \
	"store deadline"

run_case "proof-record-is-shared: the deadline is made and not handed on" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/api/agent_token.go", "s.agentTokens.CheckProof(proofCtx, proof", "s.agentTokens.CheckProof(ctx, proof")')" \
	"store deadline"

run_case "proof-record-is-shared: the claim ends with the caller" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/api/agent_token.go", "context.WithTimeout(context.WithoutCancel(ctx), s.storeTimeout)", "context.WithTimeout(ctx, s.storeTimeout)")')" \
	"store deadline"

run_case "proof-record-is-shared: the record is asked outside the caller's context" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/agenttoken/verifier.go", "v.cfg.ProofRecord.TryRecordProof(ctx, key,", "v.cfg.ProofRecord.TryRecordProof(context.Background(), key,")')" \
	"under the context it was given"

run_case "proof-record-is-shared: the API lets an unrecorded proof through" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/api/agent_token.go", "\t\t\ts.writeProofUnrecorded(w, err)\n\t\t\treturn \"\", false\n", "\t\t\treturn policy.IdentitySourceAgentToken, true\n")')" \
	"does not refuse on ErrProofRecord"

run_case "proof-record-is-shared: nothing purges the record" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("cmd/wardryx/agent_tokens.go", "go v.RunProofPurge(ctx, proofPurgeEvery, func(err error) {", "_ = (func(err error) {")')" \
	"nothing purges"

run_case "proof-record-is-shared: the start stops naming the limit" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("cmd/wardryx/main.go", "proofRecordWarning(cfg.AgentTokenIssuer, *dbDSN)", "\"\"")')" \
	"per process with no database"

run_case "proof-record-is-shared: CI stops running the binary on a database" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit(".github/workflows/ci.yml", " ./internal/agenttoken/ ./internal/manifest/", " ./internal/agenttoken/")')" \
	"does not carry ./internal/manifest/"

# A line in the workflow that is commented out runs nothing, whatever it names.
run_case "proof-record-is-shared: CI's real line is reduced under a full comment" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit(".github/workflows/ci.yml", "        run: go test -count=1 -p 1 -tags integration ./internal/store/ ./internal/agenttoken/ ./internal/manifest/", "        # run: go test -count=1 -p 1 -tags integration ./internal/store/ ./internal/agenttoken/ ./internal/manifest/\n        run: go test -count=1 -tags integration ./internal/store/")')" \
	"does not carry"

# A comment that spells the fail-open shape is prose, and so is one naming SELECT.
run_case "proof-record-is-shared: a comment naming the shapes it refuses" pass \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/agenttoken/verifier.go", "\t\t\treturn fmt.Errorf(\"%w: %w\", ErrProofRecord, err)", "\t\t\t// return nil here would pass a proof nobody checked.\n\t\t\treturn fmt.Errorf(\"%w: %w\", ErrProofRecord, err)"); edit("internal/store/pgstore.go", "\tres, err := p.db.ExecContext(ctx,\n\t\t`INSERT INTO agent_proof_replays", "\t// A SELECT first would race.\n\tres, err := p.db.ExecContext(ctx,\n\t\t`INSERT INTO agent_proof_replays")')"

run_case "proof-record-is-shared: the claim is gone" fail \
	'./scripts/proof-record-is-shared.sh' \
	"$(py 'edit("internal/store/pgstore.go", "func (p *Postgres) TryRecordProof(", "func (p *Postgres) ClaimProof(")')" \
	"measured nothing"

# The file that carries an agent's error budget (invariant 45). Every behaviour
# test runs with the file present and healthy, so each way the decision path
# could come to know of it, and each way the caller could come to remove its
# signal, is a fault only this gate sees.
run_case "slo-signal: the PDP imports the file reader" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "import (", "import (\n\t_ \"github.com/TAIPANBOX/wardryx/internal/sloburn\"")')" \
	"internal/pdp depends on internal/sloburn"

run_case "slo-signal: a replay stands on the file reader" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/replay/replay.go", "import (", "import (\n\t_ \"github.com/TAIPANBOX/wardryx/internal/sloburn\"")')" \
	"internal/replay depends on internal/sloburn"

run_case "slo-signal: the policy package names the setting" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/policy/policy.go", "import (", "const signalFile = \"WARDRYX_SIGNAL_EVENTS\"\n\nimport (")')" \
	"must not know of it"

run_case "slo-signal: the reader reaches the network" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/sloburn/sloburn.go", "import (", "import (\n\t_ \"net/http\"")')" \
	"reaches net/http"

run_case "slo-signal: the reader starts a process" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/sloburn/sloburn.go", "import (", "import (\n\t_ \"os/exec\"")')" \
	"reaches os/exec"

run_case "slo-signal: the reader reaches a database" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/sloburn/sloburn.go", "import (", "import (\n\t_ \"database/sql\"")')" \
	"reaches database/sql"

run_case "slo-signal: the reader opens its file for writing" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/sloburn/sloburn.go", "f, err := os.Open(r.path)", "f, err := os.OpenFile(r.path, os.O_RDWR, 0)")')" \
	"the reader may only read"

run_case "slo-signal: the decide handler no longer adds the standing signal" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/api/api.go", "signals, refusal = s.withStandingSignal(signals, dto.AgentID)", "signals, refusal = signals, \"\"")')" \
	"does not pass its signals through withStandingSignal"

run_case "slo-signal: a caller's own slo_burn is compared exactly" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/api/slo_burn.go", "strings.EqualFold(strings.TrimSpace(sg.Name), sloburn.SignalName)", "sg.Name == sloburn.SignalName")')" \
	"with EqualFold"

run_case "slo-signal: the reader keeps its file by size and time" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/sloburn/sloburn.go", "sum := sha256.Sum256(data)", "sum := [sha256.Size]byte{byte(len(data))}")')" \
	"digest of the bytes"

# Comments that name the shapes the gate refuses are prose, not code.
run_case "slo-signal: comments naming the shapes it refuses" pass \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "import (", "// sloburn and WARDRYX_SIGNAL_EVENTS are outside this package.\nimport ("); edit("internal/sloburn/sloburn.go", "import (", "// os.WriteFile and net/http are refused here.\nimport (")')"

run_case "slo-signal: the reader is gone" fail \
	'./scripts/slo-signal-stays-outside-the-decision.sh' \
	"$(py 'import os; os.remove("internal/sloburn/sloburn.go")')" \
	"measured nothing"

# Invariants 46 and 47: every behaviour test builds its own set with a floor in it,
# so none of these turns a suite red by itself.
run_case "no-grant: PUT stops refusing the floor" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/api/api.go", "if p.WhenNoGrant != \"\" {\n\t\twriteError(w, http.StatusBadRequest, noGrantIsFileOnly)\n\t\treturn\n\t}\n", "")')" \
	"does not refuse when_no_grant"

run_case "no-grant: PUT refuses the floor only after the store write" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/api/api.go", "if p.WhenNoGrant != \"\" {\n\t\twriteError(w, http.StatusBadRequest, noGrantIsFileOnly)\n\t\treturn\n\t}\n", ""); edit("internal/api/api.go", "\ts.outage.recovered()\n\ts.engine.SetPolicies(newSet)\n\ts.emit(evPolicyUpdated, event.SeverityHigh, systemAgentID, \"\", nil,\n\t\tmap[string]any{\"action\": \"put\"", "\tif p.WhenNoGrant != \"\" {\n\t\twriteError(w, http.StatusBadRequest, noGrantIsFileOnly)\n\t\treturn\n\t}\n\ts.outage.recovered()\n\ts.engine.SetPolicies(newSet)\n\ts.emit(evPolicyUpdated, event.SeverityHigh, systemAgentID, \"\", nil,\n\t\tmap[string]any{\"action\": \"put\"")')" \
	"only after the store write"

run_case "no-grant: the code sets a floor" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("cmd/wardryx/main.go", "\tbasePolicies := policies.Policies()\n", "\tbasePolicies := append(policies.Policies(), policy.Policy{Target: \"*\", WhenNoGrant: policy.WhenNoGrantHold})\n")')" \
	"sets a floor in code"

run_case "no-grant: a decision under the floor can be cached" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "len(p.RequireIdentitySource) > 0 ||\n\t\t\tp.WhenNoGrant != \"\" || len(p.GrantTool) > 0 {", "len(p.RequireIdentitySource) > 0 {")')" \
	"does not read WhenNoGrant"

run_case "no-grant: a model call reaches the floor" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/no_grant.go", "\tif req.ToolCall == nil {\n\t\treturn noGrant{}, false\n\t}\n", "")')" \
	"does not stop at a request with no tool call"

run_case "no-grant: rule 15 accepts a token that binds no call" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "if req.ApprovalToken != \"\" &&\n\t\t\te.approvals.VerifyBoundToCall(req.ApprovalToken", "if req.ApprovalToken != \"\" &&\n\t\t\te.approvals.VerifyForCall(req.ApprovalToken")')" \
	"does not verify with VerifyBoundToCall"

run_case "no-grant: rule 15 stops being an approval gate" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "\t\tresp.ApprovalTokenRequired = true\n\t\tresp.HoldKind = HoldKindNoGrant\n", "\t\tresp.HoldKind = HoldKindNoGrant\n")')" \
	"does not set ApprovalTokenRequired"

run_case "no-grant: rule 15 denies" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "\t\tresp.Decision = Hold\n\t\tresp.Reason = why + \"; human approval required\"\n\t\treturn resp\n\t}\n\n\tresp.Decision = Allow\n", "\t\tresp.Decision = Deny\n\t\tresp.Reason = why + \"; human approval required\"\n\t\treturn resp\n\t}\n\n\tresp.Decision = Allow\n")')" \
	"rule 15 can deny"

run_case "no-grant: the cost gate takes a token that binds no call" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "\t\t\tif floorHolds {\n\t\t\t\tverify = e.approvals.VerifyBoundToCall\n\t\t\t}\n", "")')" \
	"rule 13 does not read the floor"

run_case "no-grant: a signal hold takes a token that binds no call" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "held.callMustBeBound || floorHolds", "held.callMustBeBound")')" \
	"rule 14 does not read the floor"

# Invariant 53: the reference model of Decide. Each fault is planted in the
# decision code alone and the model must name it; one refactor must pass.
model_gate="go test ./internal/pdp -count=1 -run 'TestDecideAgreesWithItsModel|TestTheModelReadsEveryField'"
run_case "model: a dear call passes a missing signal" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "if verr == nil && !namesNoCall {", "if verr == nil && (!namesNoCall || true) {")')" \
	'the model says hold, Decide says allow'

run_case "model: a missing signal denies at the cost gate" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "\t\t\tif verr != nil {\n", "\t\t\tif verr != nil || namesNoCall {\n")')" \
	'the model says hold, Decide says deny'

run_case "model: only the first holding rule binds the token at the cost gate" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "verr == nil && bySignal.callMustBeBound &&", "verr == nil && bySignal.absent &&")')" \
	'the model says hold, Decide says allow'

run_case "model: only the last holding rule binds the token" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/signal.go", "mustBind = mustBind || h.absent", "mustBind = h.absent")')" \
	'the model says hold, Decide says allow'

run_case "model: a requested domain is trimmed into the list" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "if !contains(p.AllowDomains, d) {", "if !contains(p.AllowDomains, strings.TrimSpace(d)) {")')" \
	'the model says'

run_case "model: a token of another agent in other letters opens" fail \
	"$model_gate" \
	"$(py 'edit("internal/approval/keys.go", "c.AgentID != agentID ||", "!strings.EqualFold(c.AgentID, agentID) ||")')" \
	'the model says'

run_case "model: a cost at the limit is over it" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "p.DenyAboveUSD != nil && cost > *p.DenyAboveUSD", "p.DenyAboveUSD != nil && cost >= *p.DenyAboveUSD")')" \
	'the model says'

run_case "model: the loosest ceiling is reported" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "*p.DenyAboveUSD < *best.DenyAboveUSD", "*p.DenyAboveUSD > *best.DenyAboveUSD")')" \
	'the model says policy'

run_case "model: the step cap is off by one" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "steps >= p.MaxSteps", "steps > p.MaxSteps")')" \
	'the model says'

run_case "model: a chain at the cap is too deep" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "len(chain) > p.MaxChainDepth", "len(chain) >= p.MaxChainDepth")')" \
	'the model says'

run_case "model: no chain satisfies a required root" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "\t\tif len(chain) == 0 {\n\t\t\treturn p, true\n\t\t}\n", "\t\tif len(chain) == 0 {\n\t\t\tcontinue\n\t\t}\n")')" \
	'the model says'

run_case "model: an allow-list reads only the tool list" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "outsideAllowTool(matched, requestedTools(req))", "outsideAllowTool(matched, req.ToolNames)")')" \
	'the model says'

run_case "model: allowed domains fold case" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "if !contains(p.AllowDomains, d) {", "if !containsFold(p.AllowDomains, d) {")')" \
	'the model says'

run_case "model: a policy of another org decides" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "policies.MatchIn(req.AgentID, req.Org)", "policies.Match(req.AgentID)")')" \
	'a policy of another org, changed the answer'

run_case "model: a decision that read the steps is cacheable" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "if p.MaxSteps > 0 || p.RequireHumanAboveUSD != nil", "if p.RequireHumanAboveUSD != nil")')" \
	'cacheable: the model says false, Decide says true'

run_case "model: a signal under the threshold holds" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/signal.go", "s.Probability >= *r.MinProbability", "s.Probability >= *r.MinProbability-0.05")')" \
	'the model says'

run_case "model: an unlisted answer reads as absent" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/signal.go", "\t\tnamed = true\n", "\t\tnamed = named || containsFold(r.Values, s.Value)\n")')" \
	'the model says'

run_case "model: a grant with no trust domain lifts the floor" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/no_grant.go", "\t\tif !policy.PinsTrustDomain(p.Target) {\n\t\t\tcontinue\n\t\t}\n\t\tif containsFold(p.AllowTool", "\t\tif containsFold(p.AllowTool")')" \
	'the model says'

run_case "model: a request gains a field nobody taught the model" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "\tToolCall *ToolCall\n}", "\tToolCall *ToolCall\n\tUntaught bool\n}")')" \
	'teach the model'

run_case "model: a line break in the agent id escapes a rule on every agent" fail \
	"$model_gate" \
	"$(py 'edit("internal/policy/policy.go", "return compileGlobFlags(pattern, \"(?s)\")", "return compileGlobFlags(pattern, \"\")")')" \
	'the model says'

run_case "model: a grant reaches an agent id with a line break" fail \
	"$model_gate" \
	"$(py 'edit("internal/pdp/no_grant.go", "return !strings.Contains(agentID, \"\\n\")", "return true || agentID == \"\"")')" \
	'the model says'

run_case "model: a comparison written the other way round" pass \
	"$model_gate" \
	"$(py 'edit("internal/pdp/pdp.go", "\t\tif s == v {", "\t\tif v == s {")')"

run_case "no-grant: a frozen sentence is reworded" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("internal/pdp/pdp.go", "\"allowed: no policy targets agent %s\"", "\"allowed: nothing targets agent %s\"")')" \
	"frozen sentence"

# Comments that name the shapes it refuses are prose, not code.
run_case "no-grant: a comment naming a floor in code" pass \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'edit("cmd/wardryx/main.go", "\tbasePolicies := policies.Policies()\n", "\t// never WhenNoGrant: hold here, and never p.WhenNoGrant = anything.\n\tbasePolicies := policies.Policies()\n")')"

run_case "no-grant: the rule is gone" fail \
	'./scripts/no-grant-hold-is-file-only.sh' \
	"$(py 'import os; os.remove("internal/pdp/no_grant.go")')" \
	"measured nothing"

# Invariant 50: every test reads back what it wrote and finds it there, so a type
# the shared row does not carry, or a listed type at another band, turns no suite
# red by itself. 2.6.0 shipped two such types with every check green.
run_case "bus-types: an emit of a type SPEC 6.2 does not list" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "\tslog.Warn(logPendingCapReached,", "\ts.emit(\"approval_queue_full\", event.SeverityHigh, agentID, runID, nil, nil)\n\tslog.Warn(logPendingCapReached,")')" \
	"SPEC 6.2 does not list it there"

run_case "bus-types: a listed type at a severity the row does not give it" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "s.emit(evApprovalUnanswered, event.SeverityHigh,", "s.emit(evApprovalUnanswered, event.SeverityMedium,")')" \
	"SPEC 6.2 gives it high"

run_case "bus-types: a type computed at the call site" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "s.emit(evPolicyUpdated, event.SeverityHigh, systemAgentID", "s.emit(policyEventType(p), event.SeverityHigh, systemAgentID")')" \
	"cannot be read (policyEventType(p))"

run_case "bus-types: a severity chosen at the call site" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "s.emit(evApprovalUnanswered, event.SeverityHigh,", "s.emit(evApprovalUnanswered, severityFor(a),")')" \
	"never chosen at the call site"

run_case "bus-types: a listed type nothing writes any more" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "s.emit(evApprovalTimeout, event.SeverityHigh,", "s.note(evApprovalTimeout, event.SeverityHigh,")')" \
	"approval_timeout under wardryx and no emit site writes it"

run_case "bus-types: a second writer of the envelope" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "func (s *Server) emit(", "func (s *Server) sideWrite() {\n\t_ = s.records.Write(event.Event{Type: \"policy_loaded\"})\n}\n\nfunc (s *Server) emit(")')" \
	"outside writeRecord"

# A comment naming an old type, and a log line carrying its name, are not writers.
run_case "bus-types: a comment and a log line naming an unlisted type" pass \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "\tslog.Warn(logPendingCapReached,", "\t// 2.6.0: s.emit(evApprovalQueueFull, event.SeverityHigh, agentID, runID, nil, nil)\n\tslog.Debug(\"approval_queue_full\")\n\tslog.Warn(logPendingCapReached,")')"

run_case "bus-types: the copy of the row is gone" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'import os; os.remove("internal/api/testdata/spec-6.2-wardryx.json")')" \
	"measured nothing"

run_case "bus-types: the writer is gone" fail \
	'./scripts/bus-types-are-registered.sh' \
	"$(py 'edit("internal/api/api.go", "func (s *Server) writeRecord(", "func (s *Server) appendRecord(")')" \
	"measured nothing"

# Invariant 51: what a person is shown of a held call's arguments is built in one
# place, sealed there, never opened by wardryx, and reaches no record path.
run_case "preview-never-in-record: a second place builds a preview" fail \
	'./scripts/preview-never-in-record.sh' \
	"$(py 'edit("internal/api/api.go", "func valueOf(p *string) string {", "var _ = func() { _, _, _ = preview.Build(nil) }\n\nfunc valueOf(p *string) string {")')" \
	"preview.Build is called outside"

run_case "preview-never-in-record: wardryx opens a sealed preview" fail \
	'./scripts/preview-never-in-record.sh' \
	"$(py 'edit("internal/api/preview.go", "func previewOf(", "var _ = previewseal.Open\nvar _ = func() { _, _ = previewseal.Open(nil, previewseal.Binding{}, nil) }\n\nfunc previewOf(")')" \
	"production code opens a sealed preview"

run_case "preview-never-in-record: replay imports the preview package" fail \
	'./scripts/preview-never-in-record.sh' \
	"$(py 'edit("internal/replay/replay.go", "import (", "import (\n\t_ \"github.com/TAIPANBOX/wardryx/internal/preview\"")')" \
	"imports the preview packages"

run_case "preview-never-in-record: the sealed bytes named in a record path" fail \
	'./scripts/preview-never-in-record.sh' \
	"$(py 'edit("internal/api/api.go", "\t\t\theldInput[ContextKeyPreview] = plan.contextValue()", "\t\t\theldInput[ContextKeyPreview] = plan.contextValue()\n\t\t\theldInput[\"preview_bytes\"] = plan.sealed")')" \
	"the sealed preview is named outside"

run_case "preview-never-in-record: a comment that names the preview" pass \
	'./scripts/preview-never-in-record.sh' \
	"$(py 'edit("internal/api/api.go", "func valueOf(p *string) string {", "// The preview of a held call is built in preview.go and nowhere else.\nfunc valueOf(p *string) string {")')"

run_case "preview-never-in-record: the preview site is gone" fail \
	'./scripts/preview-never-in-record.sh' \
	"$(py 'import os; os.remove("internal/api/preview.go")')" \
	"measured nothing"

run_case "decision-path-purity: the preview reads the clock" fail \
	'./scripts/decision-path-purity.sh' \
	"$(py 'edit("internal/preview/preview.go", "import (", "import (\n\t_ \"time\"")')" \
	"imports 'time' directly"

# Invariant 52: a hold is closed by a person's decision, by the TTL or by its own
# agent, and an admin key closes nothing that is not a decision.
run_case "hold-closes: the decide route takes expired" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/api/api.go", "if dto.Decision != \"grant\" && dto.Decision != \"deny\" {", "if dto.Decision != \"grant\" && dto.Decision != \"deny\" && dto.Decision != \"expired\" {")')" \
	"no longer refuses every decision"

run_case "hold-closes: a second place closes a hold" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/api/api.go", "func valueOf(p *string) string {", "func (s *Server) closeQuietly(id string) { _, _ = s.store.DecideApproval(context.Background(), id, \"deny\", \"x\", \"\", time.Now()) }\n\nfunc valueOf(p *string) string {")')" \
	"none of the three ways a hold is closed"

# Invariant 59: the token of a kept grant.
run_case "grant-token: a status query selects the token" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/store/grants_postgres.go", "SELECT g.approval_id,\n", "SELECT g.approval_id, g.token,\n")')" \
	"selects the token of approval_grants"

run_case "grant-token: a query returns the whole row" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/store/grants_postgres.go", "WHERE approval_id = $1 AND state IS NULL`", "WHERE approval_id = $1 AND state IS NULL RETURNING *`")')" \
	"selects the token of approval_grants"

run_case "grant-token: the reader gets a limit" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/store/grants_postgres.go", "ORDER BY expires_at, approval_id`", "ORDER BY expires_at, approval_id LIMIT 4`")')" \
	"can hide the grant that fits"

run_case "grant-token: an answer gains a field for it" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/api/grants.go", "type grantDTO struct {", "type grantDTO struct {\n\tToken string `json:\"grant_token\"`")')" \
	"has a field grant_token"

run_case "grant-token: a second handler reads the mailbox" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/api/api.go", "func valueOf(p *string) string {", "func (s *Server) peek(k string) { _, _ = s.store.WaitingGrants(context.Background(), k) }\n\nfunc valueOf(p *string) string {")')" \
	"calls WaitingGrants; only"

run_case "grant-token: the token is logged" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/api/grants.go", "could not be settled: %v\", g.ApprovalID, err)", "could not be settled: %v\", g.Token, err)")')" \
	"in a way this gate does not know"

run_case "grant-token: a grant is kept without asking" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/approval/keys.go", "ok && keys.KeepGrants {", "ok || keys.KeepGrants {")')" \
	"without asking GrantKeyOf and KeepGrants"

run_case "grant-token: a comment that names WaitingGrants" pass \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'edit("internal/api/api.go", "func valueOf(p *string) string {", "// The mailbox is read with s.store.WaitingGrants( in one file.\nfunc valueOf(p *string) string {")')"

run_case "grant-token: the API file is gone" fail \
	'./scripts/grant-token-has-one-reader.sh' \
	"$(py 'import os; os.remove("internal/api/grants.go")')" \
	"measured nothing"

run_case "redemption: a handler claims for a cancellation by itself" fail \
	'./scripts/redemption-has-one-door.sh' \
	"$(py 'edit("internal/api/grants.go", "s.approvals.Cancel(r.Context(), s.store, token, approverID(principal))", "s.store.TryRedeemAs(r.Context(), approval.RedemptionKey(token), approverID(principal))")')" \
	"calls TryRedeem"

run_case "hold-closes: a second place grants and keeps" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/api/api.go", "func valueOf(p *string) string {", "func (s *Server) grantQuietly(id string) { _, _ = s.store.GrantApproval(context.Background(), id, \"x\", \"\", time.Now(), store.Grant{}) }\n\nfunc valueOf(p *string) string {")')" \
	"none of the three ways a hold is closed"

# The mutant script itself: a test that stopped noticing, a mutant whose text is gone.
run_case "grant-mutants: a test that stopped noticing" fail \
	'GRANT_MUTANTS=C09 ./scripts/grant-mutants.sh' \
	"$(py 'edit("internal/approval/circumstances_test.go", "\"d1\", \"d3\"}}, false}", "\"d1\", \"d2\"}}, true}")')" \
	"SURVIVED  C09"

run_case "grant-mutants: a mutant whose text is gone" fail \
	'GRANT_MUTANTS=M15 ./scripts/grant-mutants.sh' \
	"$(py 'edit("internal/approval/grant.go", "!ok || truncated {", "truncated || !ok {")')" \
	"BROKEN    M15"

run_case "grant-mutants: a mutant nobody wrote" fail_env \
	'GRANT_MUTANTS=M99 ./scripts/grant-mutants.sh' \
	"$(py 'pass')" \
	"measured nothing"

# Invariant 58: CLAUDE.md lists the invariants, docs/invariants/ holds their text.
# The planted citation is assembled, so this file never trips the gate it tests.
run_case "invariants-are-indexed: a text no line of CLAUDE.md names" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'edit("CLAUDE.md", [l for l in open("CLAUDE.md") if l.startswith("- 2 ")][0], "")')" \
	"2.md is not listed"

run_case "invariants-are-indexed: a line with no text behind it" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'l = [l for l in open("CLAUDE.md") if l.startswith("- 2 ")][0]
edit("CLAUDE.md", l, l + "- 999 A rule nobody wrote down.\n")')" \
	"999.md does not hold it"

run_case "invariants-are-indexed: one invariant listed twice" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'l = [l for l in open("CLAUDE.md") if l.startswith("- 2 ")][0]
edit("CLAUDE.md", l, l + l)')" \
	"lists invariant 2 twice"

run_case "invariants-are-indexed: the title in the list is not the one in the file" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'l = [l for l in open("CLAUDE.md") if l.startswith("- 2 ")][0]
edit("CLAUDE.md", l, l.replace("never performs", "does not perform"))')" \
	"the title of invariant 2 differs"

run_case "invariants-are-indexed: a text that opens with another number" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'edit("docs/invariants/2.md", "2. **", "3. **")')" \
	"2.md does not open with"

run_case "invariants-are-indexed: a citation of an invariant nobody wrote" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'open("README.md", "a").write("\nSee CLAUDE" + ".md invariant 999.\n")')" \
	"which does not exist"

run_case "invariants-are-indexed: CLAUDE.md over its ceiling" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'open("CLAUDE.md", "a").write("\n" + "a long rule " * 3400 + "\n")')" \
	"over its ceiling"

run_case "invariants-are-indexed: the list is gone, so nothing is measured" fail \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'edit("CLAUDE.md", "\n## Invariants\n", "\n## Rules\n")')" \
	"measured nothing"

run_case "invariants-are-indexed: a title reworded in both places" pass \
	'./scripts/invariants-are-indexed.sh' \
	"$(py 'l = [l for l in open("CLAUDE.md") if l.startswith("- 2 ")][0]
edit("CLAUDE.md", l, l.replace("never performs", "does not perform"))
edit("docs/invariants/2.md", "never performs", "does not perform")')"

run_case "hold-closes: the withdraw route lets an admin key in" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/api/hold_close.go", "\tif principal.isAdmin() {\n", "\tif false {\n")')" \
	"does not refuse an admin key"

run_case "hold-closes: the withdraw stops comparing the run" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/api/hold_close.go", " || existing.RunID != dto.RunID", "")')" \
	"compare the hold's run"

run_case "hold-closes: the Postgres expiry rewrites a decided hold" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/store/pgstore.go", "WHERE a.approval_id = due.approval_id AND a.decision IS NULL", "WHERE a.approval_id = due.approval_id")')" \
	"decision IS NULL both"

run_case "hold-closes: the memory expiry keeps the preview" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/store/memory.go", "\t\tm.byID[id] = a\n\t\tdelete(m.previews, id)\n\t\tc, err := copyOut(a)", "\t\tm.byID[id] = a\n\t\tc, err := copyOut(a)")')" \
	"does not delete the expired holds' previews"

run_case "hold-closes: a comment that names DecideApproval" pass \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'edit("internal/api/api.go", "func valueOf(p *string) string {", "// A hold is closed through s.store.DecideApproval( only in the three ways.\nfunc valueOf(p *string) string {")')"

run_case "hold-closes: the withdraw handler is gone" fail \
	'./scripts/hold-closes-three-ways.sh' \
	"$(py 'import os; os.remove("internal/api/hold_close.go")')" \
	"measured nothing"

echo
if [ -n "$(git status --porcelain)" ]; then
	printf 'FAIL: this script left the tree dirty, so it cannot be trusted about anything above\n'
	git status --porcelain | head -5
	exit 1
fi

# --- ./scripts/coverage-floor.sh -------------------------------------------
# The coverage floor reads a report the toolchain wrote, so its cases plant
# reports in a scratch directory instead of mutating a tracked file: one per
# format the gate reads (go, rust, python, js), each below the floor (must
# fail), above it (must pass), and with nothing in it (must say MEASURED
# NOTHING). Then the ratchet: a floor that went down must fail, one that rose
# must pass, and no floor file at all is MEASURED NOTHING.
cov_dir="$(mktemp -d)"
cov_failures=0
cov_case() { # name, expect (fail|pass|nothing), command...
	local name="$1" expect="$2" out rc ok=0 said=0
	shift 2
	cases=$((cases + 1))
	if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
	if grep -q 'MEASURED NOTHING' <<<"$out"; then said=1; fi
	case "$expect" in
	fail) if [ "$rc" -ne 0 ] && [ "$said" -eq 0 ]; then ok=1; fi ;;
	pass) if [ "$rc" -eq 0 ]; then ok=1; fi ;;
	nothing) if [ "$rc" -ne 0 ] && [ "$said" -eq 1 ]; then ok=1; fi ;;
	esac
	if [ "$ok" -eq 1 ]; then
		printf 'ok    coverage-floor: %s\n' "$name"
	else
		printf 'FAIL  coverage-floor: %s (expected %s, exit %s)\n' "$name" "$expect" "$rc"
		printf '%s\n' "$out" | sed 's/^/      /'
		cov_failures=$((cov_failures + 1))
	fi
}
printf '50\n' >"$cov_dir/floor"
printf 'a.go:1:\tF\t40.0%%\ntotal:\t(statements)\t40.0%%\n' >"$cov_dir/go-low"
printf 'a.go:1:\tF\t60.0%%\ntotal:\t(statements)\t60.0%%\n' >"$cov_dir/go-high"
printf 'total:\t(statements)\t0.0%%\n' >"$cov_dir/go-empty"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":4,"percent":40.0}}}]}' >"$cov_dir/rust-low"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":6,"percent":60.0}}}]}' >"$cov_dir/rust-high"
printf '{"data":[{"totals":{"lines":{"count":0,"covered":0,"percent":0}}}]}' >"$cov_dir/rust-empty"
printf '{"totals":{"num_statements":10,"percent_covered":40.0}}' >"$cov_dir/py-low"
printf '{"totals":{"num_statements":10,"percent_covered":60.0}}' >"$cov_dir/py-high"
printf '{"totals":{"num_statements":0,"percent_covered":100.0}}' >"$cov_dir/py-empty"
printf '{"total":{"lines":{"total":10,"covered":4,"pct":40}}}' >"$cov_dir/js-low"
printf '{"total":{"lines":{"total":10,"covered":6,"pct":60}}}' >"$cov_dir/js-high"
printf '{"total":{"lines":{"total":0,"covered":0,"pct":100}}}' >"$cov_dir/js-empty"
for f in go rust py js; do
	cov_case "$f below the floor" fail ./scripts/coverage-floor.sh check "$cov_dir/$f-low" "$cov_dir/floor"
	cov_case "$f above the floor" pass ./scripts/coverage-floor.sh check "$cov_dir/$f-high" "$cov_dir/floor"
	cov_case "$f counting nothing" nothing ./scripts/coverage-floor.sh check "$cov_dir/$f-empty" "$cov_dir/floor"
done
cov_case "no report at all" nothing ./scripts/coverage-floor.sh check "$cov_dir/absent" "$cov_dir/floor"
printf 'not a report\n' >"$cov_dir/garbage"
cov_case "a file that is not a report" nothing ./scripts/coverage-floor.sh check "$cov_dir/garbage" "$cov_dir/floor"
cov_case "no floor recorded" nothing ./scripts/coverage-floor.sh check "$cov_dir/go-high" "$cov_dir/absent"
printf '49.5\n' >"$cov_dir/lower"
printf '# comment\n51\n' >"$cov_dir/higher"
cov_case "ratchet: floor went down" fail ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/lower"
cov_case "ratchet: floor rose" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/higher"
cov_case "ratchet: no floor file" nothing ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/absent"
# The floor this repository actually records must be one the gate can read.
cov_case "the recorded floor parses" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/absent" "${COVERAGE_FLOOR_FILE:-.coverage-floor}"
rm -rf "$cov_dir"
if [ "$cov_failures" -gt 0 ]; then
	if [ -n "${failures+x}" ]; then
		failures=$((failures + cov_failures))
	else
		echo "TOOTHLESS: coverage-floor, $cov_failures case(s) above" >&2
		exit 1
	fi
fi
# ---------------------------------------------------------------------------

if [ "$failures" -gt 0 ]; then
	printf '%d of %d cases failed.\n' "$failures" "$cases"
	printf 'A gate that has quietly stopped catching anything looks exactly like a gate\n'
	printf 'with nothing to catch, and stays that way until the fault it guards ships.\n'
	exit 1
fi

printf 'OK: %d cases. Every gate fails on its own fault, passes on a non-fault,\n' "$cases"
printf '    and refuses to report success when it measured nothing.\n'

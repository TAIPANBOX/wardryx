# CLAUDE.md, working instructions for wardryx

These instructions apply to any model working in this repo. Read this file
before writing code. It holds process and invariants only: **no status.**
Status goes stale, and a stale instruction file is worse than none. For where
the code actually is, read the git tags, `VALIDATION.md`, and the README.

## Read before you change anything

1. `README.md`, the "Where this fits in the stack" section. Wardryx is the
   policy decision point (PDP). TokenFuse is the policy enforcement point (PEP)
   and calls this service before an LLM or tool call.
2. `internal/pdp/pdp.go` and `internal/policy/policy.go` package comments.
   They state the determinism contract in prose, and the invariants below are
   that contract made explicit.
3. `SPEC.md` in the sibling repo `TAIPANBOX/agent-passport` for the identity and
   event-envelope rules this service consumes.
4. `VALIDATION.md` for what has been measured versus asserted.

## What this service is

A deterministic policy decision point. It answers allow, deny, or hold for a
proposed agent action. A hold is stateless human-in-the-loop: the decision is
resolved out of band by a signed approval token, which wardryx applies itself when
the agent repeats a granted tool call (invariant 59).

**It decides, it never acts.** Wardryx performs no action on the caller's
behalf, and `Decide` never reaches the network; the store calls around it on
`/v1/decide` are named in invariants 1 and 44.

This service is defensive: it exists so an organization can govern its own
agents. Never describe it, in code, docs, or commit messages, as tooling for
acting against anyone else.

## Blast radius

Wardryx sits in front of every governed LLM and tool call in the stack. A
wrong allow ships silently and is only visible later in an audit; a wrong deny
breaks a caller in production. There is no such thing as a cosmetic change to
`internal/pdp` or `internal/policy`.

This repo also pins `github.com/TAIPANBOX/agent-stack-go` **by tag**. Bumping
that tag is a contract change, not a dependency refresh.

## The working loop

1. Branch off `main`, one logical increment per branch.
2. Run every gate below. All must pass locally before the push.
3. Commit with Conventional Commits. End the message with the standard
   co-author trailer naming the model that actually did the work.
4. Push the branch, open a PR with `gh`.
5. Wait for all CI checks to go green. Fix forward, do not force-push over red.
6. Merge when CI is green on the current head and every finding of the review is resolved.

Use `git worktree add` when working in parallel with another session.

## Gates

```sh
test -z "$(gofmt -l .)"
go vet ./...
staticcheck ./...
go test -race ./...
go build ./...
./scripts/decision-path-purity.sh
./scripts/no-raw-error-in-response.sh
./scripts/store-hands-out-copies.sh
./scripts/decide-order-is-documented.sh
./scripts/readme-numbers.sh
./scripts/scenarios-bind-to-tests.sh
./scripts/compat-surface.sh      # invariant 19; compat/1.0.json against the code, COMPATIBILITY.md rendered
./scripts/agent-is-bound-to-its-key.sh  # invariants 36 to 38
./scripts/decision-record-is-checked.sh  # invariant 40
./scripts/approval-verifier-trusts-its-keys.sh  # invariant 41
./scripts/no-raw-secret-lookup.sh  # invariant 42
./scripts/proof-record-is-shared.sh  # invariant 44
./scripts/slo-signal-stays-outside-the-decision.sh  # invariant 45
./scripts/no-grant-hold-is-file-only.sh  # invariants 46 and 47
./scripts/bus-types-are-registered.sh  # invariant 50
./scripts/preview-never-in-record.sh  # invariant 51
./scripts/hold-closes-three-ways.sh  # invariant 52
./scripts/grant-token-has-one-reader.sh  # invariant 59
./scripts/grant-mutants.sh  # invariant 59; works on a copy of the tree
./scripts/invariants-are-indexed.sh  # invariant 58
./scripts/gates-have-teeth.sh   # invariant 12; needs a clean tree
```

`readme-numbers.sh` was missing from this list until 2026-08-09 while CI ran
it, so this instruction was strictly smaller than CI's.

CI additionally runs `govulncheck ./...`, `gosec ./...` (the `security` job in
`.github/workflows/ci.yml`), and the tests that stand on a real Postgres (`make
test-integration`: `internal/store`, `internal/agenttoken` and the built binary
in `internal/manifest`). They need a live database and are skipped locally by
the build tag, so a green local run proves less than a green CI run. Do not
treat the two as equivalent. Run them with `-count=1`: `internal/manifest` starts
a binary, and `go test` caches a result by its own test binary, so a cached pass
says nothing about a change to the product.

## Invariants

**The text of invariant N is `docs/invariants/N.md`.** Below are only the titles. A title is not the rule: before changing
code, open every invariant the change can touch. Find them by the function, setting or file you are about to change, then
by area below:

```sh
grep -lF 'WARDRYX_HOLD_TTL' docs/invariants/*.md
```

A new rule gets its own file, a line below and a gate or test wherever it can be checked, in the same session (how:
`docs/invariants/README.md`). Long text does not come back into this file: `scripts/invariants-are-indexed.sh` holds its size.
Invariant 8 is held by its text alone and invariant 7 by half; the open list is `docs/invariants/without-a-gate.md`.

### The decision itself

- 1 The decision-path packages reach for no clock, randomness, network or database in their own code.
- 2 Wardryx never performs the action it is asked about.
- 3 Policy compilation produces a deterministic order
- 9 This plane reports what it observes and decides only what a policy says.
- 14 The order `Decide` documents is the order `Decide` runs.
- 21 `Filter` is Decide's rules 2 and 3 (deny_tool, allow_tool) applied to each offered tool alone, through the same matcher, and it is unrecorded while no enforcement point acts on its answer.
- 22 An explicit zero on `require_human_above_usd` or `deny_above_usd` is a real threshold or ceiling, never silently the same as the field being left out.
- 26 A signal is an input to the decision, supplied by the caller, and nothing the decision stands on can fetch one.
- 53 `Decide` agrees with a reference model of its rules, and a field the model has not learned fails the build.
- 54 A policy's target reaches every agent id it covers, a line break in it included, and no grant does.

### Approvals and approval tokens

- 4 An approval token is always signed and never falls back to unsigned.
- 5 An approval token is single-use.
- 6 `POST /v1/approvals/{id}/decide` is admin-only.
- 28 An approval is for the call a person read, not for the tool.
- 32 An approval token reaches `/v1/decide` in the `approval_token` field of the body, and a header the README names is one this service reads or is said to be the enforcement point's.
- 37 The approver an approval records is the key that decided it, and an approval with no org needs a principal allowed across orgs.
- 41 An approval token signed by Keyryx is verified by its signature under the kid it names, from a key set the verifier holds, and by nothing else.
- 43 An approval decided by a person names that person, through a statement the console signed, and by nothing else.
- 56 One approval is one use, however its token is written.
- 59 A granted tool call is applied once when the agent repeats it: the store keeps the signed token as a mailbox and never as an authority, and only for a call a person could open in full.

### Holds and the queue

- 7 A hold is stateless; a granted approval may be kept for its lifetime and applied once.
- 33 A tool call whose risk signal never arrived can be held, and only an approval of that call lifts the hold.
- 46 A tool call nothing grants waits for a person, and only a grant ends the wait.
- 47 The floor is read from a policy file and from nowhere else.
- 48 A held tool call adds at most one row however often it is repeated, a hold of the floor a bounded number per agent, and the queue never moves a verdict.
- 51 A person deciding a held tool call is shown its arguments, built from the bytes the grant is bound to, with secrets and personal data hidden by fixed rules, sealed so only the console reads them, kept until the hold is decided or a day passes, and the decision names what was shown.
- 52 A hold is closed in three ways and no others: a person decides it, wardryx closes it as expired once it has waited `WARDRYX_HOLD_TTL`, or the held agent withdraws it; an admin key closes nothing that is not a decision.

### Policies: loading, writing, what they can name

- 17 A policy set is archived before it is allowed to decide anything.
- 20 Liveness never reads the store, readiness does, and a policy write never hangs on it.
- 29 A policy can name the only tools its agents may use, and any other tool is denied.
- 30 Every document and every value in a policy file is loaded, or the file does not load.
- 31 A policy write refuses a field the policy does not declare, and accepts the read-only fields a GET returns.
- 34 A policy can name the models its agents may use, and a call naming any other model is denied.
- 35 A policy change names the key that made it, as a fingerprint, and never holds the key.
- 38 A policy written by an org's admin governs that org's decisions only.
- 49 A process records the policy set it starts under.
- 55 A `deny_tool` or an `allow_domains` that names nothing is refused where it is written, and never where the store is read.
- 57 Policy writes through the API take turns, so a write answered 200 is in force.

### Agents, keys and proofs

- 13 The PDP verifies an agent's own token when it is configured. It reads a delegation proof it did not verify, and that is the design.
- 36 The agent a decision is about is bound to the key that asks.
- 39 A policy can require the identity source the enforcement point reports, and a request without a known source is refused by such a policy.
- 42 No map in `internal/` is indexed by a bearer key a request presented, nothing indexes the key store, and every configured bearer is compared under its SHA-256 digest in constant time, with no early exit.
- 44 With a database, an accepted DPoP proof is one row every wardryx on it reads, and a proof the record cannot be asked about is refused.

### Risk and budget signals

- 25 A typed risk signal can add a hold and nothing else.
- 27 A decision records every signal it read, and a replay feeds them back and asks nobody.
- 45 An agent whose error budget is spent can be put on hold by a policy, from a file the decision path does not know of, and the caller cannot remove the signal.

### Records, store and events

- 8 `agent-stack-go` is pinned by tag and is the only source of the wire types.
- 10 An error from outside this package never reaches an HTTP response.
- 11 What the store hands out is never the store's own memory.
- 15 A recorded decision carries the question it answered, not only the answer.
- 18 A counterfactual is offered only for a decision that reproduced, and everything else is counted by name.
- 40 An allow or a hold is not returned when its record could not be written, under the closed record fail mode.
- 50 wardryx writes onto the shared event bus only the types agent-passport SPEC 6.2 lists under `wardryx`, each at the severity the row gives it, and every type the row lists has a site that writes it.

### Documents, compatibility and gates

- 12 A check must be able to tell "did not fail" from "did not run", and both gates here have been made to fail on purpose to prove they can.
- 16 A scenario names a test that exists, and a test-binding names a real test.
- 19 The surface `compat/1.0.json` promises is present in the code, and `COMPATIBILITY.md` is rendered from it, never typed.
- 23 The README's environment table states the default the code uses, for every variable the code reads, and for no other.
- 24 README prose outside the environment table never contradicts a default the code uses.
- 58 `CLAUDE.md` carries every invariant by number and title, and the text lives in one file per invariant.


## Standing rule

An approved architecture decision is **not finished** until it is two things: a
numbered invariant in `docs/invariants/`, listed above, and a gate in a script if it can be checked
structurally. Until then it is a document, and documents do not stop code.

When the user approves a decision, add it here in the same session.

## Escalate, do not push through

Stop and tell the user, then wait, when a task hits any of these:

- Anything on the decision path that changes an allow or deny outcome.
- Anything touching approval minting, signing, redemption, or the admin check.
- Bumping the `agent-stack-go` tag.
- Cutting a tag or release, or any outward-facing action.
- Adding a dependency to `go.mod`.

Routine work: tests, doc comments, report formatting, refactors that leave the
decision outcome and every exported signature identical.

## Conventions

- **No long dashes** anywhere: not in code comments, docs, commit messages, or
  PR bodies. Use a comma, a colon, parentheses, or a short hyphen.
- Nothing paid or metered gets enabled without telling the user first and
  getting agreement. This includes anything that would start metering CI.
- Do not delete or revoke keys, tokens, or certificates on your own initiative.


## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*

## Mutation testing

A weekly run (`.github/workflows/mutation.yml`, Sundays, also by hand with `workflow_dispatch`) breaks the product code one fault at a time with gremlins v0.6.0 and puts the count of killed and surviving mutants on the run page. Measured, not gated: no score is required yet.

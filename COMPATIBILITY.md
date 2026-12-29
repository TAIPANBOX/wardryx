# Compatibility

`TAIPANBOX/wardryx` promises the surface below from its 1.0 (`compat/1.0.json`, held by `scripts/compat-surface.sh` on every push). A frozen name is not removed or renamed within a major; an additive thing may appear as a minor; an experimental thing may change in any release.

Status: frozen at 1.0.0 (2026-09-13), carried unchanged into 2.0.0 (2026-10-18), into 2.1.0 (2026-10-18), into 2.2.0 (2026-10-18), into 2.2.1 (2026-10-19), into 2.3.0 (2026-10-19), into 2.4.0 (2026-10-19), into 2.4.1 (2026-10-26), into 2.5.0 (2026-11-04), into 2.5.1 (2026-11-04), into 2.6.0 (2026-11-07), into 2.6.1 (2026-11-07), into 2.6.2 (2026-11-12), into 2.7.0 (2026-11-12), into 2.8.0 (2026-11-14), into 2.9.0 (2026-12-19), into 2.10.0 (2026-12-22), into 2.10.1 (2026-12-25) and into 2.11.0 (2026-12-29): the surface below is the promise of this major; no frozen name was removed or renamed in 2.0.0, 2.1.0, 2.2.0, 2.2.1, 2.3.0, 2.4.0, 2.4.1, 2.5.0, 2.5.1, 2.6.0, 2.6.1, 2.6.2, 2.7.0, 2.8.0, 2.9.0, 2.10.0, 2.10.1 or 2.11.0, its additions in 2.1.0, 2.2.0, 2.3.0, 2.4.0, 2.5.0, 2.6.0, 2.7.0, 2.8.0, 2.9.0 and 2.11.0 are listed under additive, 2.6.1 withdrew the two event types 2.6.0 had added outside the shared registry (listed under additive with the reason), and its behaviour changes are in docs/releases/v2.0.0.md, docs/releases/v2.1.0.md, docs/releases/v2.2.0.md, docs/releases/v2.2.1.md, docs/releases/v2.3.0.md, docs/releases/v2.4.0.md, docs/releases/v2.4.1.md, docs/releases/v2.5.0.md, docs/releases/v2.5.1.md, docs/releases/v2.6.0.md, docs/releases/v2.6.1.md, docs/releases/v2.6.2.md, docs/releases/v2.7.0.md, docs/releases/v2.8.0.md, docs/releases/v2.9.0.md, docs/releases/v2.10.0.md, docs/releases/v2.10.1.md and docs/releases/v2.11.0.md. The gate has held it since the manifest was written ahead of the tag

## Frozen

### agentevent.emitted (8)

- `policy_allow`
- `policy_deny`
- `approval_requested`
- `approval_granted`
- `approval_denied`
- `approval_timeout`
- `approval_unanswered`
- `policy_updated`
- held in: `internal/api/api.go`

### cli.subcommands (5)

- `serve`
- `check`
- `approvals`
- `replay`
- `version`
- held in: `cmd/wardryx/main.go`

### decide.decisions (3)

- `allow`
- `deny`
- `hold`
- held in: `internal/pdp/pdp.go`

### decide.request (11)

- `agent_id`
- `run_id`
- `on_behalf_of`
- `tool_names`
- `domains`
- `steps`
- `model`
- `est_cost_usd`
- `attestation_method`
- `approval_token`
- `chain_proven`
- held in: `internal/api/api.go`

### decide.response (6)

- `decision`
- `policy_version`
- `reason`
- `approval_id`
- `approval_token_required`
- `cacheable`
- held in: `internal/api/api.go`

### env (11)

- `WARDRYX_ADDR`
- `WARDRYX_KEYS`
- `WARDRYX_ALLOW_DEVKEY`
- `WARDRYX_DB`
- `WARDRYX_POLICY`
- `WARDRYX_EVENTS_PATH`
- `WARDRYX_POLICY_ARCHIVE`
- `WARDRYX_APPROVAL_SECRET`
- `WARDRYX_APPROVAL_SINGLE_USE`
- `WARDRYX_APPROVAL_UNANSWERED_AFTER`
- `WARDRYX_OTLP_ENDPOINT`
- held in: `internal/config/config.go`

### http.routes (9)

- `GET /healthz`
- `POST /v1/decide`
- `POST /v1/approvals/{id}/decide`
- `GET /v1/approvals`
- `GET /v1/status`
- `GET /v1/policies`
- `GET /v1/policies/{id}`
- `PUT /v1/policies/{id}`
- `DELETE /v1/policies/{id}`
- held in: `internal/api/api.go`

### policy.fields (11)

- `name`
- `target`
- `deny_tool`
- `allow_domains`
- `require_human_above_usd`
- `deny_above_usd`
- `max_steps`
- `deny_if_unattested`
- `deny_if_chain_unproven`
- `max_chain_depth`
- `require_root_principal`
- held in: `internal/policy/policy.go`

## Additive within a major

- new event types under source wardryx, once agent-passport SPEC 6.2 lists them under wardryx: SPEC 6.4 allows new types within a source, and the row is where a consumer learns that one exists (invariant 50)
- new policy fields, each with a zero value that means 'no restriction'
- new routes and new optional request fields on /v1/decide
- identity_source, an optional request field on /v1/decide: absent or unknown is none, so a caller that sends nothing is decided as before; additive, so a minor release
- require_identity_source, a new policy field whose absent value means no requirement; additive, so a minor release
- the approval token's default (single-use or reusable for its TTL) is a configuration default, not wire: it may flip by decision, and WARDRYX_APPROVAL_SINGLE_USE stays the switch either way
- WARDRYX_APPROVER_JWKS, an optional environment variable: unset, no approval statement is accepted and every decision is recorded as the key that made it, as before; set, the console keys in the file verify the approval statements a person's decision carries, and the file must read or serve refuses to start; additive, so a minor release
- approver_statement, an optional request field on /v1/approvals/{id}/decide, and approver_kind on the approval listing and the approval_granted and approval_denied events: with a verified statement decided_by names the approver (approver:<id>) and approver_kind is person; with WARDRYX_APPROVER_JWKS set and no statement a decision is refused with 403 approver_statement_required and the hold stays pending, unless WARDRYX_ALLOW_KEY_APPROVALS=1; with no key set a decision with no statement is recorded as the key, as before; additive, so a minor release
- WARDRYX_ALLOW_KEY_APPROVALS, an optional environment variable: set to exactly 1, a key-kind approval is accepted while WARDRYX_APPROVER_JWKS is set, and is logged each time; unset or any other value, the decision is refused as above; additive, so a minor release
- WARDRYX_RECORD_FAILMODE, an optional environment variable: unset is closed, which refuses an allow or a hold whose record was not written (503 record_unavailable), and open returns it and flags /readyz; a configuration default, not wire, so the default may flip by decision (invariant 40), and the variable stays the switch either way
- approval tokens signed by Keyryx, an optional mode: with WARDRYX_APPROVAL_SIGNER=keyryx a grant mints an ES256 compact JWS whose header names the kid that signed it, and the token verifies from the key set wardryx caches; the HMAC token of earlier grants stays the default and verifies until WARDRYX_APPROVAL_V2_UNTIL. The token's format is not wire: the approval_token field and its place on /v1/decide are unchanged, and a caller treats the token as an opaque string
- WARDRYX_APPROVAL_SIGNER, WARDRYX_KEYRYX_URL, WARDRYX_KEYRYX_CREDENTIAL_FILE and WARDRYX_APPROVAL_V2_UNTIL, optional environment variables: unset, each keeps the 2.1.0 behaviour; configuration choices, not wire
- agent token verification, optional: with WARDRYX_AGENT_TOKEN_ISSUER set, /v1/decide verifies a token sent in the optional request field agent_token and the DPoP proof sent in the optional request field agent_dpop_proof; a caller that sends neither and claims no agent-token source is decided as before. With the issuer unset, a token is ignored and the request decides as 2.2.1 did
- WARDRYX_AGENT_TOKEN_ISSUER, WARDRYX_AGENT_TOKEN_JWKS_URL, WARDRYX_AGENT_TOKEN_JWKS_FILE, WARDRYX_AGENT_TOKEN_AUDIENCES, WARDRYX_AGENT_TOKEN_REVOCATION_URL, WARDRYX_AGENT_TOKEN_DOOR_ORIGINS, WARDRYX_AGENT_TOKEN_REQUIRE_PROOF, WARDRYX_AGENT_TOKEN_PROOF_MAX_AGE_SECONDS and WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS, optional environment variables: with the issuer and every other name unset, the check is off; a name set without the issuer refuses to start; configuration choices, not wire
- new refusals on /v1/decide, 403 with agent_contradicts_token, agent_token_invalid, agent_token_required, agent_token_proof_required or agent_token_proof_invalid, each arising only with WARDRYX_AGENT_TOKEN_ISSUER set; a verified token naming another agent also writes an identity_mismatch event under source wardryx. The reason strings are the response, not wire fields, and a caller that does not send a token is refused only when it claims the agent-token source
- a new refusal on /v1/decide, 503 agent_token_proof_unrecorded, arising only with WARDRYX_AGENT_TOKEN_ISSUER and WARDRYX_DB set and that database out of reach: a proof the shared record could not be asked about is refused (invariant 44). A store that answered with a failure of its own is a 500. The reason string is the response, not a wire field
- WARDRYX_SIGNAL_EVENTS and WARDRYX_SIGNAL_EVENTS_MAX_AGE, optional environment variables: with neither set, no file is read and a decision is made as in 2.4.1; an age with no file, or an age outside one minute to thirty days, refuses to start; configuration choices, not wire
- the standing slo_burn signal, optional: with WARDRYX_SIGNAL_EVENTS set, a decision carries one signal named slo_burn (value exhausted, fast_burn, unmeasured or none) for the agent it is about, a caller's own signal of that name is dropped, a request may carry fifteen signals of its own instead of sixteen, and /readyz gains the optional member signal_events (ok, unreadable or broken) that never changes its status. No policy field is added: hold_if_signal is the existing rule that reads the signal, and it can add a hold and nothing else
- when_no_grant and grant_tool, new policy fields whose absent value means no restriction: a file with neither keeps its policy_version byte for byte and decides as before. when_no_grant: hold holds a tool call nothing grants (rule 15 of Decide), and only a policy file sets it: PUT /v1/policies/{id} refuses the key with a 400, and a build from before this one refuses a file that uses it, so remove the floor before rolling back. grant_tool names the tools a policy on a pinned trust domain grants, and may be written through PUT; additive, so a minor release
- WARDRYX_PENDING_PER_AGENT, an optional environment variable: unset is 20, and anything but a whole number of at least 1 refuses to start. It bounds the rows a hold of the floor adds, and reads nothing with no floor; a configuration choice, not wire
- approval_queue_full and policy_loaded, added under source wardryx in 2.6.0 and withdrawn in 2.6.1, because agent-passport SPEC 6.2 lists neither under wardryx. Each fact is kept off the bus: an agent reaching the pending cap is the queue_full member of each such hold's approval_requested, plus one warning line in the log per agent per process; the policy set a process starts under is one line in the log at start, plus the policy archive that already keeps the set. A consumer that read either type reads nothing under that name from 2.6.1
- hold_kind in an approval's context, queue_full on an approval_requested event, and replay -format json: additive members and an optional flag. approval_id is left out of the event of a hold that wrote no row, and left off its response, as it is on any answer with no approval
- GET /v1/approvals/{id}/preview, a new route: for an admin key of the hold's org it answers the sealed preview of a held call's arguments (HPKE ciphertext with its suite, pvd and ruleset) with Cache-Control: no-store, 404 for a hold of another org or none, and 410 once the preview is gone. Only the console's private preview key opens it; additive, so a minor release
- WARDRYX_PREVIEW_RECIPIENT and WARDRYX_PREVIEW_TTL, optional environment variables: with the recipient unset no preview is kept, a hold records its preview as off, and every decision is made and recorded as in 2.6.2; a recipient that does not parse, or a TTL outside 1m to 168h, refuses to start; configuration choices, not wire
- the approver statement's version 2, with tcd (the call's digest) and pvd (the preview's digest), each a digest or none: a version 1 statement is still accepted on every hold that has no sealed preview. New refusals on /v1/approvals/{id}/decide, 403 approver_statement_mismatch (a statement naming another call or another preview, or a version 1 statement on a sealed hold) and 403 preview_required (a grant under require_preview that names no sealed preview), each before anything is decided and with the hold still pending. A denial may name no preview on a sealed hold. The reason strings are the response, not wire fields; additive, so a minor release
- require_preview, a new policy field whose absent value means no requirement: only a policy file sets it, PUT /v1/policies/{id} refuses the key with a 400, and a file without it keeps its policy_version byte for byte; additive, so a minor release
- preview members on records: an approval's context and its approval_requested event carry preview (sealed, truncated, no_arguments, off or unavailable) and, for a sealed one, pvd and ruleset; approval_granted and approval_denied carry preview (seen, unseen or no_call), preview_state and, for a version 2 statement, preview_digest and tool_call_digest. Never the preview and never the arguments; additive members
- the preview document a console opens, ruleset r1 under the domain tag wardryx/preview/v1: a change to what it hides or how its digest is made is a new ruleset or a new tag, never a silent change to these names
- WARDRYX_HOLD_TTL, an optional environment variable: unset is 24h, and anything but a Go duration from 1h to 168h refuses to start. A pending hold that has waited it is closed with decision expired and no token, by a check at start and once a minute; there is no value that turns it off. A configuration choice, not wire
- POST /v1/approvals/{id}/withdraw, a new route for the held agent: a key that is not an admin's, that speaks for the agent, of the hold's org, naming the hold's agent_id and run_id (and, with WARDRYX_AGENT_TOKEN_ISSUER set, its agent_token and agent_dpop_proof, required) closes its own pending hold with decision withdrawn and no token. An admin key is 403, a hold of another agent, run or org the same 404 as an unknown id, a hold already closed 409; additive, so a minor release
- approval_expired (medium) and approval_withdrawn (info), new event types under source wardryx, listed under wardryx in agent-passport SPEC 6.2: each carries approval_id, and approval_expired also waited_seconds. Neither is approval_denied
- the decisions expired and withdrawn on GET /v1/approvals and in wardryx approvals, with pending false, decided_by wardryx:hold-ttl or agent: and the agent id, and approver_kind system or agent: a reader of decision accepts them beside grant and deny. The decide route still takes only grant and deny, and decide.decisions is unchanged
- approval_delivery on a /v1/decide answer, a new optional string: on a hold, retry (once a person grants it, the same call repeated with no token is allowed, once) or token (the grant's token has to be presented, as before); on an allow, retry and only when a kept grant opened the call, with approval_id naming its approval; absent on every other answer. An enforcement point that ignores it loses nothing; additive, so a minor release
- the repeat of a granted tool call with no approval_token is allowed once within the token's lifetime, where it was a new hold before: for a call whose arguments were not truncated, held in circumstances no worse than those approved, with single-use on and WARDRYX_GRANT_DELIVERY=retry. A presented approval_token is read and answered as before
- one pending approval for one held tool call whichever rule held it: a repeat before the decision answers the approval_id already waiting, where a hold of a signal or of a cost threshold was a new approval each time before. In other circumstances (another rule, signal, domain, model, principal or identity) it is a new approval, at most 8 pending for one call; past them the hold has no approval_id and is recorded with queue_full. A hold with no tool_call is a new approval each time, as before
- WARDRYX_GRANT_DELIVERY, an optional environment variable: unset is retry, token keeps no grant, so a repeat with no token is held as in 2.10.1, and anything else refuses to start. What still differs from 2.10.1 under token: a hold carries approval_delivery token, a repeat of a tool call held for a signal or a cost keeps the approval_id already waiting while its circumstances are the same, and a ninth pending approval of one call is not written, so that hold has no approval_id. A configuration choice, not wire
- grant on GET /v1/approvals and on the answer of a grant: delivery, state (waiting, redeemed, cancelled or expired), expires_at and, once settled, settled_at and settled_by, on an approval whose grant was kept. Never the token; additive, so a minor release
- POST /v1/approvals/{id}/cancel-grant, a new admin route that ends a grant nobody has used and spends its token: 409 for an approval with no waiting grant, 404 for one of another org or none, 403 for a key that is not an admin's; additive, so a minor release
- approval_delivery on the approval_requested, approval_granted and policy_allow records, and approval_id on the policy_allow of a call a kept grant opened. Never the token; additive members

## Experimental

- OTLP span export (WARDRYX_OTLP_ENDPOINT): the span attribute names
- replay's candidate-policy mode (replay -policy <candidate>): its report shape
- POST /v1/filter-tools: no enforcement point acts on its answer yet

## Support

The newest minor gets every fix; the previous minor gets security-relevant fixes for 90 days after the newer one is tagged. Before this repository's 1.0, only `main` is supported.

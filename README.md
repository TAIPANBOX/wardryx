<div align="center">

# wardryx - Agent Policy Decision Point

**Decide allow, deny, or hold for every action your own agents attempt, before an enforcement point lets it through.**

[![CI](https://github.com/TAIPANBOX/wardryx/actions/workflows/ci.yml/badge.svg)](https://github.com/TAIPANBOX/wardryx/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)
![tests](https://img.shields.io/badge/tests-1052-brightgreen.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Status](https://img.shields.io/badge/status-deterministic%20PDP-2dd4bf.svg)

<img src="docs/architecture.png" alt="Wardryx architecture: an agent's action passes through TokenFuse (the PEP) to POST /v1/decide; Wardryx (the PDP) returns allow, deny, or hold; a hold resolves out-of-band through a signed approval token; policy events flow to the agent-event bus" width="960">

</div>

Wardryx protects the operator by governing its own agents' actions: it blocks or holds, it never acts. Given a proposed action from one of the operator's own AI agents (a tool call, a spend, a delegated step), it decides `allow`, `deny`, or `hold` and returns that decision to whatever enforces it, an MCP gateway, a tool-calling runtime, or TokenFuse's proxy. Every decision is a deterministic function of the loaded policy set and the request: no LLM anywhere in the decision path, so the same policy and the same request always return the same answer.

<div align="center">

<img src="assets/diagram.svg" alt="Wardryx architecture: TokenFuse posts /v1/decide as the enforcement point, the Wardryx PDP answers allow, deny or hold with a cacheable flag, holds resolve through signed approval tokens, and every decision lands on the agent-event bus" width="960">

<sub>The same service as its room on <a href="https://it-rat.com/services/wardryx.html">it-rat.com</a> draws it, where the diagram sits next to a simulation you can scrub back and forth.</sub>

</div>

---

## Where this fits in the stack

Wardryx is the **policy plane**: given a proposed action from one of the operator's own agents, it decides `allow`, `deny`, or `hold`. TokenFuse (the spend plane) calls it per request as the enforcement point (PEP), and Scopyx (the egress plane) calls it per destination and again per redirect; Wardryx is the decision point (PDP) for both. Two enforcement points, one decision point, which is the shape this design is for: a policy an operator wrote once is applied at every place an agent can act.

```mermaid
flowchart TB
  Agent["AI agent (any framework)"] -->|"LLM call (base-URL swap)"| TF["TokenFuse proxy: spend + enforcement"]
  TF -->|"POST /v1/decide (PEP)"| WX["Wardryx: policy PDP"]
  WX -.->|"allow / deny / hold"| TF
  TF -->|"cheapest model, budget OK"| LLM[("LLM provider")]
  TF -->|"CallRecords"| CL["TokenFuse Cloud: control plane, incidents, replay, evidence, kill-switch"]
  VCX["Vouchryx: delegation proved, and endable"] -->|"short-lived token: act + cnf"| TF
  TF -.->|"polls /v1/revocations"| VCX
  VCX ==>|"delegation_issued / denied / revoked"| BUS
  TF ==>|"agent-event NDJSON"| BUS{{"agent-event bus + Agent Passport"}}
  WX ==> BUS
  Agent -->|"web fetch: MCP tools/call"| BRK["TokenFuse MCP broker: the scopyx key from its vault, the run labelled from the act"]
  BRK -->|"last hop"| SCX["Scopyx: governed web egress"]
  BRK -->|"observed act"| TF
  Agent -.->|"or direct, key in a header"| SCX
  SCX -->|"POST /v1/decide"| WX
  SCX ==>|"web_fetch / web_blocked"| BUS
  ENG["Engram: memory"] -->|"reflect via base_url"| TF
  ENG ==> BUS
  BUS ==> IDX["Idryx: identity graph, detectors, Agent-BOM"]
  IDX ==>|"identity_finding"| BUS
  BUS ==> QX["Qryx: crypto / PQC, passport + hash-chain scan"]
  QX ==>|"crypto events"| BUS
  BUS ==> VX["Verdryx: quality / drift"]
  VX ==>|"quality events"| BUS
  VX ==>|"slo_burn: a policy can hold the agent"| WX
  TF -->|"outcome-tagged traces"| VX
  MX["Mockryx: pre-prod safety rehearsal"] -->|"hostile scenarios"| TF
  MX ==>|"sim events"| BUS
  BILL[("cloud, SaaS and model bills")] --> CC["CostCrew: the bill, worked by a crew of agents"]
  CC ==>|"spend_spike / budget_threshold / crew moves"| BUS
  BUS ==> TRX["Trailryx: the record plane, sealed and packed"]
  BUS ==> HX["reads the log, mails you (heraldyx)"]
  HX -->|"one mail, a view and never an action"| OPS["your mailbox"]
  HX ==>|"alert_sent"| HJ[("heraldyx's own hash-chained journal, not this bus")]
  YOU(["you, in a browser over your own tunnel"]) --> GX[["Genaryx: the console over all of it"]]
  GX -->|"commands: the kill, an approval, a policy"| CL
  GX -->|"signed commands"| WX
  GX ==>|"console_command"| BUS
  GX -.->|"reads it"| IDX
  GX -.->|"reads it"| QX
  GX -.->|"reads it"| VX
  GX -.->|"reads it"| MX
  GX -.->|"reads it"| ENG
  GX -.->|"reads it"| SCX
  GX -.->|"reads it"| CC
  TFP["terraform-provider-taipan"] -->|"budgets + passports as code"| CL
  ASG[["agent-stack-go: shared Go contract"]] -.->|imported by| IDX
  ASG -.->|imported by| WX
  ASG -.->|imported by| MX
  ASG -.->|imported by| TFP
  ASG -.->|imported by| HX
  ASG -.->|imported by| QX
  SPEC[["agent-passport: the spec"]] -.->|governs| BUS
```

- **Consumes**: `/v1/decide` calls from TokenFuse and Scopyx (the PEPs), Agent Passports, and policies; and, when `WARDRYX_SIGNAL_EVENTS` names it, the quality plane's event file, for Verdryx's `slo_burn` events. Tool names, step count, referenced domains, and estimated cost arrive per request.
- **Produces**: `allow` / `deny` / `hold` decisions (each carrying a `cacheable` flag), short-lived signed approval tokens, and `source: wardryx` events on the shared bus.
- **Talks to**: **TokenFuse** (per-request policy) and **Scopyx** (per-destination policy), **Verdryx** (reads its `slo_burn` event file, read-only), and **Idryx** plus **Cloud** downstream via the agent-event bus. Imports **agent-stack-go** for the shared contract. Policies are configurable as code via **terraform-provider-taipan**.

The full stack is TokenFuse (spend), Wardryx (policy), Vouchryx (delegation), Engram (memory), Idryx (access), Qryx (crypto), Verdryx (quality), Mockryx (pre-prod), scopyx (governed web egress), CostCrew (the bill), Trailryx (the record) and heraldyx (the mail out), on the shared Agent Passport + agent-event contract (agent-stack-go / agent-passport), configured via terraform-provider-taipan and driven from Genaryx, the console over all of it.

Run the whole open stack locally with one command via [**stack-up**](https://github.com/TAIPANBOX/stack-up); the stack's home on the web is [**it-rat.com**](https://it-rat.com).

## Live infrastructure validation

Before any public launch, Wardryx was run as a live policy decision point under real concurrent load:
176 real decisions with differentiated per-agent rights, correctly filtered under a 34-request concurrent
burst - including two real enforcement gaps that only concurrent traffic exposed, both found and fixed.

![Wardryx PDP: 176 decisions, per-agent differentiated rights (analyst denied wire_transfer, treasury allowed, scraper gated on attestation)](assets/09-wardryx.png)

Then measured at cluster scale on Hetzner, AWS and GCP (six five-node k3s clusters, 25 to 27 July 2026):
**about 2,450 decisions per second per pod at a p50 of 3.2ms**, with no throughput cliff out to 256
concurrent callers on dedicated cores, a freeze reaching live traffic in one PDP round trip, and
**426 bytes of audit for every decision** because every decision is audited rather than a sample.
That last number is the one to plan against: it is 614 MB a day at a thousand calls a minute, and it is
the only part of running this that grows without anyone deciding to grow it.

The same runs made us withdraw a published conclusion: we had written that throughput collapses past 64
concurrent callers. It does not. That was a shared-vCPU instance, not this software.

Full write-up, the cluster numbers, the retraction, and both bugs live testing found (and fixed):
[`VALIDATION.md`](VALIDATION.md).

---

## Why

An operator running AI agents needs a place to say, once and declaratively, what its own agents may do: which tools are off-limits, which agents must carry a live attestation before they can act, and which spend levels need a human in the loop before the agent proceeds. Wardryx is that place: a Policy Decision Point (PDP) that an enforcement point (an MCP gateway, a tool-calling runtime, a proxy) calls before letting an agent's action through.

Wardryx sits next to, and imports the same shared contract as, the rest of the TAIPANBOX stack ([Idryx](https://github.com/TAIPANBOX/idryx)'s identity graph, [agent-stack-go](https://github.com/TAIPANBOX/agent-stack-go)'s Agent Passport and agent-event types). It is entirely deterministic: no LLM appears anywhere in the decision path, matching Idryx's own rule for its detectors. Given the same loaded policy set and the same request, `Decide` always returns the same answer.

---

## Decision engine

<div align="center">
<img src="docs/decisions.png" alt="Three decision cards: allow forwards the call, deny returns HTTP 403, hold returns HTTP 403 plus an approval_id awaiting approval" width="900">
</div>

Policies (`internal/policy`) load from a YAML or JSON file or directory. A YAML file may hold several documents separated by `---`, and a JSON file several values; every one of them loads, in order, and data after a JSON value that is not a whole value is refused, not ignored. A document or value that fails to decode fails the whole file, which then does not load. Each policy targets an `agent://` glob and can set `deny_tool`, `allow_tool`, `allow_models`, `allow_domains`, `require_human_above_usd`, `deny_above_usd`, `max_steps`, `deny_if_unattested`, `require_identity_source`, `max_chain_depth`, `require_root_principal`, `deny_if_chain_unproven`, `hold_if_signal` (see [Typed risk signals](#typed-risk-signals)), and `when_no_grant` and `grant_tool` (see [A tool call nothing grants](#a-tool-call-nothing-grants)); they compile into an in-memory matcher with a stable `PolicyVersion` (a short sha256 hex digest of the normalized rule set), so every decision ties back to the exact rule generation that produced it. In a target `*` matches any run of characters and `?` any one, a line break included, so a rule on `*` is a rule on every agent id. A `deny_tool` or an `allow_domains` that holds only blank entries names nothing and is refused, in a file and in a `PUT`. Leaving `require_human_above_usd` or `deny_above_usd` out of a policy means no threshold or ceiling at all, exactly as before; writing either one as `0` is not the same thing and means what it says, a threshold or ceiling of zero, holding or denying any priced call (see CLAUDE.md's zero-ceiling invariant).

`Engine.Decide` (`internal/pdp`) matches policies for the requesting agent and applies, in order: an invalid delegation chain denies outright; a requested tool in `deny_tool` denies (the tool list and the name of the tool call are both checked); a requested tool that a matched `allow_tool` does not list denies (the tool list and the tool call's name are both checked, and every matched allow-list must list the tool); a chain longer than a matched `max_chain_depth` denies; a chain whose root is not one a matched `require_root_principal` names denies; a matched `deny_if_chain_unproven` policy on a request the enforcement point did not verify denies; a matched `deny_if_unattested` policy with no live attestation denies; a matched `require_identity_source` policy whose list does not name the request's `identity_source` denies (every matched list must name it, and an absent or unknown source is `none`); on a model call, a model that a matched `allow_models` does not name denies, an empty one included (every matched list must name it; a request with a `tool_call`, or with no `model` key at all, is not a model call and is not judged); a run's accumulated step count at or over a matched `max_steps` denies; a declared domain absent from a matched `allow_domains` denies; an estimated cost over a matched `deny_above_usd` hard ceiling denies outright (no approval can authorize it, and this precedes the hold below); an estimated cost over a matched `require_human_above_usd` threshold holds, unless a valid `approval_token` is presented (then it allows) or an *invalid* token is presented (then it denies, rather than being quietly treated the same as no token at all); a typed signal that a matched `hold_if_signal` rule reads holds, and so, under that rule's `when_absent: hold`, does a tool call that arrived with no signal of the rule's name, unless a valid `approval_token` is presented (then it allows; an invalid one holds again, it never denies; a hold on a missing signal is lifted only by a token granted for that call); a tool call under a matched `when_no_grant`, one of whose tools no matched policy grants, holds, unless a token granted for that call is presented (then it allows; any other token holds again, it never denies); otherwise it allows. A deny from any rule wins outright and short-circuits the rest.

The three chain rules read `on_behalf_of` and `chain_proven`, both supplied by the enforcement point on every `/v1/decide` call. **`chain_proven` is believed.** This service does not verify a delegation proof and must not: it decides at a 3.2 ms p50, and a signature check per decision taxes every decision in the estate. Verification is a library call at the enforcement point (`agent-stack-go/delegation`, `tokenfuse-delegation`), and what arrives here is a fact somebody else established. A caller that lies about it is believed, which is not a weakness of the field but where the trust boundary is; `estate-gates` C11 is what checks the other side of it.

**`identity_source` says how the enforcement point knew the agent, and a policy can require a source.** It is one of `agent-token` (with `WARDRYX_AGENT_TOKEN_ISSUER` set, wardryx verified the agent token and its proof itself; without it, the enforcement point's report that it verified the token at its own door), `client-key` (a static key) or `none`. An absent value, and any value that is not one of the three, is `none`, so a caller that predates the field is decided exactly as before, and no value it sends can earn more than it says. A policy's `require_identity_source` lists the sources it accepts (`[agent-token]` admits only a verified token), is refused at load if it names anything else, and denies a request whose source it does not list. Each matched policy's list must name the source. When `WARDRYX_AGENT_TOKEN_ISSUER` is set, wardryx verifies an agent token it is sent in `agent_token` itself: the ES256 signature against the key set it holds, the exact issuer and one of the configured audiences, the expiry with a 30-second leeway, the `sub` against the request's `agent_id` (a token for another agent is refused as `agent_contradicts_token`, and an `identity_mismatch` event is written), and the revocation list it polls. The agent also sends a DPoP proof for the call in `agent_dpop_proof`, which must be made with the key the token is bound to (`cnf.jkt`), name the token, be fresh within the proof window (60 seconds by default, at most 300) and be sent to one of the doors in `WARDRYX_AGENT_TOKEN_DOOR_ORIGINS`. A token that does not verify is `403 agent_token_invalid`, a token with no proof is `403 agent_token_proof_required`, a proof that does not verify is `403 agent_token_proof_invalid`, and a request that claims `agent-token` with no token is `403 agent_token_required`. A proof is single use: its `jti` is remembered, per holder, until its window closes, so a second presentation of the same proof is refused as `agent_token_proof_invalid`, and a caller sends a fresh proof with each decide. With `-db`/`WARDRYX_DB` set the record is shared: the claim is a Postgres `INSERT .. ON CONFLICT DO NOTHING`, atomic across every wardryx instance on that database and across a restart of any of them, and a record that cannot be asked refuses the proof rather than passing it, with `503 agent_token_proof_unrecorded` for a store that is gone. With no database the record is held by this one process: bounded, and when full a new proof is refused until an entry's window closes, but a restart forgets it and behind several instances a proof can still be presented once to each, which `serve` says at start. The source a verified token sets is wardryx's own check, not the claim. With no issuer set, the token is ignored and the source is the enforcement point's report, believed the way `chain_proven` is. Either way the enforcement point can skip wardryx and decide without it, the residual that is named rather than closed (CLAUDE.md invariant 13). The source is recorded on every decision and its event, and a decision under a policy that requires one is never cacheable (CLAUDE.md invariant 39). `wardryx check` has no enforcement point, so it judges such a rule as `none`.

`allow_domains` is enforced over the domains the caller declares in the request (its tools' or MCP servers' declared destinations), not over what a tool actually reaches at runtime: an empty declared-domains list is a no-op, never a denial, and full runtime tool-egress enforcement is the job of whatever proxies the tool call (an MCP broker), not Wardryx. `max_steps` is enforced over the run's accumulated step count, supplied by the enforcement point on every `/v1/decide` call.

`allow_tool` is the closed list in the other direction: it names the only tools the agents a policy matches may use, and any other requested tool is denied. For `/v1/decide` the tool list and the name of `tool_call` are both checked, so a call that names an unlisted tool is refused even when the list itself names only listed tools. Matching folds case and surrounding space the way `deny_tool` does, and nothing looser, so `apply-staff-coupon` is not `apply_staff_coupon`. An empty or absent list restricts nothing. When several matched policies set one, a tool must be listed by each of them. A valid `approval_token` does not lift an allow-list denial, and a blank entry is refused at load, because it would otherwise be dropped and read as no restriction.

```yaml
name: shop-agent
target: "agent://acme.example/shop/*"
allow_tool:
  - search
  - apply_staff_coupon
```

Two rollback limits. A policy file that uses `allow_tool` is refused at start by an older build, which is loud. A policy stored through `PUT /v1/policies/{id}` is decoded without that check, so an older build would drop the list silently and stop restricting the agent's tools. Remove `allow_tool` from stored policies before a rollback.

`allow_models` names the models the agents a policy matches may use: a request whose `model` matches none of its entries is denied, so an agent that switches to a model its policy does not name is refused on that call, and allowed again when it switches back. Each entry is a model id or a glob in the syntax `target` uses (`*` any run of characters, `?` exactly one), matched exactly: no case or space folding, since folding would widen an allow-list, so `Claude-Sonnet-5` is not `claude-sonnet-5`. A model holding a control character or invalid UTF-8 matches no entry. When several matched policies set a list, the model must be named by each of them. An empty or absent list restricts nothing, and a blank entry is refused at load and at `PUT`. Only a model call is judged: a request with no `tool_call` that sends a `model` key. A model call whose model is empty or blank is refused, since an upstream that fills in a default would otherwise serve whatever model it likes. A request that carries a `tool_call` is a tool decision (TokenFuse's MCP broker sends the call and an empty model), and a request with no `model` key at all is not about a model call (scopyx's egress checks send agent, run and domains only): `allow_models` judges neither, the way `allow_domains` does not judge a request that declares no domain. TokenFuse's gateway sends the body's `model` as it is on both wires (`/v1/messages` and `/v1/chat/completions`), `unknown` when the body has none or not as text, and a list refuses `unknown` unless it names it. The rule runs before the cost gate, so no `approval_token` lifts it. A decision under a policy that sets it is never `cacheable`, whatever it decided: the model is per call, and an enforcement point's cache keyed on agent and tool set would otherwise answer a call naming a refused model with an allow it stored for a listed one. The model is recorded with every decision, so `wardryx replay` reproduces a model denial from the record.

```yaml
name: support-fleet
target: "agent://acme.example/support/*"
allow_models:
  - "claude-sonnet-*"
  - claude-haiku-5
```

The same rollback limits as `allow_tool`: an older build refuses a policy file that uses `allow_models`, which is loud, and reads a policy stored in Postgres with a decoder that drops the key, so it would stop restricting models without a word. Remove `allow_models` from stored policies before a rollback.

| Decision | Trigger | Wire behavior | Response |
|---|---|---|---|
| `allow` | no rule denied, `est_cost_usd` is at or under any matched `deny_above_usd` and `require_human_above_usd`, no matched `hold_if_signal` fired, and no matched `when_no_grant` held; or a valid `approval_token` lifted a hold (once, under the single-use default) | no HTTP error; the enforcement point forwards the call | `decision:"allow"`; `cacheable:true` unless a matched policy sets `max_steps`, `allow_domains`, `allow_tool`, `allow_models`, `require_human_above_usd`, `deny_above_usd`, `hold_if_signal`, `when_no_grant`, `grant_tool`, or any of the three chain rules, or the request carries a `tool_call` and a matched policy sets `deny_tool` |
| `deny` | an invalid `on_behalf_of` delegation chain (whatever the policy), `deny_tool` matched by the tool list or the tool call's name, a tool outside a matched `allow_tool`, a model outside a matched `allow_models`, a chain over `max_chain_depth`, a root outside `require_root_principal`, `deny_if_chain_unproven` on an unverified chain, `deny_if_unattested` with no live attestation, `require_identity_source` that does not list the request's `identity_source`, `max_steps` exhausted, a domain outside `allow_domains`, `est_cost_usd` over a matched `deny_above_usd` hard ceiling, or an invalid `approval_token` presented for a cost over a matched `require_human_above_usd` | HTTP 403 Forbidden from the enforcement point back to the agent | `decision:"deny"`; `reason` names the exact rule; `approval_token_required:false`, except `true` for a refused token |
| `hold` | `est_cost_usd` exceeds a matched `require_human_above_usd` with no `approval_token` presented, or a signal satisfies a matched `hold_if_signal` with no valid one, or a tool call arrives with no signal for a matched `hold_if_signal` that sets `when_absent: hold`, or a tool call nothing grants arrives under a matched `when_no_grant`; or a valid token is presented again after its single use | HTTP 403 Forbidden; stateless, nothing blocks waiting on a human | `approval_id` issued; to redeem the grant, resubmit the same call with the token in the `approval_token` field of the `/v1/decide` body (behind TokenFuse an agent sends it in the `x-fuse-approval-token` header, and TokenFuse forwards it in that field) |

### The /v1/decide contract

Request:

```json
POST /v1/decide
Authorization: Bearer <key>
Content-Type: application/json

{
  "agent_id": "agent://acme.example/finance/bot1",
  "run_id": "run-42",
  "on_behalf_of": ["user://acme.example/alice"],
  "tool_names": ["send_wire_transfer"],
  "domains": ["payments.acme.example"],
  "steps": 3,
  "model": "claude-sonnet-5",
  "est_cost_usd": 1200.00,
  "attestation_method": "spiffe-svid",
  "identity_source": "agent-token",
  "approval_token": ""
}
```

`domains`, `steps` and `model` are optional and default to "impose no restriction" when omitted: a request with no `model` key is not checked against `allow_models` (one that sends `"model": ""` is a model call naming none, and a list refuses it); an empty/absent `domains` means the caller declared no network destinations to check against `allow_domains`, and a zero/absent `steps` never trips `max_steps` on its own (a matched policy's `max_steps` still has to be positive for the rule to fire at all).

Response (a hold, in this example, because `send_wire_transfer`'s cost is above the matched policy's `require_human_above_usd`):

```json
{
  "decision": "hold",
  "policy_version": "3f9a2b7c1d4e",
  "reason": "estimated cost $1200.00 exceeds policy \"finance-guardrail\" threshold $500.00; human approval required",
  "approval_id": "ap_8f3e1c2a...",
  "approval_token_required": true,
  "cacheable": false
}
```

`decision` is always one of `allow`, `deny`, or `hold`. `approval_id` is set on a hold, and on an allow that a granted approval opened at the repeat of its call. `approval_delivery` says how the approval of a hold reaches the call: `retry`, repeat the same call with no token once a person has granted it, or `token`, present the grant's token in `approval_token`; on an allow it is set, to `retry`, only when a kept grant opened the call, and every other answer leaves it out (see [The grant is applied at the retry](#the-grant-is-applied-at-the-retry)). `approval_token_required` is true whenever the estimated cost crossed a threshold at all, a matched `hold_if_signal` fired, or a matched `when_no_grant` held a tool call, whether or not a token ultimately satisfied it. A denied `max_steps` or `allow_domains` check reports its own `reason` (e.g. `"policy \"finance-guardrail\" step budget exhausted: 5 >= max_steps 5"` or `"domain \"evil.example.com\" is not allowed by policy \"finance-guardrail\" (target agent://acme.example/finance/*)"`) with `decision: "deny"` and `approval_token_required: false`, since a deny from an earlier rule short-circuits before the cost threshold is ever reached.

`cacheable` tells the caller whether this decision may be stored and later served again, by whatever cache the caller keeps in front of `/v1/decide`, for another request against the same `agent_id` and tool set, without calling `/v1/decide` again. It is `true` only when no policy matched by `agent_id` sets `max_steps`, `allow_domains`, `allow_tool`, `allow_models`, `require_human_above_usd`, `deny_above_usd`, `max_chain_depth`, `require_root_principal`, or `deny_if_chain_unproven` (the fields Decide checks against this request's own `steps`, `domains`, `model`, `est_cost_usd` and `on_behalf_of` chain, and the name of its tool call, any of which can differ on the very next call even for the same agent and the same tools), or when no policy matched at all (a `hold_if_signal` rule also makes a decision uncacheable, since a signal belongs to one call's arguments and not to the agent and tool set, and so do `when_no_grant` and `grant_tool`, since a token lifts the floor for one call and a cache keyed on the agent and tool set has no call in its key). A request that carries a `tool_call` is likewise uncacheable under a matched `deny_tool`, because the deny-list reads the call's name, which is outside the agent and tool set. A request with no `tool_call` under a `deny_tool` is still cacheable, so a cache keyed on agent and tool set alone can serve that allow to a later call whose tool call names a denied tool: a caller must key on whether a tool call is present. It is `false` whenever a matched policy sets any of those nine or a `hold_if_signal`, regardless of which rule actually produced this decision: Wardryx is the source of truth for whether a decision generalizes beyond the one request that produced it, not the caller. `cacheable` is independent of `decision` itself, a cacheable decision can be `allow`, `deny`, or `hold` alike, though a caller's own cache should still never store a `hold` regardless of `cacheable`, since a replayed one would hand out a stale `approval_id` for what looks like a fresh hold. TokenFuse's gateway (`crates/gateway/src/wardryx.rs`) is the reference implementation: its decision cache gates every store on `cacheable` and is keyed on `(agent_id, tool-set hash, attestation_method)`, coarser than the full request but no longer blind to attestation. That third field is load-bearing, not cosmetic: a `deny_if_unattested`-only decision is still `cacheable:true` under the rule above, since attestation is not one of the three fields that make a decision request-specific, so a cache keyed just on `(agent_id, tool-set hash)` could serve an attested agent's cached `allow` to a later, unattested request against the same agent and tool set within the TTL, silently defeating `deny_if_unattested`. TokenFuse hit exactly that gap in a concurrent multi-agent test on 2026-07-11 and closed it by folding `attestation_method` into the cache key (TokenFuse PR #110). The bug and its fix were both entirely on TokenFuse's side: Wardryx never caches anything itself, it only returns the decision and the `cacheable` hint that tells a caller's own cache what it may safely store.

---

## Stateless human-in-the-loop

```
1. agent    -> POST /v1/decide                                  -> wardryx
2. wardryx  -> {"decision": "hold", "approval_id": "..."}       -> agent
                (pending row written to store; nothing blocks)

3. admin    -> POST /v1/approvals/{id}/decide {"decision":"grant", ...} -> wardryx
                (wardryx mints an approval_token bound to agent_id/run_id/tool set,
                 and, when the held request carried a tool_call, to that call)
4. wardryx  -> {"approval_token": "...", "grant": {"state": "waiting", ...}} -> admin

5. agent    -> POST /v1/decide (the same call again, no token)   -> wardryx
6. wardryx  -> {"decision": "allow", "approval_id": "...", "approval_delivery": "retry"} -> agent
```

Steps 5 and 6 are for a held tool call whose arguments arrived whole, which is what `approval_delivery: "retry"` on the hold says. Every other hold answers `"token"`: the agent presents the `approval_token` of step 4 with the same action, and the answer is a plain allow.

### The grant is applied at the retry

A person grants a held call, and the agent only has to repeat it. wardryx keeps the signed token it minted, for as long as the token is valid (10 minutes), and when the same call is held again with no token it presents that token to its own decision engine (CLAUDE.md invariant 59).

**The store is a mailbox, not an authority.** The kept token passes the checks a presented one passes: signature, expiry, agent, run, tool set, cost ceiling and the call's digest. Its one use is claimed the same way too, so of parallel repeats, the token presented by hand and a cancellation exactly one wins, on one instance or on several sharing a database. A kept grant that does not cover the request (a higher cost, another tool list) is left waiting, and the request is the ordinary hold.

**Only the same call, for the same agent.** The grant is found by the org, the agent, the run, the call's digest and the `on_behalf_of` chain. Another argument, agent, run or principal is held and learns nothing of it.

**Only while nothing got worse.** A person approved the call under what the hold said, and nobody presents a kept grant by choice, so wardryx applies it only if the repeat is held for the same reason, by no further rule, with the same signals, no new domain, the same model and tools, a cost no higher, and an agent known no less well (attestation, identity source, a proven chain). Otherwise the repeat is a hold of its own that shows the present circumstances. A signal that is gone or less sure asks again too, since it may have been the assurance; only wardryx's own `slo_burn` alarm may end. Step counts, answer ids and a probability that stays in the same tenth do not count (0.89 and 0.91 are two tenths), and a lower cost or a stronger identity is covered. Invariant 59 lists every field and why.

**Only a call a person could open in full.** A hold with no `tool_call` (a model call, an egress question), and a call whose arguments were too large to send (`arguments_truncated`), keep nothing: their approval is delivered by the token, as before. The same goes for `WARDRYX_APPROVAL_SINGLE_USE=false` and for `WARDRYX_GRANT_DELIVERY=token`.

**One call is one question.** An agent repeating a held tool call before anybody answers gets the row it already has. A repeat in other circumstances gets a row that says them, and one call never waits in more than 8.

**What is shown.** `GET /v1/approvals` carries `grant` on an approval that was kept: `delivery`, `state` (`waiting`, `redeemed`, `cancelled` or `expired`), `expires_at`, and `settled_at` and `settled_by` once it was applied or cancelled. The token is in the grant's own answer, as it always was, and in no list, event or log line. `policy_allow` names the `approval_id` that opened the call.

**Taking it back.** `POST /v1/approvals/{id}/cancel-grant`, with an admin key of the approval's org, ends a grant nobody has used: the repeat holds again, and the token handed over at the grant opens nothing either. A grant already used, cancelled or expired, and an approval that kept none, are `409`; an approval of another org is the `404` of an unknown id.

**What a reader of the database sees.** `approval_grants.token` is a live credential for up to 10 minutes: one call, of one agent and run, through a key that speaks for that agent. It is cleared when it is used at the retry or cancelled, and by a check at start and once a minute after it expires or is used by hand. After a rollback to a build that does not know the table, run `DELETE FROM approval_grants`.

**Who decided is the key, not the text.** The approval records as `decided_by` the key that authenticated the decide call, unless a console statement names the person (see the paragraph after this one), written `key:` and the first 16 hex characters of SHA-256 over the bearer key (the same fingerprint `policy_updated` carries as `key_fp`), never the text the request sent. A `decided_by` in the request body is optional display text, at most 256 bytes with no control character and no bidirectional override; it is kept beside the approver as `decided_by_label` in `GET /v1/approvals`, in `wardryx approvals` and in the `approval_granted` and `approval_denied` events, and it is never read as who decided. An approval belongs to the org of the key that made the hold. An admin decides the approvals of its own org; an approval with no org (a row written before org scoping) needs a principal allowed across orgs, see [Which agents a key speaks for](#which-agents-a-key-speaks-for).

**A person can be named, with a statement the console signs.** With `WARDRYX_APPROVER_JWKS` set, a decide may carry `approver_statement`: a compact JWS signed by the console's device key after the person's passkey assertion. It is ES256, its `kid` is the RFC 7638 thumbprint of a key in that file, and its claims name the approver (`sub`), the passkey credential (`cred`), the approval (`aid`), the decision (`dec`) and a short validity (at most five minutes). A statement that does not verify for this approval and this decision is `403 approver_statement_invalid`, and the hold stays pending. A verified statement records `decided_by` as `approver:` and the approver, and `approver_kind` as `person`. With a key set configured, a decision with no statement is refused with `403 approver_statement_required` and the hold stays pending; with `WARDRYX_ALLOW_KEY_APPROVALS=1` it is recorded as the key, with `approver_kind` `key`, and logged each time. With no key set, a decision with no statement is recorded as the key, as before. The statement is the console's word about the person, verified against the console's published key, so the person is believed as far as that console is (CLAUDE.md invariant 43).

Wardryx reads the token from the `approval_token` field of the `/v1/decide` body and from nowhere else; no header carries it. An agent behind TokenFuse does not call `/v1/decide` itself: it resubmits its original request to the gateway with the `x-fuse-approval-token` header, and TokenFuse puts that value in the `approval_token` field of its own `/v1/decide` call.

No connection is ever parked waiting for the human: the agent (or its orchestrator) polls `GET /v1/approvals` or is notified out of band, and the eventual grant is proven by the signed token, not by wardryx remembering an open request. What wardryx may keep is that token itself, for its lifetime (see [The grant is applied at the retry](#the-grant-is-applied-at-the-retry)). This mirrors the stateless kill-switch pattern already used elsewhere in the TAIPANBOX stack (TokenFuse).

The token is a compact `base64url(claims) + "." + hex(HMAC-SHA256)` string, where `claims` is `{agent_id, run_id, tools (sorted), max_cost_usd, exp, nonce}`, plus `v` and `tcd` when the token is bound to a tool call (below). Verification recomputes the HMAC over the still-encoded payload before decoding anything, checks the expiry (default 10 minutes from grant), checks that the agent/run/tool-set presented at `/v1/decide` exactly match what was granted, and checks that the presented `est_cost_usd` does not exceed `max_cost_usd`. `WARDRYX_APPROVAL_SECRET` is fail-closed: unset, minting and verifying both refuse rather than accept, since there is no such thing as an unsigned or always-valid token.

**Signed by Keyryx (v3).** With `WARDRYX_APPROVAL_SIGNER=keyryx` the grant does not sign with a secret wardryx holds. Keyryx, the key custody service, signs the token with the approval key it holds, and the token is a compact JWS (ES256) whose header names the key's `kid`. The claims carry the approval id (`aid`) and the same agent, run, tool set, cost ceiling, and call digest a v2 token carries. The signature is made before the approval is written: if Keyryx cannot sign, the grant answers `503` and the hold stays pending. Verification uses only the key set wardryx holds, fetched from Keyryx's published set once a minute. A `kid` it does not hold is refused, a key carried in the token is never read, and when Keyryx is unreachable the keys already fetched keep verifying. A v2 token stays accepted only until `WARDRYX_APPROVAL_V2_UNTIL`; with Keyryx signing and no deadline, v2 tokens are refused.

**An approval is for the call a person read.** When the held request carries a `tool_call`, the approval records the call's `name`, `target`, `arguments_truncated` and a `digest` (never the arguments), so `GET /v1/approvals` and `wardryx approvals` show the tool and target being approved, and the granted token carries the same digest in a signed claim (`v: 2`, `tcd`). The digest is a sha-256 over the tool name, the target, the sha-256 of the arguments exactly as received (the `arguments_sha256` the decision event records) and the truncated flag, each part length-prefixed so none can be moved into another. A token bound to a call is refused for any other call: another argument, target, tool name or truncation, and the same JSON re-spaced, is a different call. It is also refused on a request that carries no `tool_call`. Under a cost threshold the refusal is the same deny as any invalid token; under a signal hold the other call holds again and gets an approval of its own. A refused attempt does not use up a single-use token. A hold created for a request with no `tool_call`, and every token minted before this change, keep working exactly as they did: the token carries neither a version nor a digest and binds agent, run, tool set and cost only. Two limits: a call whose arguments were truncated (too large to send) binds only name, target and the flag, and a build from before this change checks a bound token without the digest, so a rollback drops the binding for tokens still inside their TTL.

### What a person is shown of a held call

A person approving a call sees its arguments, built from the bytes the grant is bound to and never from anything a model wrote about them (CLAUDE.md invariant 51). Since 2.7.0; [the release notes](docs/releases/v2.7.0.md) give the order to turn it on in, console first.

**Built from the bytes the digest is over.** When a hold carries a `tool_call` with arguments, wardryx builds a preview from `tool_call.arguments` exactly as received: the same bytes `arguments_sha256` hashes and the `digest` binds. The preview is a tree of typed nodes (object, array, string, number as written, bool, null, hidden, vault handle, blob, elided), never text or markup, with members in the order the bytes hold them and repeated keys shown and flagged.

**What is hidden, by fixed rules (ruleset `r1`).** A member whose key names a credential (`password`, `token`, `api_key`, `Authorization`, `cookie`, `secret`, `pin` and the rest, matched as whole words) is hidden whole, whatever its type. Inside every string and every key: the secret kinds the TokenFuse broker's DLP scans for, an email address, a card number that passes Luhn, an IBAN that passes mod-97, an international phone number, and a run of 40 or more base64 characters with at least 4.5 bits of entropy a character. A hidden value carries its rule and JSON type, and no length and no hash. A `{{secret:NAME}}` vault handle is shown by name, since it holds no value. A string of 64 or more base64 characters that reads as encoded bytes is shown as its decoded size, its type (from a fixed table of magic bytes) and its sha-256, and never decoded. A string over 512 characters shows its first 256, its length, and its sha-256 when nothing in it was hidden. Nesting below 8 levels, arrays over 50 items and objects over 100 members are cut with a count of what was left out, and the whole preview is at most 16 KiB. Control characters, bidirectional overrides, invisible characters and words mixing Latin with Cyrillic or Greek are flagged on the string. The same bytes always give the same preview and the same preview digest (`pvd`).

**Sealed, kept briefly, read by the console only.** With `WARDRYX_PREVIEW_RECIPIENT` set, the preview is sealed with HPKE (RFC 9180; ML-KEM-768 with X25519 by default, HKDF-SHA256, ChaCha20-Poly1305) to the console's preview key, bound to the org, the call's digest, the preview's digest and the ruleset. wardryx keeps only the ciphertext, in its own table, until the hold is decided (deleted in the same transaction as the decision) or `WARDRYX_PREVIEW_TTL` (24 hours) runs out. The hold's context and the `approval_requested` record carry `preview` as its state and, for a sealed one, `pvd` and `ruleset`: never the preview, never the arguments. `GET /v1/approvals/{id}/preview`, for an admin key of the hold's org, answers the ciphertext with `Cache-Control: no-store`; an admin key reads nothing it could not before, since only the console's private key opens it. A hold whose preview is not sealed records why: `truncated`, `no_arguments`, `off` (no recipient configured) or `unavailable`.

**A decision names what the person saw.** A version 2 approver statement carries `tcd`, the call's digest, and `pvd`, the preview's digest, or `none` for each when there is no call or no preview. wardryx refuses with `403 approver_statement_mismatch`, before anything is decided, a statement whose `tcd` is not the hold's call or whose `pvd` is not the hold's sealed preview, and a version 1 statement on a hold whose preview was sealed. A denial may name no preview (`pvd` `none`) on a sealed hold: refusing a call opens nothing, and it is recorded as unseen. A decision on a call with no preview is allowed and marked: `approval_granted` and `approval_denied` carry `preview` as `seen`, `unseen` or `no_call`, with `preview_state` and, for a version 2 statement, `preview_digest` and `tool_call_digest`. A policy in the policy file may set `require_preview: true`: then a grant of its held calls needs a person whose statement names the sealed preview (or a call with no arguments), and anything else is `403 preview_required`; a denial is always allowed. `require_preview` is refused through `PUT /v1/policies`, for the reason `when_no_grant` is. The preview changes no verdict: a hold with no preview is held, granted and replayed as before.

`wardryx preview-key -out <file>` writes a new private preview key to a file only its owner can read and prints the recipient for `WARDRYX_PREVIEW_RECIPIENT`. The private key belongs to the console; wardryx never reads it.

`max_cost_usd` is a real ceiling, not a label carried along for reference: it is set to the exact `est_cost_usd` that triggered the hold (the amount a human is actually approving, not merely the policy's `require_human_above_usd` threshold it crossed), and `/v1/decide` rejects any later presentation of the token whose `est_cost_usd` exceeds it, even with a correct signature, an unexpired token, and a matching agent/run/tool set. A legitimate retry at the same or a lower cost still succeeds, since the check is "at or under the ceiling", not "exactly equal". This makes a granted approval narrower than it might look: it authorizes spend up to a specific dollar figure for that agent/run/tool set, not blanket permission for whatever the agent tries next under the same token. A token minted before `max_cost_usd` existed decodes it as `0`, and `0` is deliberately never treated as "no ceiling": such a token fails closed against any positive `est_cost_usd`, the same as a token whose ceiling was explicitly set to zero.

Since 1.0 a granted token is **single-use**: the first `/v1/decide` call that redeems it records the redemption, and a second presentation returns a fresh hold rather than an allow, because replaying an approval is the whole attack. A Keyryx-signed token is recorded by the approval it was granted for, so one grant is one use however the token is written, and each of its three segments must be canonical unpadded base64url. `WARDRYX_APPROVAL_SINGLE_USE=false` restores the pre-1.0 behaviour, a token valid for every `/v1/decide` call within its TTL window, so steps 5-6 above can repeat; an unset or unparsable value is single-use, never silently reusable.

Single-use redemption tracking has the same durability split as approval holds themselves: with `-db`/`WARDRYX_DB` set, `TryRedeem` is a Postgres `INSERT .. ON CONFLICT DO NOTHING` (atomic across every wardryx instance sharing that database; a Keyryx-signed token claims three rows one after another, and if the database fails between them the approval stays used and a person grants again); with no `-db`, redemptions live in one process's memory only, so single-use is enforced per-process, not across multiple wardryx instances behind a load balancer. `serve` prints a startup warning to stderr whenever single-use is on (anything but an explicit `WARDRYX_APPROVAL_SINGLE_USE=false`) with no `-db`, so this caveat is never silent.

### The hold nobody decided

Resolving a hold out of band means its failure mode is silence: the approval sits pending, the agent's action stays blocked, and nothing anywhere says so. A background sweep reports exactly that. Once a hold has been pending longer than `WARDRYX_APPROVAL_UNANSWERED_AFTER` (a Go duration, default 15 minutes), Wardryx emits one `approval_unanswered` event for it, severity `high`, carrying the `approval_id`, how many seconds it has waited, and the threshold it crossed.

A sweep rather than a check on the request path, and that is the design rather than an implementation detail: this condition is defined by the *absence* of activity, so a check that only runs when a request arrives cannot see the case it exists for. The hold nobody answered is exactly the hold nobody is asking about.

It **reports and never decides.** The hold is left precisely as the engine left it: the sweep grants, denies and closes nothing. A timeout that quietly became a denial would be a decision made by a clock, and one that quietly became an allow would be worse; either is a behavior change hiding inside an observability feature.

One event per hold per process lifetime, so an approval nobody answers all afternoon is reported once instead of on every tick. Setting the variable to `0` turns the sweep off entirely, a real choice for an operator who watches `GET /v1/approvals` themselves, and `serve` says so on stderr rather than going quiet about it. An unparsable value is treated as off rather than as the default.

### How a hold ends

A hold ends in one of three ways, and no others. Since 2.8.0; [the release notes](docs/releases/v2.8.0.md) say what the first start closes.

| `decision` | Who closes it | How | Token | Event |
|---|---|---|---|---|
| `grant` / `deny` | a person, through an admin key (or a console statement) | `POST /v1/approvals/{id}/decide` | minted on `grant` | `approval_granted` (info) / `approval_denied` (high) |
| `expired` | wardryx | the hold waited `WARDRYX_HOLD_TTL` (default 24 hours) | never | `approval_expired` (medium) |
| `withdrawn` | the held agent | `POST /v1/approvals/{id}/withdraw` | never | `approval_withdrawn` (info) |

**Expired.** A check at start and once a minute closes every pending hold that has waited `WARDRYX_HOLD_TTL` (a Go duration from `1h` to `168h`; anything else refuses to start, and there is no value that turns it off). The row gets `decision` `expired`, `decided_by` `wardryx:hold-ttl` and `decided_at`, and its sealed preview is deleted in the same statement. `approval_expired` carries the `approval_id`, `waited_seconds`, `ttl_seconds`, `decided_by` and the hold's `org`. A hold a person decided first is left alone, and with several wardryx on one database each hold is closed, and recorded, by one of them. Holds already in the database when this build starts are closed by the first check. Expired is not a denial and not an allow: no token exists for it, the held call stays refused, and the agent's next call is a new hold. Its place under `WARDRYX_PENDING_PER_AGENT` is free again.

**Withdrawn.** The held agent, through the enforcement point that speaks for it, sends `POST /v1/approvals/{id}/withdraw` with `{"agent_id": ..., "run_id": ...}`: the agent, run and org of the hold. With `WARDRYX_AGENT_TOKEN_ISSUER` set it also sends `agent_token` and `agent_dpop_proof`, checked exactly as on `/v1/decide`, before the hold is read; a request with no token is `403 agent_token_required`. A hold of another agent, run or org answers the same `404` as an id that does not exist; a hold already closed answers `409`. The answer is `{"approval_id": ..., "decision": "withdrawn"}`, the row records `decided_by` `agent:` and the agent id, the preview is deleted with the decision, and `approval_withdrawn` names the `approval_id`, `decided_by`, `waited_seconds`, `org` and the `key_fp` of the key that sent it.

**An admin key cancels no hold.** (It may cancel a grant nobody has used yet, see [The grant is applied at the retry](#the-grant-is-applied-at-the-retry).) The decide route takes `grant` and `deny` only, so `expired` and `withdrawn` are a `400` there, and an admin or cross-org admin key on the withdraw route is a `403`. A person who does not want a hold to go ahead denies it.

`GET /v1/approvals` lists closed holds as it lists decided ones: `pending` false, `decision` `expired` or `withdrawn`, and `approver_kind` `system` or `agent` beside `person` and `key` (CLAUDE.md invariant 52).

---

## Policy-as-code

**A policy belongs to an org.** A policy may carry `org`, the org a `WARDRYX_KEYS` entry names. A policy with an org governs only the decisions that org's keys ask for; a policy without one applies across orgs, to every decision, which is what every policy did before the field existed (and why a policy without it keeps its `policy_version`). A policy an admin writes through `PUT /v1/policies/{id}` belongs to the admin's org, whatever the body says; a body naming another org is a `403`. A policy across orgs, and a policy of another org, can be written, replaced or deleted only by a principal allowed across orgs. An admin lists and reads its own org's policies and those across orgs; another org's policy reads as `404`. Every decision event records the `org` it was asked in, so `wardryx replay` asks the same question. With one org in `WARDRYX_KEYS` nothing here changes: its admin is the principal allowed across orgs, and a policy it writes without an `org` applies across orgs as before.

`-policy`/`WARDRYX_POLICY` (above) loads policy files once at startup and never hot-reloads them -- that stays exactly true. On top of it, four admin-only routes let an operator manage a second, additional layer of policies at runtime, without a restart:

```
GET    /v1/policies       list the store-managed policies of the caller's org and those across orgs
GET    /v1/policies/{id}  fetch one
PUT    /v1/policies/{id}  create or replace one (body: one policy.Policy document, e.g. the YAML example above as JSON; data after the policy is refused with 400, and a key the policy does not declare is refused with 400 naming it, and nothing is stored; `id` and `updated_at` as a GET returns them are accepted and ignored, so a GET body can be sent back unchanged)
DELETE /v1/policies/{id}  remove one
```
Policy writes (`PUT` and `DELETE`) take turns, so a write answered `200` or `204` is in force. A write that waits longer than the store timeout (3 seconds) for its turn answers `503` and changes nothing; send it again. The turns are one process's own: with several instances on one database, another instance sees a write at its own next policy write or restart.


The file-loaded set is a **permanent floor**: every one of these routes recompiles `file-loaded policies + everything currently in the store` together (`internal/api.ComputePolicySet`) and swaps the result into `pdp.Engine` atomically (`Engine.SetPolicies`, an `atomic.Pointer[policy.Set]` under the hood) -- an API write can add, replace, or remove a *store-managed* rule, but it can never make a *file-loaded* one disappear, and the file-loaded policies aren't individually addressable through this API at all (they have no `id`). A `-db`/`WARDRYX_DB` Postgres store persists what's written here across a restart (a new `policies` table, additive migration); with no `-db`, an in-memory store still accepts writes for the life of the process, same "lost on restart" caveat every other in-memory piece of state already carries.

Every `PUT`/`DELETE` is validate-then-apply, never partial: the *whole* prospective combined set is compiled (`policy.Compile`) before anything is persisted or swapped, so a request that would produce an invalid policy (empty `target`, a negative threshold, a bad glob) is rejected with both the store and the live `Engine` left exactly as they were -- the same "malformed policy is a hard error" rule the file path already enforces, now also covering runtime writes. A successful write also emits a `policy_updated` agent-event (severity `high`, `source: "wardryx"`) if an event log is configured.

```sh
curl -X PUT localhost:8090/v1/policies/ops-guard \
  -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"target": "agent://acme.example/ops/*", "deny_tool": ["shell_exec"]}'

curl localhost:8090/v1/policies -H "Authorization: Bearer $ADMIN_KEY"

curl -X DELETE localhost:8090/v1/policies/ops-guard -H "Authorization: Bearer $ADMIN_KEY"
```

### When the store is down

Two things are true at once with `-db` pointing at a Postgres that has gone away, and a launcher needs to see both. `/v1/decide` keeps answering a request that carries no DPoP proof from the policy set already in memory: the data plane needs nothing from the store for such an allow or deny, and that is the right behaviour, so `GET /healthz` stays `200` for as long as the process runs. A liveness check that restarted wardryx for a store outage would trade a working decision point for a crash loop.

What cannot work without the store is a policy write and, with agent tokens verified, a decide that carries a DPoP proof: the shared record could not be asked whether the proof is a replay, so it is refused with `503 agent_token_proof_unrecorded` and nothing is decided. A proof refused because the database could not be reached is not spent; one whose write reached the database before the answer was lost is, and the caller's next proof is a fresh one anyway. The honest answer to what is working is a different route:

```
GET /readyz     200 {"store":"ok"}            the store answered a ping
                503 {"store":"unreachable"}   it did not, within the store deadline
```

No credential, no body, nothing read from the request: a compose `healthcheck`, a Kubernetes `readinessProbe`, or a plain `curl -fsS` reads the status and knows whether this wardryx is healthy or deciding from memory. Point a `livenessProbe` at `/healthz` and a `readinessProbe` at `/readyz`, and give the readiness probe a timeout above the store deadline (three seconds) or it will time out before the `503` arrives, which reads the same but says less.

With `WARDRYX_SIGNAL_EVENTS` set the body also carries `"signal_events"`, `"ok"`, `"unreadable"` or `"broken"`, for the quality plane's event file (see [An error budget that puts an agent on hold](#an-error-budget-that-puts-an-agent-on-hold)). It is reported and never changes the status code.

Every store call a `PUT` or `DELETE /v1/policies/{id}` makes shares that same three-second deadline, so a write against a store that has gone away answers `503` with a reason (`the policy store did not answer within 3s while writing the policy; the change is not in force`, or `is unreachable` when the network said no outright) instead of holding the request until the kernel gives up on a dial nothing refuses. The reason is wardryx's own sentence; the driver's text goes to the log, and it goes there once per outage (`policy store unreachable while ...`) and once more when the store is back (`policy store reachable again`), not once per request, so the line that matters is not buried under a launcher retrying every second.

"The change is not in force" is a statement about this process: its live set was not swapped. A write the store applied after wardryx stopped waiting is restored on the next start like any stored policy, and until then the store and the live set differ, so retry the write once `/readyz` is `200` rather than assuming either state. Reads under `/v1/policies`, `/v1/approvals` and `/v1/status` are not bounded by this deadline.

### GET /v1/status

`/v1/policies` answers a narrower question than it looks like it does: it lists the *store's*
operator-managed policies only. A deployment whose rules come entirely from a `-policy` file sees an
*empty* `/v1/policies` list, while every one of those file-loaded rules is being enforced on every
`/v1/decide` call. A console or health check reading only `/v1/policies` concludes "no policies,
everything is allowed" and reports enforcement as off while it is on - the most damaging thing a posture
check can do, since an operator who catches that once stops trusting every other warning the same
console shows.

`GET /v1/status` exists to prevent exactly that drift. It answers how many rules are actually being
enforced right now, and where they came from, independent of whether any of them are visible through
`/v1/policies`:

```json
GET /v1/status
Authorization: Bearer <key>

{
  "policy_version": "3f9a2b7c1d4e",
  "base_policies": 3,
  "store_policies": 1,
  "effective_policies": 4
}
```

`base_policies` is what `-policy`/`WARDRYX_POLICY` loaded at startup (never individually addressable
through `/v1/policies`); `store_policies` is the same count `/v1/policies` would list; `effective_policies`
is their sum, the combined set `/v1/decide` actually evaluates against. `effective_policies: 0`, and only
that, means every request really is allowed. Any authenticated key can read it, admin, viewer or pep. The
counts are those of the policies that govern the caller's decisions: its org's and those across orgs, and
every one for a principal allowed across orgs, which with one org is every policy.

---

## Typed risk signals

A policy can hold a call, for a person to approve, because a typed fact about it says so: some classifier is at least 80% sure the pending tool call is destructive. The fact is a **signal** (`name`, `value`, `probability`, `source`, `answer_id`), and the rule that reads it is `hold_if_signal`:

```yaml
name: support-risk
target: "agent://acme.example/support/*"
hold_if_signal:
  name: action.risk_class
  values: [destructive, external_send, financial]
  min_probability: 0.8
```

**A signal can add a hold and nothing else.** `hold_if_signal` runs after every deny rule and after the cost gate, so it can turn an allow into a hold and change no other verdict: it never turns a deny into anything, never replaces another rule's hold or its reason, and never allows. A policy that tries to make a signal deny (`deny_if_signal`, or a `decision`, `action` or `on_match` key inside `hold_if_signal`) is refused at load and at `PUT /v1/policies/{id}`, with a message saying a signal can only hold. All three of `name`, `values` and `min_probability` are required, and `when_absent` is optional (see below); a threshold of `0.8` holds at 0.8 and above. A granted `approval_token` lifts a signal hold exactly as it lifts a cost hold (single-use by default); a token that does not verify holds again and never denies. A decision under a `hold_if_signal` policy is never `cacheable`, whatever it decided (the hold, an approved allow, an allow the rule did not fire on, a deny), because a signal belongs to one call's arguments and a cache keyed on the agent and tool set cannot see them.

**A signal is an input, never something wardryx fetches.** The caller of `/v1/decide` sends `signals` (at most 16, or 15 while `WARDRYX_SIGNAL_EVENTS` is set) and, optionally, the `tool_call` they are about (`name`, `arguments` as raw JSON up to 12 KiB, `target`, and `arguments_truncated` when the arguments were too large to send, in which case none are sent). An enforcement point must cap the arguments itself: arguments over the cap are refused with `400`, not truncated. Wardryx believes a signal the way it believes `chain_proven`: a false signal costs a person a delay and cannot cost anything else, and the `source` is the caller's own claim, recorded and never branched on. A missing signal is another matter, and the next paragraph is about it. Who produces signals is deployment configuration outside this service: for example a proxy placed in front of wardryx that classifies tool calls and adds a signal to the request it forwards. The one signal wardryx supplies itself is read from a local file, not fetched (see [An error budget that puts an agent on hold](#an-error-budget-that-puts-an-agent-on-hold)). Nothing in `internal/pdp`, `internal/policy` or `internal/replay` makes a network call, and `scripts/decision-path-purity.sh` fails if anything they stand on in this module imports `net/http` or `os/exec`. A deployment with no signal producer runs exactly as it did before: `hold_if_signal` simply never fires.

**A missing signal.** A signal that never arrives gives a rule nothing to read, and by default the call goes on as if it had been harmless. It goes missing when the enforcement point leaves out arguments over its cap (TokenFuse's MCP broker sends such a call with `arguments_truncated: true` and no arguments, and a classifier does not answer about a call it cannot read), when the producer's own budget is spent, when it times out, and when it is down; the first is the caller's choice, since padding a call past the cap is enough. `when_absent: hold` closes that:

```yaml
hold_if_signal:
  name: action.risk_class
  values: [destructive, external_send, financial]
  min_probability: 0.8
  when_absent: hold
```

With it, a request that carries a `tool_call` and no signal named `action.risk_class` is held for a person, and the reason says which signal was missing, for which call, and whether its arguments were sent. A signal of that name that did arrive, with any value, is an answer and is read as above. A request with no `tool_call` (a model call, where no call has been chosen yet) is never held for a missing signal. Only an approval token granted for that call lifts the hold: a token granted for a hold that showed no call does not, and that stays so when the call also exceeds `require_human_above_usd` and the token is good for the cost. `when_absent` takes `allow` (the default, and what a rule without the key does, with the same `PolicyVersion`) or `hold`; `deny` is refused at load and at `PUT`, because a missing signal can only hold like any other, and so is the key written with no value. The cost of `hold` is that every tool call the producer does not answer waits for a person, a producer outage included. One limit, named: a call whose arguments were not sent has none in its digest, so every padded call to the same tool and target in one run has the same digest, and a person who approves one approves it without seeing what it does. A token granted for one padded call therefore fits the next one too. Under single-use, the default, it lets exactly one of them through; with `WARDRYX_APPROVAL_SINGLE_USE` set to `false` it lets every one of them through for the token's lifetime. Wherever a policy sets `when_absent: hold`, leave single-use on. This repository ships no policy, so whether a deployment holds on a missing signal is decided by the policy its launcher writes.

**What is recorded.** The decision event and the approval context carry every signal the decision read (name, value, probability, source, answer id), so a person deciding the hold sees who said what, and `wardryx replay` feeds the recorded signals back: a hold caused by a signal reproduces with whatever produced it unreachable. The tool call is recorded as its name, its target, a sha-256 of its arguments exactly as received, whether they were truncated, and the `digest` an approval of the call is bound to, never the arguments, since they can carry customer data. A decision that carried neither is recorded as it always was. Replay also feeds the recorded tool call's name, target and truncated flag back, so a hold on a missing signal reproduces from the record.

## An error budget that puts an agent on hold

An agent that has spent its error budget is one a person should look at before it acts again. The quality plane (verdryx) measures the budget and writes an `slo_burn` event to its event file when an agent's budget is exhausted or burning fast; it enforces nothing. Wardryx can read that file and turn the event into one more signal on the agent's decisions, and the policy decides what the signal is worth:

```yaml
name: hold-while-the-budget-is-spent
target: "agent://acme.example/support/*"
hold_if_signal:
  name: slo_burn
  values: [exhausted, fast_burn]
  min_probability: 1
```

(The same policy, with its comments, is [docs/examples/hold-while-the-budget-is-spent.yaml](docs/examples/hold-while-the-budget-is-spent.yaml).) Start wardryx with `WARDRYX_SIGNAL_EVENTS` pointing at the file. From then on every call of an agent with a live `exhausted` or `fast_burn` event is held for a person, model calls as well as tool calls, because a signal that is present holds any decision and only a missing one needs a tool call. The reason names the signal and its value. A granted approval lets that one call through, as for any hold. **It is off unless the setting is set, and it changes nothing without a rule that reads it**: with the file configured and no `hold_if_signal` on `slo_burn`, every decision is the one it would have been, with the same `policy_version`.

**What the signal says.** Every decision of an agent carries one signal named `slo_burn` while the file can be believed, always at probability 1 (a line in the file is a fact the quality plane established, not an estimate), and its value is one of:

| Value | Meaning |
| --- | --- |
| `exhausted` | the newest live event of some indicator of the agent says its budget is spent. It stands on the budget, so its `burn_events_seen` does not matter |
| `fast_burn` | the budget is burning fast, over a rate that was measured |
| `unmeasured` | an event about the agent that does not establish a burn: a fast burn whose `burn_events_seen` is missing, zero, negative, fractional or not a number (a burn rate of `0.0` over no events means the rate was never measured, which the number cannot tell from a rate of nothing), or an event this build cannot read. It is never `none`, since an unmeasured zero is not evidence of health. It holds only where the policy lists it in `values` |
| `none` | the file is sound and holds no live event for the agent. This says there is no live event, not that the agent is healthy |

The most severe live indicator of an agent is the one reported. The decision records the signal with `source: verdryx:slo_burn` and, as its `answer_id`, the chain hash of the line it stands on (for `none`, of the file's last line), so an auditor can find the line.

**It ends, and recovery is slow.** An event signals for `WARDRYX_SIGNAL_EVENTS_MAX_AGE` (48 hours unless set) after its time, read when the decision is made. The quality plane writes no event when a budget recovers, so wardryx cannot see a recovery: it sees the next event of the same indicator being a weaker one, or the age running out. **An agent whose budget has recovered stays on hold for up to the age after its last event, 48 hours unless you set it shorter.** Set the age above the interval between your `verdryx slo` runs, at least twice it: shorter, and an agent still burning is let off between two runs; longer, and a recovered agent stays on hold that much longer after its last event.

**A file that cannot be believed.** The file is a hash-chained stream, and the chain is checked with the shared library every time the file changes. A broken chain, a line that is not an event, a chain that restarts, a file that opens mid-chain, an event dated more than five minutes ahead of this clock, a time that cannot be read, or a file over 32 MiB makes the whole file `broken`; a missing file, or one that is not a plain file, is `unreadable`. In either state **no agent has the signal**, and what that means is the policy's to say: the default, `when_absent: allow`, lets calls through as they went before the option existed, and `when_absent: hold` holds every tool call of the agents the rule matches until the file can be read (a call that is not a tool call is never held for a missing signal; leave single-use approvals on where this is set). The state is in `/readyz` as `"signal_events": "ok"`, `"unreadable"` or `"broken"` (present only while the setting is set, and it never changes the status code, since the file is advisory and draining every instance of a decision point for it would stop every governed call), and the log says which file and why, once per change of state, and again when it can be read. A file that cannot be read at start does not stop the start, since it may not exist before the quality plane's first event.

**What the caller cannot do.** The signal is added by wardryx after the request's own signals are validated. A signal named `slo_burn` in a request is dropped (logged once), under the same case and space folding a rule uses, so a caller cannot declare its own to lift a hold, and cannot stand in for the signal that is missing while the file cannot be read. While the setting is set a request may carry 15 signals of its own instead of 16, which leaves room for this one in a record that replay validates.

**Named limits.** The chain shows that a line was not edited or removed from the middle. **It does not say who wrote the file, and it cannot see lines cut from the end:** whoever can append to the file can write a line that verifies, and whoever can truncate it can end a hold without breaking the chain, so keep the file writable by the quality plane alone and readable by wardryx. An event is matched to an agent by the exact `agent_id` it carries, in no org. A file that broke from a crash mid-write stays broken until it is moved aside (the next verdryx run starts a new chain). Verdryx writes `fast_burn` to the file only when the confidence interval of the indicator sits wholly below its target, and a measurement that is burning with budget left has an interval that reaches the target, so the file as verdryx writes it today carries `exhausted` events; `fast_burn` is read when it arrives.

The signal can add a hold and nothing else (see [Typed risk signals](#typed-risk-signals)). It is supplied by the API layer, not the decision engine: nothing in `internal/pdp`, `internal/policy`, `internal/replay`, `internal/approval` or `internal/archive` depends on the reader, which imports no network, process or database package and opens its file only to read it (`scripts/slo-signal-stays-outside-the-decision.sh`). A decision records the signal like any other, so `wardryx replay` reproduces a hold for a spent budget with the file gone. It also means that with the setting on, every decision record and every approval a hold opens carries a `signals` member with the one standing signal, about 170 bytes, whether or not any policy reads it.

---

## A tool call nothing grants

A policy file can say that a tool call of an agent is held for a person until something grants the tool. One policy is the floor; each grant is another:

```yaml
- name: tool-hold
  target: "*"              # not agent://*: an id with no scheme must not escape
  when_no_grant: hold

- name: grant-operator-web
  target: agent://acme.example/agents/operator
  grant_tool: [fetch_url, browse]
  require_identity_source: [agent-token]
  deny_if_chain_unproven: true

- name: grant-drills
  target: agent://drills.acme.example/*
  grant_tool: ["*"]
```

(The same file, with its comments, is [docs/examples/tool-hold.yaml](docs/examples/tool-hold.yaml).) **With neither key in a file nothing changes**: its `policy_version` is the one it had, every decision is the one it was, and the queue behaves as it did.

**Only a tool call is judged.** A request that carries a `tool_call` is held when any tool it names, in `tool_names` or as the call's name, is not granted. A model call passes, and so does an egress question: a list of tools a model was offered is not a call. The enforcement point is believed about whether a call exists, so a tool an agent reaches around the broker is not seen here.

**Only a grant lifts the hold, and a restriction never does.** A tool is granted by a matched policy whose target pins a trust domain (`agent://acme.example`, `agent://acme.example/...`) and which names it in `grant_tool` or `allow_tool`; `grant_tool: ["*"]` is every tool. A `deny_tool`, a `max_steps`, a `hold_if_signal` or any other rule on the agent changes nothing about the hold, so hardening a fleet cannot switch the control off, and an agent with a rule of its own and no grant is held. A grant lifts the floor and nothing else: a tool a `deny_tool` names is still denied, one an `allow_tool` leaves out is still denied, and a cost or signal hold still holds. A grant on a target with no domain in it (`*`, `agent://*`, `agent://*/x`, `agent://ac*/x`) is refused at load, and an `allow_tool` on such a target is a restriction and grants nothing. A grant of one org does not reach another.

**What a person answers.** The hold runs after every other rule, so it turns an allow into a hold and changes no other verdict. Its reason names the floor, the tool and the agent, quoted and cut to length, because an agent id is whatever a caller wrote and the reason reaches a console. The approval carries the tool and target, and `hold_kind: no_grant` in its context so a console can say that a grant is what ends this for good. Only a token granted for that call lifts the hold (once, under the single-use default). Any other token holds again with the same reason and never denies, and a token that binds no call passes neither this rule nor a cost or signal hold on a call this rule would hold. An id with no `agent://` scheme is held and cannot be granted, and the reason says so. A decision under either field is never `cacheable`, a model call included, so behind TokenFuse each such decision reaches wardryx.

**The floor is the file's.** `PUT /v1/policies/{id}` refuses `when_no_grant` with a `400`, whatever its value: the store reads a policy with a decoder that drops what it does not know, so a rollback would silently take a stored floor away. `grant_tool` may be written through it, which is how to end a hold on a running box with no restart. The default lives in a file and not in the code so that a decision recorded before it replays as it was: the old version names the old rules. `serve` writes one line to its log at start, `wardryx: policy set loaded`, with the `policy_version`, the names of the floors and the archived file that holds the set, so an edit of the file leaves a trace. Nothing is written to the event bus for it: the shared registry has no start type for wardryx.

**The queue stays readable.** An agent repeating one call gets the row it already has: the same agent, run and call in one org, held in the same circumstances, is one pending approval, whichever rule held it, and the answer names it. In other circumstances it is a row of its own, up to 8 for one call; past them the hold is answered like one over the cap below. Past `WARDRYX_PENDING_PER_AGENT` pending approvals an agent's next hold of this kind adds no row: the verdict and the reason are the same, the answer has no `approval_id`, the decision is recorded with `queue_full`, and one warning line in the log, `wardryx: an agent reached its pending cap`, names the agent, its run and the limit once per process. An answered row frees its place. On Postgres the count is read in the statement that writes, so a burst can pass the limit by as many statements as run at that moment. Holds of other kinds are under no limit per agent, only the 8 rows per call.

**Before you enable it, ask what it would hold.** `wardryx replay -policy docs/examples/tool-hold.yaml` reads what your agents actually did and lists each agent and tool that would wait for a person (see [Replay](#replay-what-a-policy-change-would-have-done)). `wardryx check` says, per passport, which tools a floor leaves open. Do not use an enforcement point's shadow mode for this: wardryx does not know the mode, so every hold writes a row, about a call that went through.

**Named limits.** Under a static key the agent id is the caller's word, so a grant should carry `require_identity_source: [agent-token]`. Rolling back to a build before this one: take the floor out of the file first, because that build refuses a file with either key, and a closed enforcement point then refuses everything.

---

## OTLP export

`WARDRYX_OTLP_ENDPOINT` (or `-otlp-endpoint`) turns on one exported span per `/v1/decide` outcome -- allow, deny, or hold -- posted to `<endpoint>/v1/traces`. `internal/otel` builds the OTLP/HTTP-JSON payload directly (no OpenTelemetry SDK dependency), mirroring TokenFuse's own exporter (`crates/gateway/src/otel.rs`): small, hand-rolled, and a fire-and-forget POST from a background goroutine, so a slow or unreachable collector never adds latency to `/v1/decide` and a delivery failure is dropped silently, never surfaced to the caller.

Every decision belonging to one `run_id` shares a trace id (derived from `run_id` alone, SHA-256-based), so a run's `hold` followed later by an `allow` once approved shows up as one trace with two spans in Grafana/Datadog/Honeycomb, not two unrelated traces. Each span carries `wardryx.agent_id`, `wardryx.run_id`, `wardryx.decision`, and, when present, `wardryx.reason`, `wardryx.policy_version`, and `wardryx.tool_names`. The trace id derivation is Wardryx-internal, not shared with TokenFuse's own (Rust's hasher has no portable Go equivalent), so spans from the two services for the same `run_id` correlate today via the shared `run_id` attribute, not automatic trace grouping across services.

Empty (the default): zero cost, no goroutines, no allocation beyond the config read at startup -- identical to the exporter never having been added.

---

## Enforcement modes (at the PEP)

<div align="center">
<img src="docs/modes.png" alt="Three enforcement modes: off bypasses the PDP entirely, shadow decides and logs without ever blocking, enforce blocks on deny or hold; plus fail-open and fail-closed behavior when the PDP is unreachable" width="900">
</div>

Wardryx itself never acts: it is the enforcement point, TokenFuse's proxy or any MCP gateway calling `/v1/decide`, that chooses how much weight to give a decision. The pattern this stack follows has three modes at that call site, plus an explicit choice for what happens when Wardryx can't be reached at all.

| Mode | Behavior | Typical use |
|---|---|---|
| `off` | `/v1/decide` is never called; every action proceeds unchecked | local dev, a policy-free environment, or a service with no loaded policy |
| `shadow` | `/v1/decide` runs on every call and the result is recorded, but the action always proceeds | validate a new policy set against real traffic before it can ever block anything |
| `enforce` | a `deny` stops the call outright; a `hold` pauses it until a signed `approval_token` is presented | production: the PDP's decision is binding |

| If the PDP is unreachable | Behavior | Risk |
|---|---|---|
| fail-open | the enforcement point treats an unreachable Wardryx as `allow` | availability wins; an outage silently disables policy |
| fail-closed | the enforcement point treats an unreachable Wardryx as `deny` | policy wins; an outage blocks every governed action until Wardryx recovers |

This mirrors Wardryx's own stated defaults for its *own* availability: with no `-policy`/`WARDRYX_POLICY` configured, `serve` starts anyway and allows every request rather than refusing to start, an explicit, logged choice, not a silent one (see [Security](#security)). Approval tokens follow the same "explicit over implicit" rule: single-use by default since 1.0, so each granted token redeems exactly once before falling back to a fresh hold, and reuse for the full TTL (10 minutes) happens only when an operator sets `WARDRYX_APPROVAL_SINGLE_USE=false` (see [Stateless human-in-the-loop](#stateless-human-in-the-loop)).

---

## Components

Beyond the decision engine and the approval flow above, Wardryx ships:

1. **HTTP API** (`internal/api`): `POST /v1/decide`, `POST /v1/filter-tools` (experimental: `Decide`'s deny_tool and allow_tool rules applied to each offered tool alone, for a caller measuring what a policy would remove before anything enforces on the answer; see `compat/1.0.json`), `POST /v1/approvals/{id}/decide` (admin only), `POST /v1/approvals/{id}/withdraw` (the held agent, see [How a hold ends](#how-a-hold-ends)), `POST /v1/approvals/{id}/cancel-grant` (admin only, see [The grant is applied at the retry](#the-grant-is-applied-at-the-retry)), `GET /v1/approvals` (org-scoped), `GET /v1/status` (see [GET /v1/status](#get-v1status)), the admin-only `/v1/policies` policy-as-code routes (see [Policy-as-code](#policy-as-code)), `GET /healthz` (liveness) and `GET /readyz` (readiness, see [When the store is down](#when-the-store-is-down)). Bearer-key auth mirrors the Cloud plane's `key:org[:role]` convention (TokenFuse `crates/cloud/src/keys.rs`), reimplemented in Go for the same wire format, with an optional fourth segment naming the agents a key speaks for (see [Which agents a key speaks for](#which-agents-a-key-speaks-for)).
2. **Storage** (`internal/store`): Postgres via `pgx/v5` with an embedded, idempotent `schema.sql`, or an in-memory store when no DSN is configured. Both implementations satisfy the same `Store` interface.
3. **Events** (`source: wardryx`): optional NDJSON `agent-event` output (`WARDRYX_EVENTS_PATH`) via `agent-stack-go/event`: `policy_allow`, `policy_deny`, `approval_requested`, `approval_granted`, `approval_denied`, `approval_timeout` (an agent presenting an approval token whose window had already closed, so usually a human did decide and the agent came back late), `approval_unanswered` (a hold nobody decided, see [The hold nobody decided](#the-hold-nobody-decided)), `approval_expired` and `approval_withdrawn` (a hold closed by its lifetime or by its own agent, see [How a hold ends](#how-a-hold-ends)), `policy_updated` (a runtime `/v1/policies` write), and `agent_assertion_refused` (a request that named an agent its key may not speak for, refused with no decision; its `data` carries the `route`, the `asserted_agent_id` and `asserted_run_id`, the key's `org`, `role` and `key_fp`, and its `agent_id` is wardryx's own, never the agent it was made in the name of). Every decision event's `data` carries the `org` it was asked in. `approval_granted` and `approval_denied` carry `decided_by` (`key:` and the key's fingerprint), `key_fp`, and `decided_by_label` when the decision was sent with one. `policy_updated`'s `data` carries `action`, `policy_id`, `policy_version`, `policy_org` (the org of the policy written or removed, empty for one across orgs), `decided_by` (the organisation that made the write) and `key_fp`: the first 16 hex characters of SHA-256 over the bearer key that made it, so the record names the key without holding it. To match a `key_fp` to a key, run `printf %s "$KEY" | shasum -a 256 | cut -c1-16` on each candidate key. The key itself is never written to the event file or anywhere else. Events now carry the SPEC §6.5 `prev_hash` chain; verify a stream with `agent-conform -chain <file>`. `identity_mismatch` (a verified agent token names a different agent than the request; `data` names the `route`, the `asserted_agent_id`, the `token_subject`, the key's `org`, `role` and `key_fp`, and its `agent_id` is wardryx's own). **These are the types agent-passport SPEC 6.2 lists under `wardryx`, each at the severity the row gives it, and no other type is written onto the bus** (`scripts/bus-types-are-registered.sh`, invariant 50). A fact the row has no type for goes into the log: an agent reaching the pending cap, and the policy set a process starts under. 2.6.0 wrote those two as `approval_queue_full` and `policy_loaded`; 2.6.1 took both off the bus.
4. **OTLP export** (`internal/otel`): optional one-span-per-decision export to an OTLP/HTTP collector (`WARDRYX_OTLP_ENDPOINT`), see [OTLP export](#otlp-export).
5. **The error-budget signal** (`internal/sloburn`): optional, off unless `WARDRYX_SIGNAL_EVENTS` is set. Reads the quality plane's hash-chained event file and gives a decision one standing `slo_burn` signal for its agent, which a `hold_if_signal` rule can turn into a hold for a person; see [An error budget that puts an agent on hold](#an-error-budget-that-puts-an-agent-on-hold).
6. **CLI** (`cmd/wardryx`): `serve`, `check` (an offline dry-run over a directory of Agent Passports), `approvals` (list from Postgres), `replay` (put recorded decisions back to the engine, see [Replay](#replay-what-a-policy-change-would-have-done)), `version`.

---

## Architecture

```
cmd/wardryx/main.go     CLI: serve | check | approvals | replay | version
internal/policy         policy model, YAML/JSON loader, glob matcher, PolicyVersion
internal/pdp            Engine.Decide: the pure decision algorithm
internal/approval       approval_token minting/verification (HMAC-SHA256) + hold/decide orchestration
internal/store          Store interface; Postgres (pgx/v5, embedded schema.sql) + in-memory; approvals + policies
internal/api            net/http API: bearer auth, /v1/decide, /v1/approvals (decide, withdraw), /v1/policies, /healthz, /readyz; the hold TTL check
internal/passports      directory loader for the offline `check` command (agent-stack-go/passport)
internal/otel           OTLP/HTTP-JSON span export, one per /v1/decide outcome
internal/sloburn        reads the quality plane's event file for the slo_burn signal (read-only; outside the decision path)
internal/config         WARDRYX_* environment variables, read once at startup
```

Design principles, held as hard rules:

- **Deterministic decisions.** `pdp.Decide` is a pure function of the loaded policy set and the request. No LLM anywhere in the decision path.
- **Never an actor.** Wardryx returns a decision; it never calls a tool, never reaches a network destination, and never mutates anything on an agent's behalf.
- **Stateless approvals.** A hold never parks a connection or a goroutine. The proof of a later grant is a signed, self-contained token, not a stored session. wardryx may keep that token for its lifetime and present it itself; it checks it like any other.
- **Fail closed on missing security config.** With no Keyryx signer, no `WARDRYX_APPROVAL_SECRET` means no token can ever mint or verify: never an implicit "allow." With `WARDRYX_APPROVAL_SIGNER=keyryx`, a grant needs Keyryx to sign, and a grant that cannot be signed stays pending.
- **Policy writes never partially apply.** A `/v1/policies` write that would produce an invalid combined policy set is rejected before anything is persisted or the live `Engine` is touched -- the same "malformed policy is a hard error" rule the file path enforces, extended to runtime writes.

---

## Install

Build from source (Go 1.27+):

```sh
make build   # -> ./bin/wardryx
```

## Verify the image

Every image is signed keyless with Sigstore and carries a build-provenance
attestation and an SBOM. With `cosign` and `gh` installed:

```sh
cosign verify ghcr.io/taipanbox/wardryx:<tag> \
  --certificate-identity-regexp '^https://github.com/TAIPANBOX/wardryx/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/taipanbox/wardryx:<tag> -R TAIPANBOX/wardryx
```

Releases through v0.1.0 have none of this; v1.0.0 is the first tag to carry it, and every tag since does.

## Quick start

```sh
make build

# serve: HTTP policy decision API
# refuses to start with no WARDRYX_KEYS and no WARDRYX_ALLOW_DEVKEY: see the
# "Authentication" section below.
WARDRYX_ALLOW_DEVKEY=1 ./bin/wardryx serve -addr 127.0.0.1:8090          # loopback, in-memory store, no policy (allows everything)
WARDRYX_KEYS="$KEYS" ./bin/wardryx serve -addr :9000 -policy ./policies -db "$DSN" -events ./events.ndjson -otlp-endpoint http://localhost:4318

# check: offline dry-run over a directory of Agent Passports
./bin/wardryx check ./passports ./policies/finance.yaml
./bin/wardryx check -format json ./passports ./policies/finance.yaml

# approvals: list pending/decided approvals from Postgres, naming the tool call each one is about
./bin/wardryx approvals -db "$DSN"

# replay: what a candidate policy would have done to decisions already taken
./bin/wardryx replay -events ./events.ndjson -archive ./policy-archive
./bin/wardryx replay -events ./events.ndjson -archive ./policy-archive -policy ./policies/candidate.yaml

./bin/wardryx version
```

Run against the bundled fixtures:

```sh
make check   # offline dry-run over cmd/wardryx/testdata
make serve   # then curl -H "Authorization: Bearer devkey" localhost:8090/healthz
```

Example policy file (`policies/finance.yaml`):

```yaml
name: finance-guardrail
target: "agent://acme.example/finance/*"
deny_tool:
  - send_wire_transfer
  - delete_account
allow_domains:
  - payments.acme.example
require_human_above_usd: 500
max_steps: 40
deny_if_unattested: true
```

---

## Replay: what a policy change would have done

Editing a policy is a blind act. `wardryx replay` takes the decisions that
already happened and puts each recorded question back to the PDP, first
against the version it was decided under and then against a candidate set.

That first pass is what makes the second one worth anything. `Decide` is a
deterministic function of the loaded set and the request, so a recorded
question put back to the same set must return the same answer. A
counterfactual is offered only for the rows that reproduced; everything else
is counted and named.

```
Replayed 4 decision(s) from ./events.ndjson

  reproduced             4
  approval-decided       0
  approval-spent         0
  approval-refused       0
  not archived           0
  unreadable             0
  diverged               0

Against ./policies/candidate.yaml, 2 of 4 replayable decision(s) change:

  deny -> allow   agent://acme.example/finance/bot1  run r-egress
        was: domain "payouts.partner.example" is not allowed by policy "finance-guardrail"
        now: allowed: request satisfies all matched policy rules

  hold -> allow   agent://acme.example/finance/bot1  run r-costly
        was: estimated cost $420.00 exceeds policy "finance-guardrail" threshold $100.00
        now: allowed: request satisfies all matched policy rules
```

The six rows that are not a plain reproduction each mean something specific:

| row | meaning |
| --- | --- |
| `approval-decided` | the PDP held it and a human answered. The approval token is deliberately never recorded, so replay reaches the hold, not the answer, and the counterfactual is measured against the hold |
| `approval-spent` | the PDP held it again because the approval a human gave had already been used once (the single-use default since 1.0.0). Same hold as replay reaches, a reason only the unrecorded token explains; the counterfactual is measured against the hold, as for `approval-decided` |
| `approval-refused` | the PDP denied it because what the caller presented as an approval did not verify (expired, forged, bound to another agent, run or tool set). Replay presents nothing and reaches the hold; the counterfactual is measured against the hold, as for the two rows above |
| `not archived` | the policy version it names was never kept, so there are no rules to put the question to. Set `WARDRYX_POLICY_ARCHIVE` |
| `unreadable` | recorded before the emitter carried the decision input, so the question was never written down |
| `diverged` | replaying it against the version it itself names disagrees with the record. The record and this build no longer agree about the past, and the command exits non-zero |

A count of changes never appears without the count of decisions the run could
not examine: a change tally that silently omitted them would read as coverage
it does not have.

A candidate with `when_no_grant` also gets a table, per agent and tool, of what
would wait for a person, how often and when it last happened, so a grant can be
written before the floor is turned on. Every tool of a call is listed, not only
the first. `-format json` prints the same run for a program, with `would_hold`
beside `unexamined`, the decisions the run could not ask about: a report of
nothing over a history it could not read says nothing. The candidate is the file
given, so a grant written through the API is not in it unless it is copied there,
which errs toward reporting more.

```
Under ./candidate.yaml these tool calls would wait for a person (when_no_grant):
  CALLS   LAST                       TOOL                      AGENT
  12      2026-11-03T10:00:00Z       "fetch_url"               "agent://acme.example/agents/operator"
```

**It replays a decision, not the agent.** If a candidate turns a refusal into
an allowance, everything the agent would have done next is a world nothing
recorded. The honest question is aggregate: over this history, which decisions
would the candidate have taken differently.

### The archive's permissions

Replay is often run by a different account than the one the service runs as,
for example a console that shares a volume with it. The archive is written so
that account can read it: since 2.5.1 a directory this process creates is mode
`0750` and each file it keeps is `0640`. The group of the account the service
runs as can enter and read, no other account can, and only the owner can write.
The account that runs `wardryx replay` has to be in that group.

Anything that already exists is left as it is. An archive written by 2.5.0 or
earlier is `0700` and `0600`, is read exactly as before, and stays readable
only by its owner until the operator widens it:

```sh
chmod 0750 ./policy-archive && chmod 0640 ./policy-archive/*.json
```

A replay that cannot read a file counts the decision under `not archived`, with
the operating system's reason in the row's note.

## The record of a decision

When `WARDRYX_EVENTS_PATH` is set, every allow, deny and hold is written to the event file, and an allow or a hold is written before it is returned. `WARDRYX_RECORD_FAILMODE` says what happens when that write fails (invariant 40, decided 2026-10-18 for finding F-011 of the 2026-10-17 review):

- **`closed`, the default.** An allow or a hold whose record was not written is not returned. `/v1/decide` answers `503` with `{"error": "record_unavailable"}`. A single-use approval token redeemed for that allow stays spent, so a person grants again. A refused hold stays pending in the approval queue, where nothing waits on it.
- **`open`.** The allow or the hold is returned anyway, and `/readyz` answers `503` with `"record": "failing"` until a write succeeds again. The log carries one line when the record starts failing and one when it writes again.

A deny is returned whether or not its record was written. It starts no action, so refusing it would trade a known refusal for an unknown one. Any value of `WARDRYX_RECORD_FAILMODE` other than `open` is `closed`, and `serve` warns at startup when `open` is chosen.

Named limits: with no event file configured there is no record, so nothing can fail to be written. The records of approval grants and denials and of policy writes are still written fail-open: the approval's own row in the store is the durable record of a grant, and the allow that uses its token is refused under `closed` if its record cannot be written. `scripts/decision-record-is-checked.sh` reads the source to hold the two refusals in place; the tests in `internal/api` prove their behaviour.

## Configuration

Every `WARDRYX_*` variable is read once at process startup (`internal/config`), never per-request. Each `serve` flag falls back to its environment variable when the flag itself is left unset. The Default column is what applies when the variable is unset, and `TestReadmeEnvTableStatesTheDefaultsTheCodeUses` checks every cell against the code; `TestReadmeProseNeverContradictsTheCodeDefaults` holds the rest of this README to the same defaults.

| Variable | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `WARDRYX_ADDR` | `-addr` | `:8090` | Listen address; the default is every interface, and `make serve` passes `127.0.0.1:8090` |
| `WARDRYX_KEYS` | (none) | (empty) | `key:org[:role[:agents]],...` bearer keys; with no valid entry, `serve` refuses to start unless `WARDRYX_ALLOW_DEVKEY` is set (see below) |
| `WARDRYX_ALLOW_DEVKEY` | (none) | `false` | Explicit opt-in to the insecure dev key `devkey` -> `default`/`admin` when `WARDRYX_KEYS` has no valid entry; refused outright (not merely warned about) together with a non-loopback `-addr` |
| `WARDRYX_DB` | `-db` | (empty) | Postgres DSN; empty uses the in-memory store, and then approval state and the record of accepted DPoP proofs live in this process only, so a restart forgets them and a second instance does not share them |
| `WARDRYX_POLICY` | `-policy` | (empty) | Policy file or directory (YAML/JSON); empty allows every request |
| `WARDRYX_EVENTS_PATH` | `-events` | (empty) | NDJSON agent-event output path; empty disables events |
| `WARDRYX_POLICY_ARCHIVE` | - | (empty) | Directory keeping every policy set this process makes effective, named by its `policy_version`; empty disables it, and a decision recorded without it names a version nothing can produce later. A directory this process creates is mode `0750` and each file `0640`: its group can read it, which is what lets `wardryx replay` run under another account of the same group, and nobody else can. A directory or file that already exists is left as it is (see [the archive's permissions](#the-archives-permissions)) |
| `WARDRYX_APPROVAL_SECRET` | (none) | (empty) | HMAC key for v2 approval tokens; unset, a grant with no Keyryx signer fails closed and no v2 token verifies |
| `WARDRYX_APPROVAL_SINGLE_USE` | (none) | `true` | `true`, or any value that does not parse as a bool, makes each granted token allow exactly one `/v1/decide` call; only an explicit `false` keeps a token reusable for its full TTL (see [Stateless human-in-the-loop](#stateless-human-in-the-loop)) |
| `WARDRYX_APPROVAL_UNANSWERED_AFTER` | (none) | `15m` | How long a hold may sit undecided before one `approval_unanswered` event is raised for it; a Go duration; `0` turns the sweep off (see [The hold nobody decided](#the-hold-nobody-decided)) |
| `WARDRYX_APPROVAL_SIGNER` | (none) | (empty) | Where a granted approval token is signed: empty signs the HMAC token under `WARDRYX_APPROVAL_SECRET`; `keyryx` signs an ES256 token through Keyryx and needs `WARDRYX_KEYRYX_URL`; any other value refuses to start |
| `WARDRYX_KEYRYX_URL` | (none) | (empty) | The Keyryx custody endpoint an `ES256` approval signer calls: an `http` or `https` URL, or `unix:///path` for its socket |
| `WARDRYX_KEYRYX_CREDENTIAL_FILE` | (none) | (empty) | A file holding the bearer key wardryx presents to Keyryx over `http`; a socket needs none |
| `WARDRYX_AGENT_TOKEN_ISSUER` | (none) | (empty) | The exact `iss` of the agent tokens wardryx verifies. Setting it turns verification on, and then the other four settings are required, or the process refuses to start |
| `WARDRYX_AGENT_TOKEN_JWKS_URL` | (none) | (empty) | Where the key set for agent tokens is polled, an `http` or `https` URL (vouchryx publishes it). One of this and `WARDRYX_AGENT_TOKEN_JWKS_FILE` is required |
| `WARDRYX_AGENT_TOKEN_JWKS_FILE` | (none) | (empty) | A file holding the key set for agent tokens, re-read on each refresh. Used with, or instead of, the URL |
| `WARDRYX_AGENT_TOKEN_AUDIENCES` | (none) | (empty) | A comma-separated list of the audiences this wardryx accepts an agent token for. Required with the issuer |
| `WARDRYX_AGENT_TOKEN_REVOCATION_URL` | (none) | (empty) | An `http` or `https` URL for the revocation list, polled every `WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS` seconds. With none, no token is revoked by a list |
| `WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS` | (none) | `3` | How often the revocation list is polled, in whole seconds from 1 to 30. A revoked token is refused at the next poll, so this is the longest a revocation waits to take effect (a list older than a minute fails closed). Any other value refuses to start. The key set is polled every 30 seconds whatever this says |
| `WARDRYX_AGENT_TOKEN_DOOR_ORIGINS` | (none) | (empty) | The `scheme://host:port` origins of the doors whose DPoP proofs are accepted, comma-separated. Required with the issuer: a proof's `htu` must name one of them |
| `WARDRYX_AGENT_TOKEN_REQUIRE_PROOF` | (none) | (empty) | Unset requires a DPoP proof with every agent token (a missing proof is `403 agent_token_proof_required`); `0` turns that off, with a warning at startup |
| `WARDRYX_AGENT_TOKEN_PROOF_MAX_AGE_SECONDS` | (none) | `60` | How far a DPoP proof's `iat` may sit from now, either way. From 1 to 300 |
| `WARDRYX_APPROVER_JWKS` | (none) | (empty) | The file holding the JWK set of the console keys whose approval statements wardryx verifies. Unset, a statement in a decide is refused and every decision is recorded as the key that made it. Set, a decision with no verified statement is refused with `403 approver_statement_required` and its hold stays pending, unless `WARDRYX_ALLOW_KEY_APPROVALS=1`. Refused at start if the file does not read |
| `WARDRYX_ALLOW_KEY_APPROVALS` | (none) | `false` | Set to exactly `1`, it lets a decision with no verified approver statement be recorded as the bearer key that made it, while `WARDRYX_APPROVER_JWKS` is set. Each such decision is logged, and the start says so. With `WARDRYX_APPROVER_JWKS` unset it changes nothing |
| `WARDRYX_APPROVAL_V2_UNTIL` | (none) | (empty) | An RFC 3339 instant after which the HMAC tokens of earlier grants are refused; with Keyryx signing and no value, those tokens are refused from the start |
| `WARDRYX_SIGNAL_EVENTS` | (none) | (empty) | The quality plane's event file (verdryx's `VERDRYX_EVENTS_PATH`), read for the `slo_burn` signal of a decision (see [An error budget that puts an agent on hold](#an-error-budget-that-puts-an-agent-on-hold)). Empty reads nothing. A file that cannot be read does not stop the start: the signal is absent until it can be. The hash chain does not say who wrote the file and cannot see lines cut from its end, so make the file writable by the quality plane alone |
| `WARDRYX_PREVIEW_RECIPIENT` | (none) | (empty) | The console's public preview key, `hpke:<KEM id>:<base64url>`, as `wardryx preview-key` prints it. Set, a held tool call keeps a preview of its arguments sealed to this key until the hold is decided or `WARDRYX_PREVIEW_TTL` runs out (see [What a person is shown of a held call](#what-a-person-is-shown-of-a-held-call)). Unset, no preview is kept and a hold records its preview as `off`. Refused at start if it does not parse or names a KEM other than ML-KEM-768 with X25519 (`647a`) or X25519 (`0020`) |
| `WARDRYX_HOLD_TTL` | (none) | `24h` | How long a hold waits for a person before wardryx closes it as `expired`, with no token (see [How a hold ends](#how-a-hold-ends)). A Go duration from `1h` to `168h`, or `serve` refuses to start; there is no value that turns it off |
| `WARDRYX_GRANT_DELIVERY` | (none) | `retry` | How a granted tool call reaches its agent. `retry` keeps the signed token until it expires and applies it once when the agent repeats the same call; `token` keeps nothing, and the token has to be presented (see [The grant is applied at the retry](#the-grant-is-applied-at-the-retry)). Anything else refuses to start. With `WARDRYX_APPROVAL_SINGLE_USE=false` nothing is kept, whatever this says |
| `WARDRYX_PREVIEW_TTL` | (none) | `24h` | How long a sealed preview is kept for a hold nobody answers. A Go duration from `1m` to `168h`, or `serve` refuses to start. A decided hold's preview is deleted when it is decided, whatever this says |
| `WARDRYX_PENDING_PER_AGENT` | (none) | `20` | How many approvals an agent may have waiting in one org before a hold of `when_no_grant` adds no row (see [A tool call nothing grants](#a-tool-call-nothing-grants)). The verdict and the reason do not change. A whole number of at least 1, or `serve` refuses to start. Reads nothing with no floor |
| `WARDRYX_SIGNAL_EVENTS_MAX_AGE` | (none) | `48h` | How long after its time an event keeps signalling, a Go duration from `1m` to `720h`. The quality plane writes no event when a budget recovers, so a recovered agent stays on hold for up to this long after its last event. Set without `WARDRYX_SIGNAL_EVENTS`, or outside that range, `serve` refuses to start |
| `WARDRYX_OTLP_ENDPOINT` | `-otlp-endpoint` | (empty) | OTLP/HTTP endpoint for decision spans (see [OTLP export](#otlp-export)); empty disables it |
| `WARDRYX_RECORD_FAILMODE` | (none) | `closed` | What an allow or a hold does when its record cannot be written: `closed` refuses it (503 `record_unavailable`), `open` returns it and `/readyz` answers 503 with the record named as failing; any value other than `open` is `closed` (see [The record of a decision](#the-record-of-a-decision)) |

The `[:role]` segment of a `WARDRYX_KEYS` entry is one of `admin` (every endpoint, including `POST /v1/approvals/{id}/decide`, for its own org), `cross-org-admin` (every endpoint, for every org), `pep` (an enforcement point: `/v1/decide`, `/v1/filter-tools`, `POST /v1/approvals/{id}/withdraw` for the agents it speaks for, and what a viewer reads) or `viewer` (`GET /v1/approvals` and `GET /v1/status`), and defaults to `admin` when the segment is omitted. The `[:agents]` segment is everything after the third colon: agent patterns separated by `|`, in a policy `target`'s glob syntax, for example `gw-secret:acme:pep:agent://acme.example/*|agent://ops.acme.example/runner`.

### Authentication

`serve` fails closed: with no valid `WARDRYX_KEYS` entry and no `WARDRYX_ALLOW_DEVKEY` opt-in, it refuses to start rather than either authenticating nobody silently or, as it did before this section was written, installing the built-in `devkey` -> `default`/`admin` credential on whatever address `-addr` bound (every interface, by default). Set `WARDRYX_KEYS` to a real `key:org[:role]` spec for anything but a local run, or set `WARDRYX_ALLOW_DEVKEY=1` for a local, loopback-only development run (`make serve` does exactly this, binding `127.0.0.1:8090`). The devkey fallback together with a non-loopback bind is refused outright rather than warned about, since that pairing is precisely what let a self-labelled pod turn a policy `deny` into `allow` in this stack's own history.

### Which agents a key speaks for

The `agent_id` of a `/v1/decide` or `/v1/filter-tools` request is bound to the key that asks. A request naming an agent outside the key's allowance is a `403` that echoes nothing it was sent, with no decision, no hold and no approval token read or spent, and one `agent_assertion_refused` event. The rule:

- A key whose entry lists agents speaks for exactly the agents its patterns match, whatever its role.
- An unlisted `cross-org-admin` key speaks for any agent.
- An unlisted `pep` or `admin` key speaks for any agent of its own org. The enforcement point authenticated the agent before it asked, and an admin can rewrite the rules that decide, so binding either buys nothing within its org. Wardryx knows which agents are an org's only when every key in `WARDRYX_KEYS` belongs to one org, where every agent is; with more than one org, such a key speaks for no agent until its entry lists the agents of its org.
- An unlisted `viewer` key speaks for no agent.

The same "one org" reading decides who is allowed across orgs: a `cross-org-admin` key, and, when every key belongs to one org, that org's `admin`, since there is no other org to cross into. A `cross-org-admin` key does not count as an org of its own, so adding one never turns a one-org deployment into a multi-org one. `serve` prints, at start, every key that speaks for no agent (by fingerprint) and, with more than one org, that admins are confined to their org.

**What an existing deployment changes.** A key the enforcement point uses (TokenFuse's gateway and its MCP broker, scopyx) and that carries the `viewer` role today must carry `pep`, or every `/v1/decide` it asks is a `403`: `gw-secret:default:viewer` becomes `gw-secret:default:pep`. An `admin` key, the local `devkey`, and an entry that already uses `pep` keep working unchanged in a one-org deployment. A deployment with more than one org lists, on every `pep` and `admin` key that asks for agents, the agents of its org.

---

## Testing

```sh
make test        # go test ./...
make test-race   # go test -race ./...
make lint        # go vet + staticcheck + gofmt check
make test-integration   # tests on a real Postgres (store, proof record, built binary); needs DATABASE_URL
```

CI runs two more gates that have no local `make` target: `govulncheck ./...` (known-vulnerability
scanning against the Go vulnerability database) and `gosec ./...` (static analysis for common Go security
mistakes), both in the `security` job in `.github/workflows/ci.yml`.

CI also measures statement coverage on every run and holds it against `.coverage-floor`, a ratchet
that only rises (the target is 90%; the check is `scripts/coverage-floor.sh`). Two scheduled workflows
run weekly on standard GitHub runners: `vulnscan.yml` (`govulncheck`, so a new advisory is caught
without a push) and `mutation.yml` (gremlins mutation testing of the product code, measured and not
gated).

`Decide` is checked against a reference model of its rules, written apart from it (`internal/pdp/model_test.go`): 60,000 random questions per run, compared on the verdict, the rule, the policy and every flag, with every rule deciding at least fifty of them. The decision engine's table tests (`internal/pdp/pdp_test.go`) cover every rule and its boundary: allow; deny on a denied tool, on an unattested agent, at and over `max_steps`, and on a domain outside `allow_domains`; the empty-`domains` no-op; hold over `require_human_above_usd`; allow with a valid approval token; deny with an expired or wrong-binding one; and `deny_above_usd` as a hard ceiling that a cleanly-verifying token still cannot cross and that fires before the hold. Separate suites pin the normalization traps (a `deny_tool` entry matched whatever the case or trailing whitespace, an `attestation_method` of `none`, `NONE`, `n/a` or a bare space treated as unattested), the `cacheable` rule field by field, `PolicyVersion` stability, and the offline `check` path. The typed-signal suites (`internal/pdp/signal_test.go`, `internal/policy/signal_test.go`, `internal/replay/signals_test.go`, `internal/api/signals_test.go`) hold a signal to adding a hold and nothing else, over two hundred seeded random policies as well as by case, and hold the record and the replay to what a decision actually read. The floor suites (`internal/pdp/no_grant_test.go`, `internal/policy/no_grant_test.go`, `internal/replay/no_grant_test.go`, `internal/api/no_grant_test.go`) hold a restriction to never lifting a hold, over two hundred seeded random policies as well as by case, hold every reason sentence word for word, and hold the queue to one row per call. The allow-list suites (`internal/pdp/allow_tool_test.go`, `internal/policy/allow_tool_test.go`, `internal/replay/allow_tool_test.go`, `internal/api/allow_tool_test.go`) hold `allow_tool` to its one-sided failures: a renamed tool, an empty or blank list, two lists that must intersect, and a tool call that names a tool the list leaves out.

---

## Security

Wardryx is itself a security-relevant component, so a few of its own defaults are worth stating plainly:

- With no `-policy`/`WARDRYX_POLICY` configured, `serve` starts anyway and allows every request (an explicit, logged choice, not a silent one).
- With no `-db`/`WARDRYX_DB` configured, approval state lives only in process memory and is lost on restart.
- A malformed policy file is a **hard error**: `serve` and `check` refuse to start rather than silently loading a smaller rule set than intended.
- With no Keyryx signer, `WARDRYX_APPROVAL_SECRET` unset fails every mint and verify closed; there is no fallback to an unsigned or always-valid token. With `WARDRYX_APPROVAL_SIGNER=keyryx`, a grant is signed by Keyryx and verifies from a key set wardryx caches, so the secret is needed only for HMAC tokens still inside their deadline.
- Unless `WARDRYX_GRANT_DELIVERY` is `token`, the database, or this process's memory without one, holds the token of a granted tool call until it is used, cancelled or expired, 10 minutes at most. A token opens one call of one agent and run, through a key that speaks for that agent.
- Single-use approval tokens (the default since 1.0) with no `-db`/`WARDRYX_DB` are only enforced within that one process, not across multiple wardryx instances sharing the load; `serve` warns about this combination at startup rather than silently giving weaker guarantees than the name implies.
- The record of accepted DPoP proofs has the same split. With `WARDRYX_AGENT_TOKEN_ISSUER` set and no `-db`/`WARDRYX_DB`, a restart forgets it and each other instance accepts a proof once more within its window, at most 300 seconds; `serve` warns at startup. With a database it is shared, every instance must run a build that shares it, and an outage of that database refuses every decide that carries a proof, because a proof nobody could check for replay may be a replay.
- `/v1/policies` grants whoever holds an admin bearer key the ability to change enforcement rules at runtime, same trust level `/v1/approvals/{id}/decide` already requires -- there is no separate, narrower role for policy management. A leaked admin key is a policy-tampering risk, not just an approvals-tampering one. With more than one org it is confined to its org's policies and approvals; a `cross-org-admin` key is not.
- A request can no longer name any agent it likes: the agent is bound to the key (see [Which agents a key speaks for](#which-agents-a-key-speaks-for)). `chain_proven` and `attestation_method` are still the enforcement point's word, believed as before.

---

## Status

- [x] Declarative policy model (YAML/JSON, `agent://` glob targeting, stable `PolicyVersion`)
- [x] Deterministic decision engine: `deny_tool`, `allow_tool`, `allow_models`, `deny_if_unattested`, `max_steps`, `allow_domains`, `require_human_above_usd`, `deny_above_usd` (a hard ceiling no approval can cross), the chain rules (`max_chain_depth`, `require_root_principal`, `deny_if_chain_unproven`) and `hold_if_signal`
- [x] Typed risk signals: `/v1/decide` takes caller-supplied `signals` and a `tool_call`, and `hold_if_signal` can add a hold and never a deny; with `when_absent: hold` it also holds a tool call that arrived with no signal, lifted only by an approval of that call (see [Typed risk signals](#typed-risk-signals))
- [x] Error budget on hold (optional): with `WARDRYX_SIGNAL_EVENTS` set, wardryx reads the quality plane's event file and adds a standing `slo_burn` signal to an agent's decisions, which a `hold_if_signal` rule can turn into a hold for a person; off by default, a signal only holds, the caller cannot remove it, and a file that cannot be believed leaves it absent for `when_absent` to decide (see [An error budget that puts an agent on hold](#an-error-budget-that-puts-an-agent-on-hold))
- [x] A tool call nothing grants (optional): `when_no_grant: hold` in a policy file holds a tool call for a person until a `grant_tool` or an `allow_tool` on a pinned trust domain names the tool; model calls pass, a restriction never lifts the hold, the floor is file-only, and the queue keeps one row per call and a bound per agent (see [A tool call nothing grants](#a-tool-call-nothing-grants))
- [x] Model allow-list: `allow_models` names the models a policy's agents may use, and a model call naming any other model, or none, is denied; tool calls and egress checks are not judged, and no decision under a list is cacheable (see [Decision engine](#decision-engine))
- [x] Keys bound to what they decide for: a `WARDRYX_KEYS` entry may list the agents it speaks for, the approver recorded is the deciding key unless a console statement names the person, and a policy may carry an `org` that confines it to that org's decisions (see [Which agents a key speaks for](#which-agents-a-key-speaks-for))
- [x] Identity source: `/v1/decide` takes an optional `identity_source` (how the enforcement point knew the agent), and a policy's `require_identity_source` denies a request whose source it does not list; a request that sends none is `none` (see [Decision engine](#decision-engine))
- [x] Agent token verified by wardryx (optional): with `WARDRYX_AGENT_TOKEN_ISSUER` set, wardryx verifies an agent's own token and the DPoP proof sent with it, rather than trusting the enforcement point's word for who the agent is (see [Decision engine](#decision-engine))
- [x] Proof record shared across instances: with `-db`/`WARDRYX_DB` set, a DPoP proof accepted by one instance is refused by every other and after a restart, and a record that cannot be asked refuses the proof (see [Decision engine](#decision-engine))
- [x] Approvals that name the person (optional): with `WARDRYX_APPROVER_JWKS` set, a grant or a denial may carry a statement the console signed, and the approval records that person rather than the key; with a key set, a decision with no statement is refused unless `WARDRYX_ALLOW_KEY_APPROVALS=1` (see [Stateless human-in-the-loop](#stateless-human-in-the-loop))
- [x] Record failure mode: with `WARDRYX_EVENTS_PATH` set, an allow or a hold whose record cannot be written is refused with `503 record_unavailable` unless `WARDRYX_RECORD_FAILMODE` is `open`, which returns it; `/readyz` answers 503 while a record write is failing (see [The record of a decision](#the-record-of-a-decision))
- [x] Approval tokens signed by Keyryx (optional): with `WARDRYX_APPROVAL_SIGNER=keyryx` a grant is signed by a key Keyryx holds and the token verifies from a cached key set, so a party that can verify an approval cannot mint one; `WARDRYX_APPROVAL_V2_UNTIL` ends the HMAC tokens of earlier grants (see [Stateless human-in-the-loop](#stateless-human-in-the-loop))
- [x] Approvals bound to the tool call: a hold made for a request carrying a `tool_call` records its name and target, and the granted token carries a digest of them, so an approval for one call is refused for any other (see [Stateless human-in-the-loop](#stateless-human-in-the-loop))
- [x] A granted tool call is applied when the agent repeats it: the signed token is kept for its lifetime, checked like a presented one and used once; an admin can cancel it, and `WARDRYX_GRANT_DELIVERY=token` keeps nothing (see [The grant is applied at the retry](#the-grant-is-applied-at-the-retry))
- [x] Stateless human-in-the-loop: signed approval tokens (HMAC, or ES256 through Keyryx), configurable TTL, single-use redemption by default, switchable off with `WARDRYX_APPROVAL_SINGLE_USE=false`
- [x] HTTP API: `/v1/decide`, `/v1/approvals/{id}/decide`, `/v1/approvals`, `/v1/policies` (admin policy-as-code, see [Policy-as-code](#policy-as-code)), `/healthz` (liveness), `/readyz` (readiness: reads the store, see [When the store is down](#when-the-store-is-down)), bearer-key auth with org/role scoping
- [x] Storage: Postgres (`pgx/v5`, embedded schema) and in-memory, behind one `Store` interface; approvals and policy-as-code documents
- [x] `agent-event` NDJSON output (`policy_allow` / `policy_deny` / `approval_requested` / `approval_granted` / `approval_denied` / `approval_timeout` / `approval_unanswered` / `approval_expired` / `approval_withdrawn` / `policy_updated` / `agent_assertion_refused` / `identity_mismatch`): the row SPEC 6.2 gives wardryx, and nothing else
- [x] A hold ends by a person's decision, by its lifetime (`WARDRYX_HOLD_TTL`, default 24h, closed as `expired`) or by its own agent (`POST /v1/approvals/{id}/withdraw`, closed as `withdrawn`); an admin key cancels nothing
- [x] Unanswered-approval sweep: one `approval_unanswered` per hold nobody decided (`WARDRYX_APPROVAL_UNANSWERED_AFTER`, default 15m), which reports and never decides
- [x] CLI: `serve`, `check` (offline dry-run), `approvals`, `replay`, `version`
- [x] OTLP exporter: one span per `/v1/decide` outcome to `WARDRYX_OTLP_ENDPOINT`/`-otlp-endpoint`, fire-and-forget, no-op when unset (`internal/otel`)
- [x] Policy-as-code admin API (`/v1/policies`, this repo's side): file-loaded policies stay a permanent floor, store-managed policies layer on top, validate-then-apply, live-swapped with no restart
- [x] Policies as code via terraform-provider-taipan: the `taipan_wardryx_policy` Terraform resource (that repo's side) drives the API above -- create/update/read/delete, live-verified against a running Wardryx instance including drift detection and destroy

## License

[Apache-2.0](./LICENSE).

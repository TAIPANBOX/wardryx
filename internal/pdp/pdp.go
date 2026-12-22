// Package pdp is Wardryx's decision engine: the Policy Decision Point that
// decides whether one operator-owned agent may take one action.
//
// Decide is a pure function of (loaded policy set, approval secret,
// request): it never performs an action, never calls out to a model, and
// never touches storage or the network. Given the same Engine and the same
// DecideRequest, it always returns the same DecideResponse. That
// determinism is deliberate and matches Idryx's rule for its own detection
// path: an authorization decision has to be auditable and reproducible, so
// an LLM never appears anywhere in it.
//
// Decide alone cannot create a pending approval row (it has no storage
// access by design), so a "hold" response leaves ApprovalID empty. The
// caller -- internal/api's /v1/decide handler -- is the one that calls
// internal/approval.Request to persist the hold and stamps the resulting
// ApprovalID onto the response before returning it.
//
// A request over a matched policy's cost threshold resolves three ways: no
// ApprovalToken presented resolves to Hold (the normal, expected path: go
// get a human to grant one); a valid ApprovalToken resolves to Allow; a
// *presented but invalid* token (expired, forged, bound to a different
// agent/run/tool-set, or presented against an EstCostUSD higher than the
// ceiling it was actually granted for) resolves to Deny rather than falling
// back to Hold -- a stale or mismatched credential is a stronger signal
// that something is wrong than simply not having approval yet, so it is
// rejected outright instead of silently being treated the same as the
// no-token case.
package pdp

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/TAIPANBOX/agent-stack-go/v2/chain"
	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/policy"
)

// Decision values for DecideResponse.Decision.
const (
	Allow = "allow"
	Deny  = "deny"
	Hold  = "hold"
)

// ReasonApprovalSpent is the reason on a Hold that internal/api substitutes
// for the Allow a valid approval_token just earned, when the token had
// already been redeemed once under WARDRYX_APPROVAL_SINGLE_USE. It lives
// here, beside the verdicts, because two packages must agree on it byte for
// byte: internal/api writes it into the recorded decision, and
// internal/replay reads it back to tell this hold from a divergence. The
// token itself is never recorded (invariant 15), so this sentence is the
// only trace the record keeps of why the hold happened.
const ReasonApprovalSpent = "approval_token was already redeemed once under WARDRYX_APPROVAL_SINGLE_USE; a new approval is required"

// ReasonApprovalRefused is the fixed part of the reason on a Deny produced
// by a presented approval_token that failed verification (expired, forged,
// bound to another agent, run or tool set): Decide writes it after the
// threshold sentence and before the verifier's own error in parentheses.
// Same contract as ReasonApprovalSpent, for the same reason: the token is
// never recorded, so this phrase is what tells internal/replay that the
// recorded deny was the credential's doing and not the policy's.
const ReasonApprovalRefused = "presented approval_token is invalid"

// HoldKindNoGrant is DecideResponse.HoldKind on a decision rule 15 reached: a tool
// call the floor holds because nothing grants it. internal/api stamps it on the
// approval as hold_kind, so a person is told what ends the hold for good, and
// reads it to keep such a hold to one row per call (invariant 48).
const HoldKindNoGrant = "no_grant"

// DecideRequest describes one action an agent is about to take, submitted
// to POST /v1/decide.
type DecideRequest struct {
	// AgentID is the requesting agent's agent:// URI. Matched against each
	// loaded policy's Target glob.
	AgentID string
	// Org is the organisation the decision is asked in: the org of the bearer
	// key that asked (internal/api sets it from the authenticated principal,
	// never from the body). A policy with an org governs only the decisions
	// asked in that org; one without applies across orgs (policy.Set.MatchIn).
	// Empty, as the offline check asks, reads the policies with no org only.
	Org string
	// RunID identifies the run this action belongs to. Part of the
	// approval_token binding.
	RunID string
	// OnBehalfOf is the request's delegation chain, root-first
	// (agent-passport SPEC §5), if the agent is acting for another
	// principal. When present it must be a valid chain (acyclic, within
	// chain.MaxDepth, every entry an agent:// or user:// URI): Decide
	// denies outright on an invalid chain, independent of any policy.
	OnBehalfOf []string
	// ToolNames are the tools this action would invoke. Checked against
	// every matched policy's DenyTool.
	ToolNames []string
	// Domains are the network destinations this action's declared tools
	// would reach (already-extracted hostnames, e.g. "api.example.com").
	// Checked against every matched policy's AllowDomains. Empty means the
	// caller declared no domains for this action, which imposes no
	// restriction: Decide only restricts domains the caller actually
	// declares, it never invents one to check.
	Domains []string
	// Steps is the run's accumulated step count so far -- how many prior
	// actions on this run have already gone through, not counting the
	// action this request is deciding (a run's first action reports 0).
	// Checked against every matched policy's MaxSteps: Decide denies once
	// Steps reaches or exceeds MaxSteps, so exactly MaxSteps actions are
	// ever let through before the rule starts firing.
	Steps int
	// Model is the model this call names. Checked against every matched
	// policy's AllowModels (rule 9) when the request is a model call: it
	// carries no ToolCall and ModelAbsent is false. Recorded with every
	// decision either way.
	Model string
	// ModelAbsent says the caller sent no model at all, which is how a
	// decision that is not about a model call arrives (scopyx's egress checks
	// send agent, run and domains only). allow_models does not judge such a
	// request. A caller that sends the model empty is making a model call that
	// names none, and a list refuses it. The zero value, false, is the stricter
	// reading, so a Go caller that never sets it is judged.
	ModelAbsent bool
	// EstCostUSD is the action's estimated cost. Checked against every
	// matched policy's RequireHumanAboveUSD.
	EstCostUSD float64
	// AttestationMethod is the agent's current attestation method (e.g.
	// "spiffe-svid"), or "" / "none" for no live attestation. Checked
	// against every matched policy's DenyIfUnattested.
	AttestationMethod string
	// IdentitySource is how the enforcement point knew the agent:
	// policy.IdentitySourceAgentToken when it verified an agent token at its own
	// door, policy.IdentitySourceClientKey for a static key, and
	// policy.IdentitySourceNone for neither, which is also what an absent value
	// means. Checked against every matched policy's RequireIdentitySource (rule 8).
	// The caller reports it and wardryx does not verify it: the trust boundary is
	// the one ChainProven and AttestationMethod have. Any value that is not one of
	// the three counts as none.
	IdentitySource string
	// ChainProven says the enforcement point VERIFIED the delegation proof
	// on this request (agent-passport SPEC 5.2) before calling.
	//
	// This service does not verify it and must not. Verification is a library
	// call at the enforcement point (agent-stack-go/delegation): wardryx
	// decides at a 3.2 ms p50 and audits every decision, and a signature check
	// per decision taxes every decision in the estate. What arrives here is a
	// FACT somebody else established.
	//
	// So the trust boundary is the same one AttestationMethod already has: a
	// caller that lies about this is believed. That is not a weakness of this
	// field, it is where the boundary is, and it is why the enforcement points
	// verify rather than assert.
	ChainProven bool
	// ApprovalToken, if non-empty, is presented as proof that a human
	// already approved this exact (agent_id, run_id, tool-set) after an
	// earlier hold, and, when that hold's request carried a ToolCall, that
	// exact call (CLAUDE.md invariant 28). A valid token turns what would be a
	// "hold" into an "allow".
	ApprovalToken string
	// Signals are typed facts about this request that somebody else
	// established before calling (see Signal).
	Signals []Signal
	// ToolCall is the concrete call this request is about to make, when the
	// enforcement point knows it. Decide reads its Name in rules 2 and 3
	// (deny_tool and allow_tool), and in rules 14 and 15 whether it is present at
	// all: a hold_if_signal rule with when_absent: hold holds a tool call that came
	// with no signal of its name, and never a request without one; that hold's
	// reason names the call and says whether its arguments were truncated. The
	// floor (when_no_grant) judges a request that carries one and no other. It
	// never reads the arguments: the decision record leaves them out, and they
	// are digested only to verify an approval token bound to the call.
	ToolCall *ToolCall
}

// DecideResponse is the PDP's verdict.
type DecideResponse struct {
	// Decision is one of Allow, Deny, or Hold.
	Decision string
	// PolicyVersion is the loaded policy set's PolicyVersion at decision
	// time, so callers can correlate a decision with the exact rule
	// generation that produced it.
	PolicyVersion string
	// Reason explains, in one sentence, which rule fired (or that none
	// did).
	Reason string
	// ApprovalID is set by the caller (internal/api), not by Decide
	// itself, when Decision is Hold and a pending approval was created for
	// it. Empty on Allow and Deny, and empty on the value Decide itself
	// returns.
	ApprovalID string
	// ApprovalTokenRequired reports whether this action is gated by human
	// approval at all -- true whenever the estimated cost exceeds a matched
	// policy's require_human_above_usd threshold, a matched policy's
	// hold_if_signal rule is satisfied, or a matched when_no_grant holds a tool
	// call nothing grants, whether or not a valid
	// token ultimately satisfied it. False when no cost rule was ever
	// reached (e.g. a deny fired first) or no matched policy sets a
	// threshold. It is also false when a matched policy's deny_above_usd
	// hard ceiling is what denied the request: that rule runs before
	// require_human_above_usd and is never approvable in the first place,
	// so it counts as "a deny fired first," not as an approval gate that
	// went unsatisfied.
	//
	// Decision == Allow && ApprovalTokenRequired uniquely identifies an
	// allow produced by redeeming a valid token (the only path that can
	// set this field and still return Allow): the caller (internal/api)
	// uses exactly that combination, under WARDRYX_APPROVAL_SINGLE_USE, to
	// decide whether to additionally consult store.Store.TryRedeem and
	// possibly downgrade this Allow to a fresh Hold. Decide itself stays
	// storage-free either way; it never performs that check.
	ApprovalTokenRequired bool
	// HoldKind says which gate stood in the way when that is the floor:
	// HoldKindNoGrant on a hold rule 15 produced and on the allow a valid token
	// earned there, so a token spent a second time keeps the kind on the fresh
	// hold internal/api substitutes. Empty for every other decision. It is not
	// part of the wire response and no rule reads it.
	HoldKind string
	// RequirePreview is set when the request carries a tool call and a matched
	// policy sets require_preview: a grant of this hold must come from a
	// person who was shown the call's arguments (invariant 51). Computed once,
	// before any rule runs, like Cacheable. No rule reads it and it changes no
	// verdict; internal/api records it in the hold and reads it at the grant.
	// It is not part of the wire response.
	RequirePreview bool
	// Cacheable reports whether this decision is a pure function of
	// (agent_id, tool set), independent of any per-request value such as
	// Steps, Domains, or EstCostUSD. True when no policy matched by
	// AgentID sets MaxSteps, AllowDomains, AllowTool, RequireHumanAboveUSD,
	// DenyAboveUSD, WhenNoGrant or GrantTool -- the fields Decide checks against
	// per-request state, AllowTool with the name of the tool call, the floor with
	// the tool call itself -- or when no policy matched at
	// all. A request that carries a tool call is not True under a matched
	// DenyTool either, since rule 2 reads the call's name, which lies outside
	// the agent and tool set. False whenever a matched policy sets any of those
	// five, even if the rule that actually produced this Decision was something
	// else entirely (e.g. DenyTool): a
	// later call against the same agent and tool set could still resolve
	// differently once Steps, Domains, or EstCostUSD change, so the
	// decision as a whole is never safe to reuse, regardless of which rule
	// happened to fire this time. Independent of Decision -- a cacheable
	// decision can be Allow, Deny, or Hold alike -- and computed before any
	// rule runs, so it covers every return path uniformly.
	//
	// Intended for an enforcement point's own decision cache (e.g. the
	// TokenFuse gateway's) to gate what it stores: a decision with
	// Cacheable false must never be served again from that cache, only
	// ever re-decided.
	//
	// Cacheable true does not by itself make (agent_id, tool-set hash)
	// a safe cache key. TokenFuse's gateway learned this the hard way
	// (2026-07-11, fixed in PR #110): a deny_if_unattested decision is
	// Cacheable (attestation_method is not one of the per-request values
	// requestSpecific checks), but attestation_method itself is NOT
	// stable call-to-call for a fixed agent_id/tool-set -- the same
	// agent can present attestation on one call and none on the next.
	// A cache keyed on (agent_id, tool-set hash) alone let an
	// unattested request inherit a recently-attested cached Allow,
	// silently defeating deny_if_unattested. Any enforcement point
	// fronting /v1/decide with its own cache MUST fold
	// attestation_method into its key, regardless of Cacheable; see
	// requestSpecific's doc comment below for the same warning from
	// the other side of this contract.
	Cacheable bool
}

// Engine evaluates DecideRequests against one compiled policy.Set. Its
// policy set can be swapped at runtime (see SetPolicies), so Engine itself
// carries mutable state -- but that state is a single atomic.Pointer, never
// mutated in place, so Engine remains safe for concurrent use by many
// goroutines: exactly how the HTTP API uses it, one Engine serving many
// concurrent /v1/decide calls, with policy-as-code updates (internal/api's
// admin policy routes) swapping the pointer underneath them.
type Engine struct {
	policies  atomic.Pointer[policy.Set]
	approvals approval.Keys
}

// New returns an Engine over policies, using approvalSecret (may be nil) to
// verify any approval_token presented in a DecideRequest: a v2 token under it,
// and nothing else until WithApprovalKeys sets more. A nil policies is treated
// as policy.Empty(): every request falls through to Allow.
func New(policies *policy.Set, approvalSecret []byte) *Engine {
	if policies == nil {
		policies = policy.Empty()
	}
	e := &Engine{approvals: approval.Keys{Secret: approvalSecret, V2: approval.V2Rule{Accepted: true}}}
	e.policies.Store(policies)
	return e
}

// PolicyVersion returns the Engine's currently loaded policy set's
// PolicyVersion.
func (e *Engine) PolicyVersion() string { return e.policies.Load().Version() }

// CurrentSet returns the policy.Set in force right now. A Set is immutable
// after Compile and safe for concurrent readers, so this hands out the
// pointer rather than a copy; a caller that wants a different set compiles
// one and calls SetPolicies. It exists so a caller outside the decision path
// can archive what is in force without reaching into the Engine's internals.
func (e *Engine) CurrentSet() *policy.Set { return e.policies.Load() }

// SetPolicies atomically replaces the Engine's policy set. Every /v1/decide
// call that starts after this returns observes the new set; a call already
// in flight keeps evaluating against whichever set it loaded when it
// started (see Decide) -- a swap never produces a decision evaluated
// against a half-old, half-new mix of rules. A nil policies is treated as
// policy.Empty(), matching New.
func (e *Engine) SetPolicies(policies *policy.Set) {
	if policies == nil {
		policies = policy.Empty()
	}
	e.policies.Store(policies)
}

// Decide evaluates req against the Engine's policy set, in this order:
//  1. an invalid on_behalf_of delegation chain denies, independent of any
//     policy;
//  2. a requested tool in a matched policy's deny_tool denies, the name of
//     tool_call included;
//  3. a requested tool that a matched policy's allow_tool does not list
//     denies. The requested tools are the tool list and the name of
//     tool_call, and every matched allow_tool must list the tool, so two
//     allow-lists intersect and a policy with none adds no restriction;
//  4. a matched policy's max_chain_depth, exceeded by the length of
//     req.OnBehalfOf, denies;
//  5. a matched policy's require_root_principal, with a chain whose root is
//     not one it names, denies;
//  6. a matched policy's deny_if_chain_unproven, with req.ChainProven
//     false, denies;
//  7. a matched policy's deny_if_unattested with no live attestation
//     denies;
//  8. a matched policy's require_identity_source, which does not list
//     req.IdentitySource, denies; every matched list must name the source, so
//     two lists intersect, and a policy with none adds no restriction;
//  9. a model call whose req.Model a matched policy's allow_models does not
//     name denies, a blank model included. Every matched allow_models must
//     name it, so two lists intersect; a policy with none adds no
//     restriction, and a request with a tool call or no model sent is not a
//     model call and is not judged;
//  10. a matched policy's max_steps, reached or exceeded by req.Steps,
//     denies;
//  11. a matched policy's allow_domains, missing an entry from req.Domains,
//     denies;
//  12. a matched policy's deny_above_usd, exceeded by EstCostUSD, denies
//     outright: this is a hard ceiling, not an approval gate, so no
//     ApprovalToken -- however validly minted -- is even inspected, unlike
//     rule 13 below;
//  13. a matched policy's require_human_above_usd, exceeded by EstCostUSD,
//     resolves to Hold, unless a valid ApprovalToken was presented (then
//     Allow) or an *invalid* one was presented (then Deny). A valid token
//     that names no call counts as none when rule 14 would hold the call on an
//     absent signal, and this rule holds;
//  14. a matched policy's hold_if_signal, satisfied by one of req.Signals,
//     or, under when_absent: hold, by a tool call that carries no signal of
//     its name, resolves to Hold, unless a valid ApprovalToken was presented
//     (then Allow; for a hold on an absent signal only a token bound to the
//     call is valid); an invalid token holds, it never denies;
//  15. a tool call under a matched when_no_grant, one of whose requested tools
//     no matched policy grants, resolves to Hold, unless an ApprovalToken bound
//     to the call was presented (then Allow); any other token holds, it never
//     denies. A request with no tool_call is not judged. A tool is granted by a
//     matched policy whose target pins a trust domain and which names it in
//     allow_tool or grant_tool, and by nothing else;
//  16. otherwise, Allow.
//
// Rule 14 is the only rule a signal, or the absence of one, can reach, but for the
// token rule 13 takes no longer when the signal never arrived (below). It runs
// only once every deny rule and the cost gate have declined, so a signal can turn
// an allow into a hold and can change nothing else. It never turns a deny into
// anything, never replaces another rule's hold or its reason, and never allows.
// Its invalid-token branch holds where rule 13's denies, because without the
// signal that same call would have been allowed, and a signal must not be able to
// turn an allow into a refusal.
//
// Rule 15 is the only rule a matched policy can lift by being there, which makes
// it the first rule of this list that is not monotonic: every other rule a policy
// adds can only narrow what passes. So it is last, like rule 14 and for the same
// reason, and what lifts it is held to one shape: a restriction never does, only
// a grant, and a grant reaches no other rule, so it lifts no deny and no other
// hold. Rules 13 and 14 read the floor in one respect: on a call it would hold,
// their token must be bound to the call too. Otherwise a token that binds no call
// would pass them and return Allow before rule 15 could see it. Rule 13 reads rule
// 14 in the same respect, for the same reason: a token that names no call would
// return Allow before rule 14 could hold a call whose signal never arrived. There
// it holds where the floor denies: the token is good for the cost, and a missing
// signal can only hold, while the floor's refusal here is invariant 46's choice.
//
// A deny from any rule wins outright: it short-circuits every later rule
// and Decide never has to reconcile a deny against a later hold or allow.
// Rules 1-12 are all deny-or-continue and carry no state, so their relative
// order only changes which single Reason string is reported when a request
// happens to violate more than one of them at once -- it never changes
// whether the final Decision is Deny. Rule 12 is deliberately placed before
// rule 13: a policy that sets both deny_above_usd and
// require_human_above_usd, with a cost that exceeds both, must Deny rather
// than Hold -- the hard ceiling always wins over the approval gate, and
// require_human_above_usd's threshold is never even reached, so no
// ApprovalToken is checked at all. Rules 13, 14 and 15 are the only ones that can
// resolve to something other than Deny or fall-through (Hold, or Allow via a
// redeemed token), so they come after every unconditional deny check,
// including the hard ceiling of rule 12 and the model rule, which no approval
// can lift.
func (e *Engine) Decide(req DecideRequest) DecideResponse {
	// Loaded once, up front: every rule below evaluates against this exact
	// snapshot, so a concurrent SetPolicies mid-decision can never make one
	// call's PolicyVersion and matched-rule-set come from two different
	// policy sets. A decision already in flight always finishes against
	// whichever set it started with; the next /v1/decide call is the first
	// to observe a swap.
	policies := e.policies.Load()
	resp := DecideResponse{PolicyVersion: policies.Version()}

	// Defense in depth, independent of any policy: a malformed delegation
	// chain (a cycle, one too deep, or an entry that isn't an
	// agent://user:// URI) is refused outright. A well-formed chain isn't
	// otherwise interpreted by Decide today -- no policy field targets
	// on_behalf_of -- but an agent presenting a chain that violates the
	// stack-wide v0.2 delegation rule (package chain) is never safe to
	// wave through.
	if len(req.OnBehalfOf) > 0 {
		if err := chain.Validate(req.OnBehalfOf); err != nil {
			resp.Decision = Deny
			resp.Reason = fmt.Sprintf("invalid on_behalf_of delegation chain: %v", err)
			// Cacheable stays false (the zero value): OnBehalfOf is a
			// per-request value like Steps or Domains, not a stable
			// per-agent fact, so a chain-validity deny must never be
			// reused for a later call that presents a different chain.
			return resp
		}
	}

	matched := policies.MatchIn(req.AgentID, req.Org)
	// Set once, before any rule runs, so every return path below --
	// whichever rule ends up firing -- carries the same answer. See the
	// field doc comment for why this depends on the matched policy set as
	// a whole, not on which specific rule produced Decision.
	resp.Cacheable = !requestSpecific(matched, req.ToolCall != nil)
	resp.RequirePreview = req.ToolCall != nil && requiresPreview(matched)

	// Rule 2 reads the same names as rule 3: the tool list and the tool call's
	// name. The tool call is outside the (agent, tool set) key a cache uses, so
	// requestSpecific keeps such a decision out of the cache.
	if tool, pol, ok := deniedTool(matched, requestedTools(req)); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("tool %q is denied by policy %q (target %s)", tool, pol.Name, pol.Target)
		return resp
	}

	// Rule 3: an allow-list is a floor like deny_tool, so it runs before the
	// chain and cost rules, and no approval_token is ever inspected for a tool
	// the list leaves out.
	if tool, pol, ok := outsideAllowTool(matched, requestedTools(req)); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("tool %q is not in the allow_tool of policy %q (target %s)", tool, pol.Name, pol.Target)
		return resp
	}

	// The chain rules, before the cost ones and after the shape check. A
	// delegation nobody proved is refused before anything is priced: an
	// estimate is work the caller chose, and pricing a request that was never
	// going to be allowed is work an attacker chooses.
	if pol, ok := chainDepthExceeded(matched, req.OnBehalfOf); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf(
			"policy %q max_chain_depth %d exceeded: the chain carries %d",
			pol.Name, pol.MaxChainDepth, len(req.OnBehalfOf))
		return resp
	}

	if pol, ok := rootPrincipalRefused(matched, req.OnBehalfOf); ok {
		root := "(no chain)"
		if len(req.OnBehalfOf) > 0 {
			root = req.OnBehalfOf[0]
		}
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf(
			"policy %q require_root_principal %q is not matched by %s",
			pol.Name, pol.RequireRootPrincipal, root)
		return resp
	}

	if pol, ok := chainUnproven(matched, req.OnBehalfOf, req.ChainProven); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf(
			"policy %q requires a proved delegation and this chain is unproven",
			pol.Name)
		return resp
	}

	if pol, ok := unattestedDenied(matched, req.AttestationMethod); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("policy %q requires a live attestation; agent attestation is %q", pol.Name, attestationLabel(req.AttestationMethod))
		return resp
	}

	// Rule 8: how the enforcement point knew the agent. A source is the caller's
	// report, believed as chain_proven is, so a policy that requires one bounds
	// what the caller may claim and verifies nothing itself. An unknown or absent
	// source is none, which no list that names a real source accepts.
	if pol, ok := identitySourceRefused(matched, policy.IdentitySourceOf(req.IdentitySource)); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("policy %q requires identity source %s; this request's identity source is %q",
			pol.Name, strings.Join(pol.RequireIdentitySource, " or "), policy.IdentitySourceOf(req.IdentitySource))
		return resp
	}

	// Rule 9: the model is a floor like the tool lists, and per request: the
	// same agent and tool set may name another model on the next call, which
	// is why requestSpecific keeps every decision under a list out of a cache.
	if pol, ok := modelRefused(matched, req.Model, req.ToolCall == nil && !req.ModelAbsent); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("model %q is not in the allow_models of policy %q (target %s)", req.Model, pol.Name, pol.Target)
		return resp
	}

	if pol, ok := exceededMaxSteps(matched, req.Steps); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("policy %q step budget exhausted: %d >= max_steps %d", pol.Name, req.Steps, pol.MaxSteps)
		return resp
	}

	if domain, pol, ok := deniedDomain(matched, req.Domains); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("domain %q is not allowed by policy %q (target %s)", domain, pol.Name, pol.Target)
		return resp
	}

	if pol, ok := deniedAboveCeiling(matched, req.EstCostUSD); ok {
		resp.Decision = Deny
		resp.Reason = fmt.Sprintf("estimated cost %s exceeds policy %q hard ceiling %s (deny_above_usd); no approval can authorize this", formatUSD(req.EstCostUSD), pol.Name, formatUSD(*pol.DenyAboveUSD))
		return resp
	}

	// For rules 13 and 14: on a call rule 15 would hold, their token must be bound
	// to the call as well, or it would return Allow before rule 15 saw it.
	_, floorHolds := heldWithoutGrant(matched, req)
	// For rule 13: whether rule 14 holds this call on a signal that never arrived,
	// which only a token bound to the call lifts.
	bySignal, _ := heldBySignal(matched, req.Signals, req.ToolCall)

	if pol, ok := overThreshold(matched, req.EstCostUSD); ok {
		resp.ApprovalTokenRequired = true
		if req.ApprovalToken != "" {
			verify := e.approvals.VerifyForCall
			if floorHolds {
				verify = e.approvals.VerifyBoundToCall
			}
			verr := verify(req.ApprovalToken, req.AgentID, req.RunID, req.ToolNames, req.EstCostUSD, req.ToolCall.Digest())
			// Good for the cost, and granted with no call in view, where rule 14
			// holds this call on a signal that never arrived: such a token counts
			// as none, and this gate holds below with the sentence it always has,
			// which is also the one a replay of the record reaches.
			namesNoCall := verr == nil && bySignal.callMustBeBound &&
				e.approvals.VerifyBoundToCall(req.ApprovalToken, req.AgentID, req.RunID, req.ToolNames, req.EstCostUSD, req.ToolCall.Digest()) != nil
			if verr == nil && !namesNoCall {
				resp.Decision = Allow
				resp.Reason = fmt.Sprintf("estimated cost %s exceeds policy %q threshold %s; allowed via a valid approval_token", formatUSD(req.EstCostUSD), pol.Name, formatUSD(*pol.RequireHumanAboveUSD))
				return resp
			}
			// A token was presented but failed verification: expired,
			// forged, or bound to a different agent/run/tool-set. Denied
			// outright rather than downgraded to Hold, so a stale or
			// mismatched credential is never treated the same as simply
			// not having approval yet (see the package doc comment).
			if verr != nil {
				resp.Decision = Deny
				resp.Reason = fmt.Sprintf("estimated cost %s exceeds policy %q threshold %s; %s (%v)", formatUSD(req.EstCostUSD), pol.Name, formatUSD(*pol.RequireHumanAboveUSD), ReasonApprovalRefused, verr)
				return resp
			}
		}
		resp.Decision = Hold
		resp.Reason = fmt.Sprintf("estimated cost %s exceeds policy %q threshold %s; human approval required", formatUSD(req.EstCostUSD), pol.Name, formatUSD(*pol.RequireHumanAboveUSD))
		return resp
	}

	if held, ok := heldBySignal(matched, req.Signals, req.ToolCall); ok {
		// Reached only when no deny rule and no cost gate fired. The cost gate's
		// own behaviour is what it was before signals existed, but for a token
		// that names no call while a signal is absent (rule 13).
		resp.ApprovalTokenRequired = true
		why := held.reason(req.ToolCall)
		// A hold on an absent signal is lifted only by a token bound to this
		// call, and so is any hold on a call the floor would hold; any other
		// signal hold by any token that verifies for it.
		verify := e.approvals.VerifyForCall
		if held.callMustBeBound || floorHolds {
			verify = e.approvals.VerifyBoundToCall
		}
		if req.ApprovalToken != "" &&
			verify(req.ApprovalToken, req.AgentID, req.RunID, req.ToolNames, req.EstCostUSD, req.ToolCall.Digest()) == nil {
			resp.Decision = Allow
			resp.Reason = why + "; allowed via a valid approval_token"
			return resp
		}
		resp.Decision = Hold
		resp.Reason = why + "; human approval required"
		return resp
	}

	// Rule 15. Reached only when every deny rule, the cost gate and the signal
	// rules have declined, so it turns an allow into a hold and nothing else. The
	// hold exists because nothing says this agent may use this tool, so only an
	// approval of this call lifts it, and a token that does not verify holds
	// again: the call was allowed the moment before the floor was written, and a
	// floor must not be able to turn an allow into a refusal.
	if held, ok := heldWithoutGrant(matched, req); ok {
		resp.ApprovalTokenRequired = true
		resp.HoldKind = HoldKindNoGrant
		why := held.reason(req.AgentID)
		if req.ApprovalToken != "" &&
			e.approvals.VerifyBoundToCall(req.ApprovalToken, req.AgentID, req.RunID, req.ToolNames, req.EstCostUSD, req.ToolCall.Digest()) == nil {
			resp.Decision = Allow
			resp.Reason = why + "; allowed via a valid approval_token"
			return resp
		}
		resp.Decision = Hold
		resp.Reason = why + "; human approval required"
		return resp
	}

	resp.Decision = Allow
	if len(matched) == 0 {
		resp.Reason = fmt.Sprintf("allowed: no policy targets agent %s", req.AgentID)
	} else {
		resp.Reason = "allowed: request satisfies all matched policy rules"
	}
	return resp
}

// requestSpecific reports whether any policy in matched checks a
// per-request value that can differ from one call to the next even when
// the agent and tool set stay the same: MaxSteps (checked against Steps),
// AllowDomains (checked against Domains), RequireHumanAboveUSD /
// DenyAboveUSD (both checked against EstCostUSD), or AllowTool, whose rule
// also reads the name of tool_call: a value that changes call to call and is
// not part of the tool set. DenyTool is considered only for a request that
// carries a tool call: rule 2 then reads the call's name as well as the tool
// set, and hasToolCall says whether it does. Without a tool call, DenyTool is
// checked against the tool set itself, which this function already holds
// fixed.
//
// DenyIfUnattested is also not considered here, but NOT because
// attestation_method is a stable per-agent fact -- it isn't. The same
// agent_id/tool-set pair can arrive with attestation on one call and
// without it on the next (a downgrade, a differently-configured caller,
// or simply a caller that stops presenting it). requestSpecific still
// omits it because Cacheable is a request-shape signal (does the
// decision depend on values this Engine has no memory of between
// calls), not a cache-key recipe: Wardryx does not cache anything
// itself and has no key to get right or wrong. The risk lives entirely
// downstream, in whatever enforcement point caches /v1/decide
// responses. See the Cacheable field's doc comment for the concrete
// incident (TokenFuse PR #110) this caused when a downstream cache
// keyed on (agent_id, tool-set hash) alone treated attestation_method
// as if it were as stable as the tool set.
func requestSpecific(matched []policy.Policy, hasToolCall bool) bool {
	for _, p := range matched {
		// The three chain fields join this list for the reason the others are
		// on it: `OnBehalfOf` and `ChainProven` are per-REQUEST values, not
		// stable per-agent facts. A cached chain deny would be reused for a
		// call presenting a different chain, and a cached chain ALLOW is
		// worse: it would let an unproven chain through on the strength of a
		// proven one.
		//
		// HoldIfSignal joins them for the same reason: a signal belongs to one
		// call (its arguments), not to the agent and tool set, so a decision
		// that could have read one must never be reused for the next call under
		// the same agent and tool set. AllowModels too: the model is per call,
		// and a cache keyed on agent and tool set would answer a call naming a
		// refused model with the allow it stored for a listed one.
		// RequireIdentitySource joins them for the same reason: how the enforcement
		// point knew the agent is a claim about one request, so a decision that
		// could have read it must not be served to a request that came with
		// another source.
		//
		// WhenNoGrant and GrantTool join them because a token can lift the floor
		// for one call, and an enforcement point's decision cache has no call
		// digest in its key: a cached allow for one call would open the same tool
		// with other arguments until the entry expired.
		if p.MaxSteps > 0 || p.RequireHumanAboveUSD != nil || p.DenyAboveUSD != nil ||
			len(p.AllowDomains) > 0 || len(p.AllowTool) > 0 || p.DenyIfChainUnproven ||
			p.MaxChainDepth > 0 || p.RequireRootPrincipal != "" ||
			p.HoldIfSignal != nil || len(p.AllowModels) > 0 ||
			len(p.RequireIdentitySource) > 0 ||
			p.WhenNoGrant != "" || len(p.GrantTool) > 0 {
			return true
		}
		// deny_tool reads the tool call's name as well as the tool list (rule 2).
		// A cached allow for the tool list would be served to a later call whose
		// tool call names a denied tool, so a request that carries a tool call is
		// never cacheable under a deny-list. A request with no tool call is read
		// exactly as before, and stays cacheable.
		if hasToolCall && len(p.DenyTool) > 0 {
			return true
		}
	}
	return false
}

// deniedTool checks a request's tool names against each matched policy's
// deny_tool using containsFold, not contains: deny_tool is a security
// deny-list, so an entry like "send_wire_transfer" must also catch
// "Send_Wire_Transfer", "SEND_WIRE_TRANSFER", or a trailing-whitespace
// variant. See containsFold's doc comment for why that direction (over-
// matching a deny-list fails safe) is the opposite of allow_domains's.
func deniedTool(policies []policy.Policy, tools []string) (tool string, pol policy.Policy, ok bool) {
	for _, t := range tools {
		for _, p := range policies {
			if containsFold(p.DenyTool, t) {
				return t, p, true
			}
		}
	}
	return "", policy.Policy{}, false
}

// requestedTools lists every tool name the request carries: the tool list, then
// the name of tool_call when the enforcement point sent one. It is a fresh
// slice, so nothing appended here can write into the caller's own list. A
// request that carries neither names no tool, and rule 3 has nothing to check.
func requestedTools(req DecideRequest) []string {
	out := make([]string, 0, len(req.ToolNames)+1)
	out = append(out, req.ToolNames...)
	if req.ToolCall != nil {
		out = append(out, req.ToolCall.Name)
	}
	return out
}

// allowToolRefused reports the first matched policy whose non-empty allow_tool
// does not list tool, under containsFold, the same match deny_tool uses. A
// policy with no allow_tool imposes nothing. Decide (rule 3) and Filter both
// call it, so the two cannot disagree on what an allow-list refuses.
func allowToolRefused(policies []policy.Policy, tool string) (policy.Policy, bool) {
	for _, p := range policies {
		if len(p.AllowTool) > 0 && !containsFold(p.AllowTool, tool) {
			return p, true
		}
	}
	return policy.Policy{}, false
}

// outsideAllowTool returns the first requested tool that allowToolRefused
// refuses, and the policy that refused it. Every matched allow-list applies, so
// a tool must be listed by each of them: the lists intersect.
func outsideAllowTool(policies []policy.Policy, tools []string) (tool string, pol policy.Policy, ok bool) {
	for _, t := range tools {
		if p, refused := allowToolRefused(policies, t); refused {
			return t, p, true
		}
	}
	return "", policy.Policy{}, false
}

// modelRefused returns the first matched policy whose non-empty allow_models
// does not name model. Only a model call is judged (modelCall): a request that
// carries a tool call is a tool decision, and one that sent no model at all is
// not about a model call (the egress plane), the way deniedDomain does not judge
// a request that declares no domain. A model call whose model is blank, or holds
// a control character or invalid UTF-8, is named by no list. Each entry is
// matched with policy.MatchesGlob, the same glob Target uses, and exactly: no
// case or space folding, which would widen an allow-list.
func modelRefused(policies []policy.Policy, model string, modelCall bool) (policy.Policy, bool) {
	if !modelCall {
		return policy.Policy{}, false
	}
	plain := strings.TrimSpace(model) != "" && utf8.ValidString(model) && strings.IndexFunc(model, unicode.IsControl) < 0
	for _, p := range policies {
		if len(p.AllowModels) == 0 {
			continue
		}
		if !plain || !modelNamed(p.AllowModels, model) {
			return p, true
		}
	}
	return policy.Policy{}, false
}

func modelNamed(patterns []string, model string) bool {
	for _, pat := range patterns {
		if policy.MatchesGlob(pat, model) {
			return true
		}
	}
	return false
}

// unattestedSentinels are the attestation_method spellings that
// unattestedDenied treats as "no live attestation" once method has been
// trimmed and lowercased: the documented "" and "none", plus a handful of
// other obvious placeholder/empty markers a caller might send instead.
// This is a NEGATIVE list of known non-attestation spellings, so it can
// only ever widen what counts as unattested, never narrow it. The robust
// long-term shape for this check is the opposite: a POSITIVE allow-list of
// accepted attestation methods (e.g. "spiffe-svid") configured per
// deployment, so anything not on that allow-list counts as unattested by
// default. That is out of scope here; it needs its own config surface.
var unattestedSentinels = map[string]bool{
	"":           true,
	"none":       true,
	"n/a":        true,
	"na":         true,
	"null":       true,
	"nil":        true,
	"-":          true,
	"unattested": true,
	"unknown":    true,
}

// unattestedDenied reports whether some policy in policies sets
// DenyIfUnattested and method carries no live attestation. method is
// trimmed and lowercased before the check, so "None", "NONE", " ", and
// "none " (and the other unattestedSentinels spellings) are all recognized
// as no attestation, the same as "" and "none": a case- or whitespace-
// sensitive comparison here would let any of those variants silently
// bypass deny_if_unattested.
func unattestedDenied(policies []policy.Policy, method string) (policy.Policy, bool) {
	if !unattestedSentinels[strings.ToLower(strings.TrimSpace(method))] {
		return policy.Policy{}, false
	}
	for _, p := range policies {
		if p.DenyIfUnattested {
			return p, true
		}
	}
	return policy.Policy{}, false
}

// identitySourceRefused returns the first matched policy whose
// RequireIdentitySource does not list source. source is already normalized by
// policy.IdentitySourceOf, so an unknown value never matches a list: the lists
// name only the three sources.
func identitySourceRefused(policies []policy.Policy, source string) (policy.Policy, bool) {
	for _, p := range policies {
		if len(p.RequireIdentitySource) > 0 && !contains(p.RequireIdentitySource, source) {
			return p, true
		}
	}
	return policy.Policy{}, false
}

// deniedAboveCeiling returns the matched policy with the smallest exceeded
// DenyAboveUSD, if any is SET at all (nil means no ceiling; a non-nil zero
// is a real ceiling of zero, denying any priced call, see the field's own
// doc comment and CLAUDE.md's zero-ceiling invariant). As with
// overThreshold, taking the strictest (lowest) exceeded ceiling, rather
// than e.g. the first matched policy, means Decide reports the most
// specific binding constraint when several policies target the same
// agent. Unlike overThreshold, there is no approval path that can ever
// satisfy this: a policy match here always means Deny, never Hold, which
// is exactly why Decide checks it first.
func deniedAboveCeiling(policies []policy.Policy, cost float64) (policy.Policy, bool) {
	var best policy.Policy
	found := false
	for _, p := range policies {
		if p.DenyAboveUSD != nil && cost > *p.DenyAboveUSD {
			if !found || *p.DenyAboveUSD < *best.DenyAboveUSD {
				best = p
				found = true
			}
		}
	}
	return best, found
}

// overThreshold returns the matched policy with the smallest exceeded
// RequireHumanAboveUSD, if any is SET at all (nil means no threshold; a
// non-nil zero is a real threshold of zero, holding on any priced call).
// Taking the strictest (lowest) exceeded threshold, rather than e.g. the
// first matched policy, means Decide reports the most specific binding
// constraint when several policies target the same agent.
func overThreshold(policies []policy.Policy, cost float64) (policy.Policy, bool) {
	var best policy.Policy
	found := false
	for _, p := range policies {
		if p.RequireHumanAboveUSD != nil && cost > *p.RequireHumanAboveUSD {
			if !found || *p.RequireHumanAboveUSD < *best.RequireHumanAboveUSD {
				best = p
				found = true
			}
		}
	}
	return best, found
}

// exceededMaxSteps returns the matched policy with the smallest positive
// MaxSteps that steps has reached or exceeded, if any. As with
// overThreshold, taking the strictest (lowest) exceeded cap means Decide
// reports the most specific binding constraint when several policies
// target the same agent.
func exceededMaxSteps(policies []policy.Policy, steps int) (policy.Policy, bool) {
	var best policy.Policy
	found := false
	for _, p := range policies {
		if p.MaxSteps > 0 && steps >= p.MaxSteps {
			if !found || p.MaxSteps < best.MaxSteps {
				best = p
				found = true
			}
		}
	}
	return best, found
}

// deniedDomain returns the first requested domain absent from some matched
// policy's non-empty AllowDomains, and that policy, if any. It walks
// domains outer, policies inner -- the same shape deniedTool uses -- so the
// reported violation is deterministic for a given request. A policy whose
// AllowDomains is empty imposes no restriction (skipped: AllowDomains is an
// opt-in allow-list, not a default-deny), and an empty req.Domains makes
// the whole check a no-op because the outer loop never runs: Decide only
// restricts domains the caller actually declared, it never invents a
// restriction the caller didn't ask to be checked against.
//
// When more than one matched policy declares a non-empty AllowDomains, a
// domain must appear in every one of them: allow-lists compose by
// intersection, not union, so the most restrictive matched policy governs
// -- the same "strictest constraint wins" precedent as overThreshold and
// exceededMaxSteps.
func deniedDomain(policies []policy.Policy, domains []string) (domain string, pol policy.Policy, ok bool) {
	for _, d := range domains {
		for _, p := range policies {
			if len(p.AllowDomains) == 0 {
				continue
			}
			if !contains(p.AllowDomains, d) {
				return d, p, true
			}
		}
	}
	return "", policy.Policy{}, false
}

// contains is an exact, case-sensitive membership check. It backs
// deniedDomain (allow_domains): allow_domains is an allow-list, so folding
// case or whitespace there would widen what an agent is allowed to reach
// and so fail OPEN, the opposite of the deny-list direction containsFold
// below exists for. Keep this one exact.
func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// containsFold is contains's case- and whitespace-insensitive counterpart.
// It exists only for deniedTool (deny_tool): deny_tool is a security
// deny-list, so under-matching it (e.g. "Send_Wire_Transfer" slipping past
// a "send_wire_transfer" entry) silently fails open, whereas over-matching
// it only blocks a little more, which is the safe direction for a
// deny-list. Do not reuse this for allow_domains and do not "simplify" it
// back to contains: either change would reopen a bypass.
func containsFold(ss []string, v string) bool {
	v = strings.TrimSpace(v)
	for _, s := range ss {
		if strings.EqualFold(strings.TrimSpace(s), v) {
			return true
		}
	}
	return false
}

// formatUSD renders a USD amount for a Reason string with just enough
// precision that a sub-cent value is never misread as a different amount.
//
// Measured 2026-09-27: a deny_above_usd of $0.000001 printed its refusal
// reason as "$0.00" (fmt's "$%.2f" rounds it away, and $0.00 reads as "the
// ceiling is zero", a different and false statement), and a
// require_human_above_usd of $0.005 printed as "$0.01" (rounded up to a
// different cent). Both were true of the fixed two-decimal format
// regardless of this field's zero-vs-unset fix above; a policy naming any
// amount finer than a cent needs the reason to say what it actually is.
//
// The common case (a whole number of cents, which is every dollar amount
// this service has ever been run with in VALIDATION.md) still prints
// exactly as before: "$100.00", not "$100" or "$100.000000000001" from a
// float64 rounding artifact. Only a value the two-decimal form cannot
// represent exactly is printed to the micro-dollar with trailing zeros
// dropped, so "$0.000001" and "$0.005" print as themselves rather than as
// whichever cent they are closest to, and a computed amount prints without
// its float64 noise ("$0.0055", not "$0.0055000000000000005"). A nonzero
// amount below a micro-dollar never prints as zero.
func formatUSD(v float64) string {
	// Round to the micro-dollar, the unit money is counted in, and drop
	// trailing zeros: a computed amount carries float64 noise
	// ("0.0055000000000000005"), which is not a figure anybody set.
	micro := strings.TrimRight(strings.TrimRight(strconv.FormatFloat(v, 'f', 6, 64), "0"), ".")
	r, err := strconv.ParseFloat(micro, 64)
	if err != nil {
		return "$" + strconv.FormatFloat(v, 'f', -1, 64)
	}
	// Below a micro-dollar but not zero: never print it as zero, which is
	// the defect this function exists to prevent.
	if r == 0 && v != 0 {
		return "$" + strconv.FormatFloat(v, 'g', -1, 64)
	}
	// A whole number of cents keeps the familiar two-decimal form.
	if twoDecimals := strconv.FormatFloat(r, 'f', 2, 64); mustParse(twoDecimals) == r {
		return "$" + twoDecimals
	}
	return "$" + micro
}

// mustParse reads back a decimal strconv itself just formatted.
func mustParse(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}

func attestationLabel(method string) string {
	if method == "" {
		return "none"
	}
	return method
}

// chainDepthExceeded reports the first policy whose max_chain_depth this
// chain is longer than.
func chainDepthExceeded(policies []policy.Policy, chain []string) (policy.Policy, bool) {
	for _, p := range policies {
		if p.MaxChainDepth > 0 && len(chain) > p.MaxChainDepth {
			return p, true
		}
	}
	return policy.Policy{}, false
}

// rootPrincipalRefused reports the first policy whose require_root_principal
// this chain's root does not match.
//
// An EMPTY chain has no root and is refused by any policy that sets this: a
// rule saying "this agent only ever acts for a person" is not satisfied by an
// agent acting for nobody, and reading it the other way would mean an agent
// satisfies the rule by dropping its chain.
func rootPrincipalRefused(policies []policy.Policy, chain []string) (policy.Policy, bool) {
	for _, p := range policies {
		if p.RequireRootPrincipal == "" {
			continue
		}
		if len(chain) == 0 {
			return p, true
		}
		if !policy.MatchesGlob(p.RequireRootPrincipal, chain[0]) {
			return p, true
		}
	}
	return policy.Policy{}, false
}

// chainUnproven reports the first policy that requires a proved delegation
// where this request carries an unproved one.
//
// No chain is not this rule's business: see the field's own doc comment.
func chainUnproven(policies []policy.Policy, chain []string, proven bool) (policy.Policy, bool) {
	if len(chain) == 0 || proven {
		return policy.Policy{}, false
	}
	for _, p := range policies {
		if p.DenyIfChainUnproven {
			return p, true
		}
	}
	return policy.Policy{}, false
}

// requiresPreview reports whether any matched policy sets require_preview.
func requiresPreview(matched []policy.Policy) bool {
	for _, p := range matched {
		if p.RequirePreview {
			return true
		}
	}
	return false
}

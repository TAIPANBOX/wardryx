// Package policy loads declarative access policies for the Wardryx Policy
// Decision Point and compiles them into an in-memory matcher.
//
// A policy is a small YAML or JSON document that targets a set of agents by
// an agent:// glob and constrains what those agents may do: which tools are
// denied outright, which domains its declared tools may reach, how many
// steps a run may take, whether the agent must carry a live attestation,
// the spend level above which a human must approve the action, and whether a
// tool call nothing grants waits for a person. Loading
// and compiling is entirely deterministic: no LLM, no network call, and no
// randomness anywhere in this package, matching Idryx's rule that the
// decision path stays deterministic and auditable.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TAIPANBOX/agent-stack-go/v2/chain"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Policy is one declarative rule. Target is an agent:// glob ("*" matches
// any run of characters, including "/"; "?" matches exactly one character).
// Every other field is optional; its zero value means "this policy imposes
// no constraint of that kind."
type Policy struct {
	// Name identifies the policy in Reason strings and logs. Defaults to
	// Target when left empty.
	Name string `yaml:"name,omitempty" json:"name,omitempty"`
	// Target is the agent:// glob this policy applies to. Required.
	Target string `yaml:"target" json:"target"`
	// Org is the organisation this policy belongs to, the org a WARDRYX_KEYS
	// entry names. A policy with an org governs only the decisions that org's
	// keys ask for (see Set.MatchIn); one without, the default, applies across
	// orgs, to every decision whichever key asked, which is what every policy
	// did before the field existed. Omitted when empty, so a policy without it
	// keeps its PolicyVersion byte for byte. An org with surrounding space or
	// a control character is refused at load: it would match no key, and a
	// blank one would read as across orgs.
	//
	// @claude 2026-10-17, F-012 of the agent-security review: until this field,
	// a policy had no org, so the admin of one org could write a rule that
	// changed another org's decisions. internal/api stamps the writer's org on
	// a policy an org admin writes and lets only a principal allowed across
	// orgs write one without.
	Org string `yaml:"org,omitempty" json:"org,omitempty"`
	// DenyTool lists tool names this policy refuses outright.
	DenyTool []string `yaml:"deny_tool,omitempty" json:"deny_tool,omitempty"`
	// AllowTool is the closed list of tool names the agents this policy matches
	// may use. A requested tool, or the tool a tool_call names, that the list
	// does not contain is denied. Matching folds case and surrounding space the
	// way DenyTool does, and nothing looser, so "apply-staff-coupon" is not
	// "apply_staff_coupon". Empty or absent means no restriction. When several
	// matched policies set it, each one that does must list the tool. A blank
	// entry is refused at load, since it would be dropped and leave the list
	// empty, which reads as no restriction. See internal/pdp's Decide, rule 3.
	AllowTool []string `yaml:"allow_tool,omitempty" json:"allow_tool,omitempty"`
	// AllowModels names the models the agents this policy matches may use: a
	// request whose model matches none of its entries is denied. Each entry is
	// a model id or a glob in Target's syntax ("*" any run, "?" one character),
	// matched exactly, with no case or space folding, since folding would widen
	// an allow-list. A model holding a control character or invalid UTF-8
	// matches nothing. Empty or absent means no restriction; when several
	// matched policies set it, each one that does must name the model. A
	// request that names no model (an egress or tool decision) is not restricted
	// by it, the way allow_domains does not restrict a request that declares no
	// domain. A blank entry is refused at load. See internal/pdp's Decide,
	// rule 9.
	AllowModels []string `yaml:"allow_models,omitempty" json:"allow_models,omitempty"`
	// AllowDomains lists network destinations the agent may reach. Enforced
	// by internal/pdp's Decide against the request's declared Domains: any
	// entry in Domains that is absent from AllowDomains denies the request.
	// A request that declares no Domains is not restricted by this field --
	// AllowDomains only ever restricts domains the caller actually declared
	// (see internal/pdp doc comment). Full runtime tool-egress enforcement
	// (stopping a tool from actually reaching an undeclared domain) is an
	// enforcement point's job, not this field's: AllowDomains only governs
	// what the caller declares up front.
	AllowDomains []string `yaml:"allow_domains,omitempty" json:"allow_domains,omitempty"`
	// RequireHumanAboveUSD is the estimated-cost threshold above which a
	// human must approve the action. A pointer, not a float64, so an
	// operator can say "zero" and be believed: nil (the field absent from
	// the file or the PUT body) means "no threshold", and Decide never
	// holds solely because this field is unset; a non-nil zero means "hold
	// on any priced call at all", a real and useful threshold, not the
	// absence of one.
	//
	// @decided 2026-09-27: before this, the field was a plain float64 with
	// yaml/json ",omitempty", so an explicit zero and an absent field
	// decoded to the identical Go value and could never be told apart: a
	// policy meaning "require approval above zero" silently behaved as "no
	// threshold at all". Making zero a real, distinguishable value (rather
	// than refusing it at load and PUT) keeps that policy sentence
	// sayable, matches this field's own documented contract ("holds any
	// action whose cost exceeds the threshold", and a threshold of zero is
	// a threshold), and matches how DenyAboveUSD's sibling field on an
	// approval_token, MaxCostUSD, already treats zero (README's approval
	// token section: "0 is deliberately never treated as no ceiling").
	// Refusing zero outright was rejected: since every currently-valid
	// policy file that simply never mentions this field also decodes to
	// the Go zero value, "refuse an explicit zero" is only expressible at
	// all once presence is tracked, at which point there is no reason left
	// to forbid the one value operators asked for over "no restriction".
	RequireHumanAboveUSD *float64 `yaml:"require_human_above_usd,omitempty" json:"require_human_above_usd,omitempty"`
	// DenyAboveUSD is a hard, non-approvable cost ceiling: internal/pdp's
	// Decide denies any action whose estimated cost exceeds it outright, and
	// no approval_token -- however validly minted -- can ever turn that deny
	// into an allow. This is deliberately stronger than RequireHumanAboveUSD,
	// which only holds pending a human's approval: DenyAboveUSD instead marks
	// a line no human approval is trusted to cross at all. A policy commonly
	// sets both, with DenyAboveUSD above RequireHumanAboveUSD, to get an
	// approvable band between them and a hard ceiling above it; when a
	// request exceeds both, the hard ceiling wins and require_human_above_usd
	// is never reached (see internal/pdp's Decide doc comment for the exact
	// rule order).
	//
	// A pointer for the same reason as RequireHumanAboveUSD, and this is the
	// field the defect measured 2026-09-27 was found on: a PUT of
	// {"deny_above_usd":0} answered 200, the stored policy echoed back with
	// no deny_above_usd field at all, and the next priced call through the
	// enforcement point was allowed, because the old float64 could not tell
	// "deny everything above zero" from "no ceiling was ever set". nil means
	// "no hard ceiling", exactly as before; a non-nil zero denies any action
	// whose cost is more than zero, "everything priced" being exactly what
	// an operator writing deny_above_usd: 0 asked for.
	DenyAboveUSD *float64 `yaml:"deny_above_usd,omitempty" json:"deny_above_usd,omitempty"`
	// MaxSteps caps how many steps a run may take. Enforced by
	// internal/pdp's Decide against the request's declared Steps: once
	// Steps reaches or exceeds MaxSteps, the request denies. Zero (the
	// default) means "no cap": Decide never denies solely because this
	// field is unset.
	MaxSteps int `yaml:"max_steps,omitempty" json:"max_steps,omitempty"`
	// DenyIfUnattested denies any request from an agent with no live
	// attestation (attestation method "" or "none").
	DenyIfUnattested bool `yaml:"deny_if_unattested,omitempty" json:"deny_if_unattested,omitempty"`
	// RequireIdentitySource lists the identity sources a request must come with
	// to be decided by this policy: any of IdentitySourceAgentToken,
	// IdentitySourceClientKey and IdentitySourceNone. A request whose
	// identity_source is not listed is denied. Every matched policy's list must
	// name the source, so two lists intersect, as allow_tool's do. Nil or empty
	// (the default) means no requirement.
	//
	// The source is the enforcement point's report of how it knew the agent,
	// believed as chain_proven is (CLAUDE.md invariant 13). It is not a claim
	// wardryx checks: a policy that asks for agent-token trusts the enforcement
	// point to have verified the token at its own door.
	RequireIdentitySource []string `yaml:"require_identity_source,omitempty" json:"require_identity_source,omitempty"`
	// DenyIfChainUnproven denies a request whose delegation chain is present
	// and was not PROVED (agent-passport SPEC 5.2).
	//
	// Until 2026-08-26 a chain was a list of names an agent typed into a
	// header: this service validated its shape and believed its contents.
	// With vouchryx issuing RFC 8693 tokens and enforcement points verifying
	// them, a policy can finally require the difference.
	//
	// It is about a chain that IS present. An agent acting autonomously is
	// not delegating and has nothing to prove, so this rule does not fire on
	// it; the rule for "must be acting for somebody" is
	// [Policy.RequireRootPrincipal], and the two are separate precisely so an
	// operator can say either without saying both.
	DenyIfChainUnproven bool `yaml:"deny_if_chain_unproven,omitempty" json:"deny_if_chain_unproven,omitempty"`
	// MaxChainDepth caps how many entries a delegation chain may carry.
	//
	// agent-passport SPEC 5.1 already caps every chain at chain.MaxDepth (32)
	// stack-wide and this service refuses a longer one independent of policy.
	// This is a policy saying a LOWER number: a support bot three delegations
	// deep is a fan-out somebody should have to justify. Zero (the default)
	// means no cap, consistent with MaxSteps.
	MaxChainDepth int `yaml:"max_chain_depth,omitempty" json:"max_chain_depth,omitempty"`
	// RequireRootPrincipal is a glob the chain's ROOT must match, in the same
	// syntax as Target.
	//
	// The root is the first entry (SPEC 5), usually a human. A policy setting
	// this is saying "this agent only ever acts for X", and an EMPTY chain has
	// no root, so it denies: without that, an agent satisfies the rule by
	// dropping its chain and having nothing to check. Empty (the default)
	// means no requirement.
	RequireRootPrincipal string `yaml:"require_root_principal,omitempty" json:"require_root_principal,omitempty"`
	// HoldIfSignal holds a request that carries a matching typed signal (for
	// example, a tool call a classifier says is destructive with probability
	// 0.8 or more). It can only ever produce a hold: a signal is a
	// probability about the world, and a probability must never refuse an
	// action by itself. See SignalRule.
	//
	// Nil, the default, imposes nothing. A policy without it is byte for byte
	// what it was before this field existed, PolicyVersion included.
	HoldIfSignal *SignalRule `yaml:"hold_if_signal,omitempty" json:"hold_if_signal,omitempty"`
	// DenyIfSignal is not a rule. It exists so that a policy which tries to
	// make a signal refuse something is refused at load and at PUT with a
	// sentence saying why, in a decoder that is strict about unknown fields
	// (a policy file) and in one that is not (the policy-as-code API), instead
	// of being silently dropped by the second. Any value, even false, is
	// refused. It never survives into a compiled Set.
	DenyIfSignal any `yaml:"deny_if_signal,omitempty" json:"deny_if_signal,omitempty"`
	// WhenNoGrant is the floor: with WhenNoGrantHold, a tool call of an agent this
	// policy matches is held for a person unless every tool it names is granted
	// (see GrantTool). Only a request that carries a tool_call is judged, so a
	// model call and an egress question pass as they did. See internal/pdp's
	// Decide, rule 15.
	//
	// A restriction never lifts the hold, whatever it matches: only a matched
	// policy that pins a trust domain and names the tool, in AllowTool or
	// GrantTool, does. So a floor on "*" is lifted by exactly the grants written
	// for it, and adding a deny_tool or a max_steps for a whole fleet changes
	// nothing about what is held.
	//
	// Empty, the default, imposes nothing, and WhenNoGrantAllow means the same:
	// Compile stores it as empty, so a policy that writes allow and one that
	// leaves the key out are one policy with one PolicyVersion. There is no deny:
	// a call nothing grants waits for a person, and a refusal is deny_tool's or
	// allow_tool's to say, so deny is refused at load with a sentence saying so.
	//
	// File only. PUT /v1/policies/{id} refuses the key, because the store reads a
	// policy with a decoder that drops what it does not know, so a rollback would
	// silently take the floor away and leave a policy that reads as in force.
	WhenNoGrant NoGrantAction `yaml:"when_no_grant,omitempty" json:"when_no_grant,omitempty"`
	// GrantTool lifts the floor for the tools it names, for the agents this policy
	// matches: GrantAllTools ("*") for every tool, any other entry for that tool,
	// with the case and surrounding space folding DenyTool uses. It restricts
	// nothing and it lifts nothing else: a tool a matched deny_tool names is still
	// denied, and so is one a matched allow_tool leaves out.
	//
	// A grant is refused at load on a target that pins no trust domain (see
	// PinsTrustDomain): a grant to every agent is a floor switched off, written so
	// it reads as a rule. It is refused in the policy that holds the floor, a blank
	// entry is refused, and so is an entry that holds "*" beside other text, which
	// would read as a glob and match nothing. Unlike the floor it may be written
	// through PUT: it is what ends a hold on a running box with no restart.
	GrantTool []string `yaml:"grant_tool,omitempty" json:"grant_tool,omitempty"`
	// RequirePreview says a held tool call of the agents this policy matches
	// may be granted only by a person who was shown its arguments: a grant
	// needs a version 2 approver statement naming the preview the hold
	// records, and a hold with no preview (its arguments were too large, or no
	// preview key is configured) can be denied but not granted one call at a
	// time (CLAUDE.md invariant 51). It changes no verdict: Decide holds what
	// it held, and only internal/api's grant reads it.
	//
	// File only, as when_no_grant is and for its reason: the store reads a
	// policy with a decoder that drops what it does not know, so after a
	// rollback the requirement would be gone and the policy would still read
	// as in force. Omitted when false, so a policy without it keeps its
	// PolicyVersion byte for byte.
	RequirePreview bool `yaml:"require_preview,omitempty" json:"require_preview,omitempty"`
}

// NoGrantAction is the type of when_no_grant. A type of its own so that the JSON
// decoders, the strict ones and the lax ones alike, refuse a key written with no
// value, as null or as anything but text (UnmarshalJSON): decoded as a plain
// string, a blank would read as a choice. The YAML decoder never calls an
// unmarshaler on a null, so decodeYAMLDocument reads the node first.
type NoGrantAction string

// The values when_no_grant takes.
const (
	WhenNoGrantAllow NoGrantAction = "allow"
	WhenNoGrantHold  NoGrantAction = "hold"
)

// GrantAllTools is the grant_tool entry that names every tool.
const GrantAllTools = "*"

// errWhenNoGrantNotText refuses a when_no_grant written with no value, as null or
// as anything but text, the way errWhenAbsentNotText does for when_absent.
var errWhenNoGrantNotText = errors.New("when_no_grant takes hold or allow, written as text; leave the key out for no floor")

// UnmarshalJSON refuses anything but non-blank text, in every JSON decoder.
func (a *NoGrantAction) UnmarshalJSON(data []byte) error {
	var text *string
	if json.Unmarshal(data, &text) != nil || text == nil || strings.TrimSpace(*text) == "" {
		return errWhenNoGrantNotText
	}
	*a = NoGrantAction(*text)
	return nil
}

// trustDomainTarget is what a target must look like to pin a trust domain: the
// scheme, then a domain with no glob in it, then the end or a path.
var trustDomainTarget = regexp.MustCompile(`^agent://[^*?/]+(/|$)`)

// PinsTrustDomain reports whether target names one trust domain, so that a policy
// on it can grant a tool. "*", "agent://*", "agent://*/x" and "agent://ac*/x" do
// not: each of them reaches agents of domains nobody named, and an agent id with
// no scheme can be pinned by nothing. internal/pdp reads it for rule 15 and
// Compile for the refusal, so the two cannot disagree on what a grant may be on.
func PinsTrustDomain(target string) bool { return trustDomainTarget.MatchString(target) }

// SignalRule is the body of hold_if_signal: hold when a signal named Name
// carries one of Values with probability at least MinProbability, and, with
// WhenAbsent set to hold, when a tool call arrives with no signal named Name.
//
// Name, Values and MinProbability are all required, and MinProbability is a
// pointer so that an absent threshold can be refused rather than read as zero,
// which would hold on a coin flip. WhenAbsent is optional. Any other key is
// refused with a sentence saying that a signal can only hold, so no spelling
// of "...and deny" (a decision, action or on_match key) can ride along unread.
type SignalRule struct {
	// Name is the signal this rule reads, e.g. "action.risk_class".
	Name string `yaml:"name" json:"name"`
	// Values are the signal values that hold, e.g. destructive.
	Values []string `yaml:"values" json:"values"`
	// MinProbability is the lowest probability that holds, in [0, 1].
	MinProbability *float64 `yaml:"min_probability" json:"min_probability"`
	// WhenAbsent says what the rule does with a request that carries a
	// tool_call and no signal named Name, of any value: WhenAbsentAllow (the
	// default, and what an empty value means) lets it through as the rule
	// always did; WhenAbsentHold holds it, and only an approval token bound to
	// that call lifts the hold. A request with no tool_call is never held by
	// it: a model call has chosen no call for anybody to classify.
	//
	// The signal goes missing when the enforcement point left the arguments out
	// for their size (arguments_truncated), when the producer's own budget is
	// spent, when it timed out, or when it is down. With the default, each of
	// those is a call no signal rule can hold, and the first can be chosen by
	// the caller, by padding the call. There is no deny: a missing signal is a
	// missing probability, and a probability can only hold (invariant 25), so
	// deny is refused at load with the sentence that says so.
	//
	// Compile stores the default as "", so a rule that writes allow and one
	// that leaves the key out are the same rule with the same PolicyVersion.
	WhenAbsent string `yaml:"when_absent,omitempty" json:"when_absent,omitempty"`
}

// The values hold_if_signal's when_absent takes.
const (
	WhenAbsentAllow = "allow"
	WhenAbsentHold  = "hold"
)

// signalRuleKeys are the only keys hold_if_signal has.
var signalRuleKeys = map[string]bool{"name": true, "values": true, "min_probability": true, "when_absent": true}

func refuseSignalRuleKey(key string) error {
	return fmt.Errorf("hold_if_signal has no key %q: a signal can only hold, never deny, so the rule takes name, values, min_probability and, optionally, when_absent", key)
}

// errWhenAbsentNotText refuses a when_absent written with no value, as null, or
// as anything but text. Without it, "when_absent:" with nothing after it would
// decode to the default and read, in the file, as if the operator had chosen.
var errWhenAbsentNotText = errors.New("hold_if_signal.when_absent takes allow or hold, written as text; leave the key out for the default, allow")

// UnmarshalJSON refuses any key a hold-only rule does not have, in the strict
// and the non-strict decoder alike.
func (r *SignalRule) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("hold_if_signal must be an object with name, values and min_probability: %w", err)
	}
	for k := range raw {
		if !signalRuleKeys[k] {
			return refuseSignalRuleKey(k)
		}
	}
	if v, ok := raw["when_absent"]; ok {
		var text *string
		if json.Unmarshal(v, &text) != nil || text == nil || strings.TrimSpace(*text) == "" {
			return errWhenAbsentNotText
		}
	}
	type plain SignalRule
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*r = SignalRule(p)
	return nil
}

// UnmarshalYAML is UnmarshalJSON's twin for a YAML policy file.
func (r *SignalRule) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("hold_if_signal must be a mapping with name, values and min_probability")
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if !signalRuleKeys[k] {
			return refuseSignalRuleKey(k)
		}
		if v := n.Content[i+1]; k == "when_absent" &&
			(v.Kind != yaml.ScalarNode || v.Tag != "!!str" || strings.TrimSpace(v.Value) == "") {
			return errWhenAbsentNotText
		}
	}
	type plain SignalRule
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*r = SignalRule(p)
	return nil
}

// validate checks a rule on its own terms.
func (r *SignalRule) validate(policyName string) error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("policy %q: hold_if_signal.name is required", policyName)
	}
	if len(r.Values) == 0 {
		return fmt.Errorf("policy %q: hold_if_signal.values is required: a rule that lists no value could never hold", policyName)
	}
	for _, v := range r.Values {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("policy %q: hold_if_signal.values must not contain a blank value", policyName)
		}
	}
	if r.MinProbability == nil {
		return fmt.Errorf("policy %q: hold_if_signal.min_probability is required: a rule with no threshold would hold on any probability", policyName)
	}
	if p := *r.MinProbability; math.IsNaN(p) || p < 0 || p > 1 {
		return fmt.Errorf("policy %q: hold_if_signal.min_probability must be a number between 0 and 1", policyName)
	}
	switch w := r.WhenAbsent; {
	case w == "" || w == WhenAbsentAllow || w == WhenAbsentHold:
	case strings.EqualFold(strings.TrimSpace(w), "deny"):
		return fmt.Errorf("policy %q: hold_if_signal.when_absent %q is refused: a signal can only hold, never deny, and a missing signal is no different; use hold", policyName, w)
	default:
		return fmt.Errorf("policy %q: hold_if_signal.when_absent %q is not one of allow or hold", policyName, w)
	}
	return nil
}

func (r *SignalRule) clone() *SignalRule {
	if r == nil {
		return nil
	}
	c := *r
	c.Values = sortedUnique(r.Values)
	c.MinProbability = cloneUSD(r.MinProbability)
	// The default is stored as the default: writing allow and leaving the key
	// out are one rule, with one PolicyVersion.
	if c.WhenAbsent == WhenAbsentAllow {
		c.WhenAbsent = ""
	}
	return &c
}

// compiled pairs a normalized Policy with its compiled glob matcher.
type compiled struct {
	Policy
	re *regexp.Regexp
}

// Set is a compiled, immutable policy set: safe for concurrent use by many
// goroutines (the HTTP API decides many requests against one loaded Set).
type Set struct {
	policies []compiled
	version  string
}

// Version returns the Set's PolicyVersion: a short, stable sha256 hex digest
// of the normalized policy set. Two Sets compiled from the same rules,
// regardless of source file order or field order, always report the same
// Version; any rule change changes it.
func (s *Set) Version() string { return s.version }

// Match returns every policy in s whose Target glob matches agentID, in a
// deterministic order (sorted by target, then name). A nil or empty Set
// (Empty()) matches nothing, which is intentional: with no policy in force,
// Decide's documented "otherwise allow" fallthrough is what governs.
func (s *Set) Match(agentID string) []Policy {
	if s == nil {
		return nil
	}
	var out []Policy
	for _, c := range s.policies {
		if c.re.MatchString(agentID) {
			out = append(out, c.Policy)
		}
	}
	return out
}

// MatchIn returns the policies Match returns that govern a decision asked in
// org: every one with no org, which applies across orgs, and every one whose
// org is org. A policy of another org is never returned, so the admin of one
// org cannot reach the decisions of another. An empty org (a caller that asks
// in no org, such as the offline check) gets the policies with no org only.
func (s *Set) MatchIn(agentID, org string) []Policy {
	var out []Policy
	for _, p := range s.Match(agentID) {
		if p.Org == "" || p.Org == org {
			out = append(out, p)
		}
	}
	return out
}

// CompileGlob compiles an agent:// glob in Target's syntax into an anchored
// matcher. internal/api reads the agent patterns a bearer key may speak for
// through it, so a key's patterns and a policy's target mean the same thing, but
// for a line break: no "*" or "?" of a key covers one, while a policy on "*"
// governs such an id (see compileTargetGlob).
func CompileGlob(pattern string) (*regexp.Regexp, error) { return compileGlob(pattern) }

// Len reports how many policies are loaded.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.policies)
}

// Policies returns every policy in s, in the same normalized, deterministic
// order Compile produced (sorted by target, then name). Unlike Match, this
// is unfiltered -- the inverse of Compile, useful for a caller that loaded
// a Set and now needs to recombine its rules with more policies from
// another source before recompiling. Wardryx's internal/api policy-as-code
// routes use this to layer store-managed policies on top of a fixed
// file-loaded base (see Server.recomputePolicySet): the file-loaded Set's
// Policies() plus the store's current rows, recompiled together on every
// write, so an API write can never make the file-loaded rules disappear.
func (s *Set) Policies() []Policy {
	if s == nil {
		return nil
	}
	out := make([]Policy, len(s.policies))
	for i, c := range s.policies {
		out[i] = c.Policy
	}
	return out
}

// RequiresHumanApproval reports whether any loaded policy sets a
// require_human_above_usd threshold at all, including an explicit zero
// (which holds on any priced call), i.e. whether Decide can ever produce a
// hold for this Set. main uses it at startup to warn when
// WARDRYX_APPROVAL_SECRET is empty but a hold could actually occur: without
// the secret, the approvals-decide grant path fails closed (internal/api,
// internal/approval.ErrNoSecret) rather than minting an approval_token.
func (s *Set) RequiresHumanApproval() bool {
	if s == nil {
		return false
	}
	for _, c := range s.policies {
		// A hold_if_signal rule and the floor are the other ways a hold can
		// happen, and a hold with no approval secret cannot be granted: the
		// warning is owed to all three.
		if c.RequireHumanAboveUSD != nil || c.HoldIfSignal != nil || c.WhenNoGrant == WhenNoGrantHold {
			return true
		}
	}
	return false
}

// Empty returns a Set with no policies loaded: every agent matches zero
// policies, so Decide allows everything (no rule can fire). Its Version is
// the well-defined hash of an empty policy list, stable across calls.
func Empty() *Set {
	set, err := Compile(nil)
	if err != nil {
		// Compile(nil) never errors: there are no policies to fail
		// validation or glob compilation.
		panic(fmt.Sprintf("policy: Empty: unexpected error: %v", err))
	}
	return set
}

// Load reads every policy document reachable from path and compiles them
// into a Set.
//
// path is, in order of precedence:
//  1. empty -- Load returns Empty(), the zero-policy set;
//  2. an existing directory -- every "*.yaml", "*.yml", and "*.json" file
//     directly inside it (non-recursive) is read, in sorted-path order;
//  3. a glob pattern such as "policies/*.yaml";
//  4. otherwise tried as a literal file path, so a genuinely missing input
//     produces a clear I/O error rather than a silently empty policy set.
//
// Unlike Idryx's tolerant ingest connectors, a malformed policy file is a
// hard error: Load aborts and returns it rather than silently loading a
// smaller rule set than the operator intended. A security control that
// silently drops a rule because of a YAML typo is worse than one that
// refuses to start.
func Load(path string) (*Set, error) {
	if path == "" {
		return Empty(), nil
	}
	files, err := resolve(path)
	if err != nil {
		return nil, err
	}
	var all []Policy
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- f comes from an operator-supplied CLI flag/env var/glob/directory listing, not untrusted input
		if err != nil {
			return nil, fmt.Errorf("policy: read %s: %w", f, err)
		}
		docs, err := decode(f, data)
		if err != nil {
			return nil, fmt.Errorf("policy: parse %s: %w", f, err)
		}
		for _, p := range docs {
			if err := RefuseListsThatNameNothing(p); err != nil {
				return nil, fmt.Errorf("policy: %s: %w", f, err)
			}
		}
		all = append(all, docs...)
	}
	return Compile(all)
}

// resolve expands path into the list of policy files to read, per Load's
// documented precedence.
func resolve(path string) ([]string, error) {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		var matches []string
		for _, pat := range []string{"*.yaml", "*.yml", "*.json"} {
			m, err := filepath.Glob(filepath.Join(path, pat))
			if err != nil {
				return nil, fmt.Errorf("policy: bad directory %q: %w", path, err)
			}
			matches = append(matches, m...)
		}
		sort.Strings(matches)
		return matches, nil
	}
	matches, err := filepath.Glob(path)
	if err != nil {
		return nil, fmt.Errorf("policy: bad glob %q: %w", path, err)
	}
	if len(matches) == 0 {
		// Not a glob (or one that matched nothing): try it as a literal
		// path so a genuinely missing file still produces a clear error.
		matches = []string{path}
	}
	sort.Strings(matches)
	return matches, nil
}

// decode parses one policy file, dispatching on its extension. A file may
// hold either a single policy document or an array of policies. A YAML file
// may hold several documents separated by "---", and a JSON file several
// values, each read the same way; see decodeYAML and decodeJSON.
func decode(path string, data []byte) ([]Policy, error) {
	switch ext := strings.ToLower(filepath.Ext(path)); ext {
	case ".yaml", ".yml":
		return decodeYAML(data)
	case ".json":
		return decodeJSON(data)
	default:
		return nil, fmt.Errorf("unsupported policy file extension %q (want .yaml, .yml, or .json)", ext)
	}
}

// isUnknownFieldError reports whether err is a decoder complaining about a
// field name it does not recognize, as opposed to a shape mismatch.
//
// The distinction matters because both decoders try the list shape first and
// fall through to the single-document shape. A single document legitimately
// fails the list attempt with a type error, so falling through is correct
// there. A LIST carrying an unknown field must not fall through: the second
// attempt would fail with "cannot unmarshal !!seq into policy.Policy", which
// hides a misspelled field behind a shape error and sends the reader looking in
// the wrong place.
func isUnknownFieldError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// gopkg.in/yaml.v3 with KnownFields: "field X not found in type ..."
	// encoding/json with DisallowUnknownFields: "unknown field \"X\""
	// hold_if_signal's own decoders refuse a key a hold-only rule does not have
	// (see SignalRule): that is the same finding as an unknown field, and must
	// not fall through to the single-document attempt either.
	return strings.Contains(msg, "not found in type") || strings.Contains(msg, "unknown field") ||
		strings.Contains(msg, "hold_if_signal has no key") || strings.Contains(msg, errWhenAbsentNotText.Error()) ||
		strings.Contains(msg, errWhenNoGrantNotText.Error())
}

// strictJSON and strictYAML refuse a field the Policy struct does not declare.
//
// Without this, a misspelled field is silently dropped. A policy written with
// `deny_tools` instead of `deny_tool` parses, compiles, matches its agents and
// denies nothing, while the decision reads "allowed: request satisfies all
// matched policy rules". The operator sees a loaded policy, a matched agent and
// an allow, and concludes the guardrail works. An enforcement control that
// forgets is worse than no control, because it is believed.
func strictJSON(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

// strictYAML decodes document index (zero-based) of data into into, refusing a
// field the target does not declare. The documents before it are stepped over
// as nodes, not decoded, so every error keeps the line number the operator sees
// in the file, not the line number of a re-printed copy of it.
func strictYAML(data []byte, index int, into any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	for i := 0; i < index; i++ {
		var skipped yaml.Node
		if err := dec.Decode(&skipped); err != nil {
			return err
		}
	}
	return dec.Decode(into)
}

// decodeJSON reads every value in a JSON policy file, in order. Each value holds
// one policy or a list of policies, as a YAML document does. Data after a value
// is read as the next value, never ignored: a second object, or bytes that are
// not JSON, fails the file and is named by its position. A file with no value at
// all is refused with the decoder's io.EOF, as it always was.
func decodeJSON(data []byte) ([]Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var all []Policy
	for n := 1; ; n++ {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			if n == 1 {
				return nil, err
			}
			return all, nil
		}
		if err != nil {
			return nil, fmt.Errorf("value %d: %w", n, err)
		}
		docs, err := decodeJSONValue(raw)
		if err != nil {
			return nil, fmt.Errorf("value %d: %w", n, err)
		}
		all = append(all, docs...)
	}
}

// decodeJSONValue reads one JSON value as a list of policies, or failing that as
// one policy, with the strict field check.
func decodeJSONValue(raw []byte) ([]Policy, error) {
	var list []Policy
	err := strictJSON(raw, &list)
	if err == nil {
		return list, nil
	}
	if isUnknownFieldError(err) {
		return nil, err
	}
	var one Policy
	if err := strictJSON(raw, &one); err != nil {
		return nil, err
	}
	return []Policy{one}, nil
}

// decodeYAML reads every document in a YAML policy file, in order. Each document
// holds one policy or a list of policies, as it may in a JSON file. A document
// with nothing in it (a separator with nothing after it, or two in a row) holds
// no policy and is skipped.
//
// Any document that fails to decode fails the whole file, and the error names
// it by position. A load that kept the documents before a broken one would
// leave every rule after it out of force, with no message to say so.
func decodeYAML(data []byte) ([]Policy, error) {
	count, err := countYAMLDocuments(data)
	if err != nil {
		return nil, err
	}
	var all []Policy
	for i := 0; i < count; i++ {
		docs, err := decodeYAMLDocument(data, i)
		if err != nil {
			return nil, fmt.Errorf("document %d: %w", i+1, err)
		}
		all = append(all, docs...)
	}
	return all, nil
}

// countYAMLDocuments counts the documents in data. Each one is decoded into a
// node first, so a syntax error in any of them is found and named before any
// document is read as a policy.
func countYAMLDocuments(data []byte) (int, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	n := 0
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return 0, fmt.Errorf("document %d: %w", n+1, err)
		}
		n++
	}
}

// decodeYAMLDocument reads document index (zero-based) as a list of policies,
// or failing that as one policy, the same two shapes decodeJSON accepts.
func decodeYAMLDocument(data []byte, index int) ([]Policy, error) {
	if err := refuseUnwrittenWhenNoGrant(data, index); err != nil {
		return nil, err
	}
	var list []Policy
	err := strictYAML(data, index, &list)
	if err == nil {
		return list, nil
	}
	if isUnknownFieldError(err) {
		return nil, err
	}
	var one Policy
	if err := strictYAML(data, index, &one); err != nil {
		return nil, err
	}
	return []Policy{one}, nil
}

// refuseUnwrittenWhenNoGrant reads document index as nodes and refuses a
// when_no_grant whose value is not non-blank text. The decoder cannot: yaml.v3
// calls no unmarshaler on a null, so "when_no_grant:" with nothing after it would
// load as no floor, in a file that reads as if the operator had chosen one. A
// custom unmarshaler on Policy is no answer either: it would decode through a
// Node, which forgets KnownFields, and every misspelled field would load.
func refuseUnwrittenWhenNoGrant(data []byte, index int) error {
	var doc yaml.Node
	if err := strictYAML(data, index, &doc); err != nil {
		return err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil
	}
	top := doc.Content[0]
	entries := []*yaml.Node{top}
	if top.Kind == yaml.SequenceNode {
		entries = top.Content
	}
	for _, n := range entries {
		if n.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			v := n.Content[i+1]
			if n.Content[i].Value == "when_no_grant" &&
				(v.Kind != yaml.ScalarNode || v.Tag != "!!str" || strings.TrimSpace(v.Value) == "") {
				return errWhenNoGrantNotText
			}
		}
	}
	return nil
}

// The identity sources a request can come with, as the enforcement point reports
// them in identity_source. A request's source is never read from the agent, and
// any value that is not one of these is none.
const (
	// IdentitySourceAgentToken: the enforcement point verified an agent token at
	// its own door (agent-passport's delegation proof, the DPoP-bound token).
	IdentitySourceAgentToken = "agent-token"
	// IdentitySourceClientKey: the agent presented a static client key.
	IdentitySourceClientKey = "client-key"
	// IdentitySourceNone: the enforcement point knew no source, which is also
	// what an absent identity_source means. It is the weakest of the three.
	IdentitySourceNone = "none"
)

// IdentitySourceOf returns the identity source a request named, exactly as
// spelled: one of the three sources, or IdentitySourceNone for anything else,
// an empty value included. A source in another case, or with a space, is not
// one of the three, so it counts as none: an unknown value never earns a
// requirement that names a stronger source.
func IdentitySourceOf(s string) string {
	switch s {
	case IdentitySourceAgentToken, IdentitySourceClientKey, IdentitySourceNone:
		return s
	}
	return IdentitySourceNone
}

// refuseUnknownIdentitySource refuses a require_identity_source value that is
// not one of the three sources. A value that matched nothing would deny every
// request, or, in a typo of a source that is not weaker, pass one that should
// have been refused, so the load says which value it could not read.
func refuseUnknownIdentitySource(p Policy) error {
	for _, v := range p.RequireIdentitySource {
		if IdentitySourceOf(v) != v {
			return fmt.Errorf("policy %q: require_identity_source names %q, which is not an identity source; the identity sources are agent-token, client-key and none", p.Name, v)
		}
	}
	return nil
}

// Compile normalizes and validates policies, compiles each Target glob, and
// returns the resulting Set. Compile(nil) returns a valid, empty Set.
func Compile(policies []Policy) (*Set, error) {
	// Refused before normalize, which drops blank entries: a list of only blanks
	// would be left empty, and an empty allow_tool reads as no restriction.
	for _, p := range policies {
		if err := refuseBlankAllowTool(p); err != nil {
			return nil, err
		}
		if err := refuseBlankAllowModels(p); err != nil {
			return nil, err
		}
		if err := refuseMalformedGrantTool(p); err != nil {
			return nil, err
		}
		if err := refuseUnknownIdentitySource(p); err != nil {
			return nil, err
		}
	}
	norm := normalize(policies)

	out := make([]compiled, 0, len(norm))
	for _, p := range norm {
		if err := validate(p); err != nil {
			return nil, err
		}
		re, err := compileTargetGlob(p.Target)
		if err != nil {
			return nil, fmt.Errorf("policy %q: %w", p.Name, err)
		}
		out = append(out, compiled{Policy: p, re: re})
	}
	return &Set{policies: out, version: computeVersion(norm)}, nil
}

// RefuseListsThatNameNothing refuses a deny_tool or an allow_domains that holds
// blank entries and nothing else. An empty entry is dropped, so such a list loaded
// as no rule at all, in a policy that reads as if it had one; one of spaces was
// kept, as a tool nobody asks for or a domain nothing is.
//
// It is asked where a policy is written, by Load and by PUT, and not by Compile,
// which also reads the rows a store already holds: a row an earlier version
// accepted would keep the service from starting and every policy from being
// changed. A blank beside a name is dropped as it always was.
func RefuseListsThatNameNothing(p Policy) error {
	fields := ListsThatNameNothing(p)
	if len(fields) == 0 {
		return nil
	}
	name := p.Name
	if name == "" {
		name = p.Target
	}
	return fmt.Errorf("policy %q: %s holds only blank entries, which name nothing: %s", name, fields[0], map[string]string{
		"deny_tool":     "name a tool, or leave the key out",
		"allow_domains": "name a domain, or leave the key out for no restriction; to allow none, name one nothing can reach, such as none.invalid",
	}[fields[0]])
}

// ListsThatNameNothing returns the fields RefuseListsThatNameNothing refuses in p.
// Blank is what strings.TrimSpace leaves empty, so an invisible character that is
// not a space, a zero-width one for instance, reads as a name.
func ListsThatNameNothing(p Policy) []string {
	var out []string
	if len(p.DenyTool) > 0 && strings.TrimSpace(strings.Join(p.DenyTool, "")) == "" {
		out = append(out, "deny_tool")
	}
	if len(p.AllowDomains) > 0 && strings.TrimSpace(strings.Join(p.AllowDomains, "")) == "" {
		out = append(out, "allow_domains")
	}
	return out
}

// refuseBlankAllowTool refuses an allow_tool list holding a blank entry. A blank
// is dropped on normalization, so a list of only blanks would read as no
// restriction: the one way a line in a policy could widen what an agent may
// use without saying so.
func refuseBlankAllowTool(p Policy) error {
	for _, tool := range p.AllowTool {
		if strings.TrimSpace(tool) == "" {
			return fmt.Errorf("policy %q: allow_tool must not contain a blank entry: a blank is dropped and the list would read as no restriction", p.Name)
		}
	}
	return nil
}

// refuseBlankAllowModels is refuseBlankAllowTool for allow_models: a list of only
// blanks would be dropped to nothing, which reads as no restriction.
func refuseBlankAllowModels(p Policy) error {
	for _, m := range p.AllowModels {
		if strings.TrimSpace(m) == "" {
			return fmt.Errorf("policy %q: allow_models must not contain a blank entry: a blank is dropped and the list would read as no restriction", p.Name)
		}
	}
	return nil
}

// refuseMalformedGrantTool refuses a grant_tool entry that is blank, which
// normalization would drop, leaving a grant that reads as one and grants nothing,
// and an entry that holds "*" beside other text: grant_tool takes names, and
// "fetch*" would read as a glob and match no tool. The refusal says what to write.
func refuseMalformedGrantTool(p Policy) error {
	for _, tool := range p.GrantTool {
		t := strings.TrimSpace(tool)
		if t == "" {
			return fmt.Errorf("policy %q: grant_tool must not contain a blank entry; name a tool, or write %q for every tool", p.Name, GrantAllTools)
		}
		if t != GrantAllTools && strings.Contains(t, GrantAllTools) {
			return fmt.Errorf("policy %q: grant_tool entry %q is not a glob: name each tool, or write %q alone for every tool", p.Name, tool, GrantAllTools)
		}
	}
	return nil
}

// refuseMalformedNoGrant checks the floor and the grant against each other and
// against the target. It runs after normalize, so allow has become empty.
func refuseMalformedNoGrant(p Policy) error {
	switch w := p.WhenNoGrant; {
	case w == "" || w == WhenNoGrantHold:
	case strings.EqualFold(strings.TrimSpace(string(w)), "deny"):
		return fmt.Errorf("policy %q: when_no_grant %q is refused: a tool call nothing grants waits for a person and is never denied; write hold, and use deny_tool or allow_tool to refuse a tool", p.Name, string(w))
	default:
		return fmt.Errorf("policy %q: when_no_grant %q is not one of hold or allow", p.Name, string(w))
	}
	if len(p.GrantTool) == 0 {
		return nil
	}
	if p.WhenNoGrant != "" {
		return fmt.Errorf("policy %q: when_no_grant and grant_tool are refused in one policy: one holds and the other lifts, so write the floor and each grant as policies of their own", p.Name)
	}
	if !PinsTrustDomain(p.Target) {
		return fmt.Errorf("policy %q: grant_tool on target %q is refused: a grant must name the trust domain it is for, so write the target as agent://<domain> or agent://<domain>/..., for example agent://acme.example/agents/*", p.Name, p.Target)
	}
	return nil
}

// refuseMalformedOrg refuses an org that could never be the org of a key, or
// that reads as no org: one with surrounding space (WARDRYX_KEYS trims every
// org, so it would match no key and the policy would silently govern nothing),
// one that is only space (it would read as across orgs), and one holding a
// control character.
func refuseMalformedOrg(p Policy) error {
	if p.Org == "" {
		return nil
	}
	if strings.TrimSpace(p.Org) != p.Org {
		return fmt.Errorf("policy %q: org %q has surrounding space, so it would match no key; write the org as WARDRYX_KEYS names it", p.Name, p.Org)
	}
	for _, r := range p.Org {
		if unicode.IsControl(r) {
			return fmt.Errorf("policy %q: org must not contain a control character", p.Name)
		}
	}
	return nil
}

func validate(p Policy) error {
	if p.Target == "" {
		return fmt.Errorf("policy %q: target is required", p.Name)
	}
	if err := refuseMalformedOrg(p); err != nil {
		return err
	}
	// YAML writes .nan and .inf. No cost is above either, so the limit could never
	// fire, and neither can be hashed into a PolicyVersion.
	for _, limit := range []struct {
		field string
		usd   *float64
	}{{"require_human_above_usd", p.RequireHumanAboveUSD}, {"deny_above_usd", p.DenyAboveUSD}} {
		if limit.usd != nil && (math.IsNaN(*limit.usd) || math.IsInf(*limit.usd, 0)) {
			return fmt.Errorf("policy %q: %s must be a finite number; leave the key out for no limit", p.Name, limit.field)
		}
	}
	if p.RequireHumanAboveUSD != nil && *p.RequireHumanAboveUSD < 0 {
		return fmt.Errorf("policy %q: require_human_above_usd must not be negative", p.Name)
	}
	if p.DenyAboveUSD != nil && *p.DenyAboveUSD < 0 {
		return fmt.Errorf("policy %q: deny_above_usd must not be negative", p.Name)
	}
	if p.MaxSteps < 0 {
		return fmt.Errorf("policy %q: max_steps must not be negative", p.Name)
	}
	if p.MaxChainDepth < 0 {
		return fmt.Errorf("policy %q: max_chain_depth must not be negative", p.Name)
	}
	if p.MaxChainDepth > chain.MaxDepth {
		// A cap above the stack-wide one can never fire, and a rule that can
		// never fire reads as a control and is not. SPEC 5.1 refuses a longer
		// chain before any policy is consulted.
		return fmt.Errorf(
			"policy %q: max_chain_depth %d is above the stack-wide cap of %d, so it could never fire",
			p.Name, p.MaxChainDepth, chain.MaxDepth)
	}
	if p.DenyIfSignal != nil {
		return fmt.Errorf("policy %q: deny_if_signal is refused: a signal is a probability, and a probability can only hold an action for a person, never deny it; use hold_if_signal", p.Name)
	}
	if p.HoldIfSignal != nil {
		if err := p.HoldIfSignal.validate(p.Name); err != nil {
			return err
		}
	}
	if err := refuseMalformedNoGrant(p); err != nil {
		return err
	}
	if p.RequireRootPrincipal != "" {
		if _, err := compileGlob(p.RequireRootPrincipal); err != nil {
			return fmt.Errorf("policy %q: require_root_principal %q is not a valid glob: %w",
				p.Name, p.RequireRootPrincipal, err)
		}
	}
	return nil
}

// normalize returns a defensive copy of policies with Name defaulted, and
// DenyTool, AllowTool, AllowModels, AllowDomains and GrantTool deduplicated, sorted, and stripped of blank entries,
// then sorts the policies themselves by (target, name, org). The result is
// deterministic regardless of the input's source-file or field order, which
// is what makes computeVersion stable across equivalent policy sets.
func normalize(policies []Policy) []Policy {
	out := make([]Policy, len(policies))
	for i, p := range policies {
		np := p
		np.DenyTool = sortedUnique(p.DenyTool)
		np.AllowTool = sortedUnique(p.AllowTool)
		np.AllowModels = sortedUnique(p.AllowModels)
		np.AllowDomains = sortedUnique(p.AllowDomains)
		np.GrantTool = sortedUnique(p.GrantTool)
		np.RequireIdentitySource = sortedUnique(p.RequireIdentitySource)
		np.RequireHumanAboveUSD = cloneUSD(p.RequireHumanAboveUSD)
		np.DenyAboveUSD = cloneUSD(p.DenyAboveUSD)
		np.HoldIfSignal = p.HoldIfSignal.clone()
		// The default is stored as the default, as when_absent's is: writing allow
		// and leaving the key out are one policy, with one PolicyVersion.
		if np.WhenNoGrant == WhenNoGrantAllow {
			np.WhenNoGrant = ""
		}
		if np.Name == "" {
			np.Name = np.Target
		}
		out[i] = np
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Org < out[j].Org
	})
	return out
}

// cloneUSD returns a fresh pointer holding the same value as p, or nil if p
// is nil. normalize's defensive copy already gives every Policy its own
// DenyTool/AllowDomains backing arrays (invariant 11's read side: a copy
// of a struct is not a copy of what it points at); RequireHumanAboveUSD and
// DenyAboveUSD are pointers for the same presence-tracking reason a slice
// is a reference, so they get the same treatment here rather than being
// the one field left aliased to the caller's own copy.
func cloneUSD(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func sortedUnique(ss []string) []string {
	if len(ss) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(ss))
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// computeVersion is PolicyVersion: a short, stable sha256 hex digest of the
// normalized policy set's canonical JSON form. policies must already be
// normalize()'d so that equivalent sets always serialize identically.
func computeVersion(policies []Policy) string {
	if policies == nil {
		policies = []Policy{}
	}
	b, err := json.Marshal(policies)
	if err != nil {
		// Policy only holds strings, a float64, an int, and a bool: it
		// always marshals.
		panic(fmt.Sprintf("policy: marshal normalized set: %v", err))
	}
	sum := sha256.Sum256(b)
	const shortLen = 12 // hex characters (48 bits): short like a git abbreviated hash, long enough to be collision-safe for one operator's policy history
	return hex.EncodeToString(sum[:])[:shortLen]
}

// compileGlob turns an agent:// glob into an anchored regular expression.
// "*" matches any run of characters (including "/"), "?" matches exactly
// one character, and every other character matches itself literally.
func compileGlob(pattern string) (*regexp.Regexp, error) { return compileGlobFlags(pattern, "") }

// compileTargetGlob is compileGlob for a policy's target, where "*" and "?" match
// a line break as well. In a regular expression "." stops at one, so "*" matched
// every agent id except one holding a line break, and /v1/decide takes an id as
// sent: a deny_tool on "*" let exactly that id walk past. Everywhere else a glob
// is read, a pattern that does not match refuses (a key's agents, allow_models,
// require_root_principal), so those keep the narrower reading.
func compileTargetGlob(pattern string) (*regexp.Regexp, error) {
	return compileGlobFlags(pattern, "(?s)")
}

func compileGlobFlags(pattern, flags string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("empty target glob")
	}
	escaped := regexp.QuoteMeta(pattern)
	escaped = strings.ReplaceAll(escaped, `\*`, `.*`)
	escaped = strings.ReplaceAll(escaped, `\?`, `.`)
	re, err := regexp.Compile(flags + "^" + escaped + "$")
	if err != nil {
		return nil, fmt.Errorf("invalid target glob %q: %w", pattern, err)
	}
	return re, nil
}

// MatchesGlob reports whether `value` matches `pattern` in the same syntax
// Target uses. A line break in value matches no "*" and no "?": every caller
// reads a pattern that does not match as a refusal.
//
// Exported because the PDP matches a chain's ROOT against
// [Policy.RequireRootPrincipal], and a second glob implementation over there
// would be two answers to "does this pattern match", which is the same class of
// drift a second signature verifier would be.
func MatchesGlob(pattern, value string) bool {
	re, err := compileGlob(pattern)
	if err != nil {
		// A pattern that does not compile was refused at validate time, so
		// reaching here means the set was built without validation. Matching
		// nothing is the safe answer: a rule that matches nothing denies,
		// because every caller of this treats "no match" as a refusal.
		return false
	}
	return re.MatchString(value)
}

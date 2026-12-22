package pdp_test

import (
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/policy"
)

// A reference model of Decide (CLAUDE.md invariant 53).
//
// The model is written from the rules Decide documents, and shares no code with
// it that decides anything: it sits outside the package, reads the policies as they were written and
// not as Compile normalized them, matches globs without a regular expression,
// and knows what every approval token says because the generator minted it, not
// because it decoded one. It asks every rule and picks the answer from the full
// list of objections, where Decide returns at the first. The two are then asked
// the same random questions, drawn from vocabularies small enough that rules
// collide, and must agree on the verdict, the rule, the policy and every flag.

const modelSecret = "model-secret"

// modelToken is an approval token and what the generator knows about it.
type modelToken struct {
	presented bool
	text      string
	// genuine: signed under the engine's secret and not expired.
	genuine  bool
	agent    string
	run      string
	tools    []string
	maxCost  float64
	boundTo  *pdp.ToolCall
	describe string
}

type modelVerdict struct {
	decision  string
	rule      int
	policy    string // empty when the rule names none
	subject   string // the tool, domain or signal the reason must quote
	needsOK   bool   // ApprovalTokenRequired
	holdKind  string
	preview   bool
	cacheable bool
	// spared: held, by a token good for the cost and for no call.
	spared bool
}

func modelGlob(pattern, s string, acrossLines bool) bool {
	v := []rune(s)
	// reach[i] says pattern consumed so far can end at v[:i].
	reach := make([]bool, len(v)+1)
	reach[0] = true
	for _, c := range pattern {
		next := make([]bool, len(v)+1)
		for i := range reach {
			if c == '*' {
				next[i] = reach[i] || (i > 0 && next[i-1] && (acrossLines || v[i-1] != '\n'))
			} else if i > 0 && reach[i-1] {
				next[i] = v[i-1] == c || (c == '?' && (acrossLines || v[i-1] != '\n'))
			}
		}
		reach = next
	}
	return reach[len(v)]
}

// modelFold is one spelling per name: surrounding space gone, and every rune
// replaced by the smallest rune that differs from it only in case.
func modelFold(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, strings.TrimSpace(s))
}

func modelNames(list []string, name string) bool {
	for _, l := range list {
		if modelFold(l) == modelFold(name) {
			return true
		}
	}
	return false
}

func modelHas(list []string, v string) bool {
	for _, l := range list {
		if l == v {
			return true
		}
	}
	return false
}

func modelPinned(target string) bool {
	rest, ok := strings.CutPrefix(target, "agent://")
	domain, _, _ := strings.Cut(rest, "/")
	return ok && domain != "" && !strings.ContainsAny(domain, "*?")
}

// modelCacheSafe says p constrains nothing but the agent and the tool list, so
// that a verdict under it may be served again. It lists what is safe, where
// Decide lists what is not: a field neither list names shows up as a difference.
func modelCacheSafe(p policy.Policy, hasCall bool) bool {
	rest := p
	rest.Name, rest.Target, rest.Org = "", "", ""
	rest.DenyIfUnattested, rest.RequirePreview = false, false
	if !hasCall {
		rest.DenyTool = nil
	}
	if rest.WhenNoGrant == policy.WhenNoGrantAllow { // the default, written out
		rest.WhenNoGrant = ""
	}
	return reflect.ValueOf(rest).IsZero()
}

func modelDecide(written []policy.Policy, req pdp.DecideRequest, tok modelToken) modelVerdict {
	var matched []policy.Policy
	for _, p := range written {
		if (p.Org == "" || p.Org == req.Org) && modelGlob(p.Target, req.AgentID, true) {
			matched = append(matched, p)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].Target+"\x00"+matched[i].Name < matched[j].Target+"\x00"+matched[j].Name
	})

	out := modelVerdict{cacheable: true}
	for _, p := range matched {
		out.cacheable = out.cacheable && modelCacheSafe(p, req.ToolCall != nil)
		out.preview = out.preview || (p.RequirePreview && req.ToolCall != nil)
	}

	type objection struct{ policy, subject string }
	objections := map[int]objection{}
	object := func(rule int, name, subject string) {
		if _, already := objections[rule]; !already {
			objections[rule] = objection{name, subject}
		}
	}

	// Rule 1.
	seen := map[string]bool{}
	for _, entry := range req.OnBehalfOf {
		if seen[entry] || !(strings.HasPrefix(entry, "agent://") || strings.HasPrefix(entry, "user://")) {
			object(1, "", "")
		}
		seen[entry] = true
	}
	if len(req.OnBehalfOf) > 32 {
		object(1, "", "")
	}

	tools := append([]string{}, req.ToolNames...)
	if req.ToolCall != nil {
		tools = append(tools, req.ToolCall.Name)
	}
	for _, tool := range tools {
		for _, p := range matched {
			if modelNames(p.DenyTool, tool) {
				object(2, p.Name, tool)
			}
			if len(p.AllowTool) > 0 && !modelNames(p.AllowTool, tool) {
				object(3, p.Name, tool)
			}
		}
	}
	for _, d := range req.Domains {
		for _, p := range matched {
			if len(p.AllowDomains) > 0 && !modelHas(p.AllowDomains, d) {
				object(11, p.Name, d)
			}
		}
	}

	source := req.IdentitySource
	if source != "agent-token" && source != "client-key" {
		source = "none"
	}
	unattested := modelHas([]string{"", "none", "n/a", "na", "null", "nil", "-", "unattested", "unknown"},
		strings.ToLower(strings.TrimSpace(req.AttestationMethod)))
	plainModel := utf8.ValidString(req.Model) && strings.TrimSpace(req.Model) != "" && !strings.ContainsFunc(req.Model, unicode.IsControl)

	for _, p := range matched {
		if p.MaxChainDepth > 0 && len(req.OnBehalfOf) > p.MaxChainDepth {
			object(4, p.Name, "")
		}
		if p.RequireRootPrincipal != "" && (len(req.OnBehalfOf) == 0 || !modelGlob(p.RequireRootPrincipal, req.OnBehalfOf[0], false)) {
			object(5, p.Name, "")
		}
		if p.DenyIfChainUnproven && len(req.OnBehalfOf) > 0 && !req.ChainProven {
			object(6, p.Name, "")
		}
		if p.DenyIfUnattested && unattested {
			object(7, p.Name, "")
		}
		if len(p.RequireIdentitySource) > 0 && !modelHas(p.RequireIdentitySource, source) {
			object(8, p.Name, "")
		}
		if len(p.AllowModels) > 0 && req.ToolCall == nil && !req.ModelAbsent {
			named := false
			for _, pattern := range p.AllowModels {
				named = named || modelGlob(pattern, req.Model, false)
			}
			if !plainModel || !named {
				object(9, p.Name, req.Model)
			}
		}
	}

	// The limits name the strictest policy that is exceeded, not the first.
	strictest := func(rule int, exceeded func(policy.Policy) (limit float64, over bool)) {
		best := math.Inf(1)
		for _, p := range matched {
			if limit, over := exceeded(p); over && (limit < best || objections[rule].policy == "") {
				best = limit
				objections[rule] = objection{p.Name, ""}
			}
		}
	}
	strictest(10, func(p policy.Policy) (float64, bool) {
		return float64(p.MaxSteps), p.MaxSteps > 0 && req.Steps >= p.MaxSteps
	})
	above := func(limit *float64) (float64, bool) {
		if limit == nil {
			return 0, false
		}
		return *limit, req.EstCostUSD > *limit
	}
	strictest(12, func(p policy.Policy) (float64, bool) { return above(p.DenyAboveUSD) })
	strictest(13, func(p policy.Policy) (float64, bool) { return above(p.RequireHumanAboveUSD) })

	// Two gates exist because nobody could vouch for this call, so only an
	// approval of this very call opens them: a signal that never arrived, and a
	// tool nothing grants.
	silent, ungranted := false, false
	for _, p := range matched {
		rule := p.HoldIfSignal
		if rule == nil {
			continue
		}
		arrived := false
		for _, s := range req.Signals {
			if modelFold(s.Name) != modelFold(rule.Name) {
				continue
			}
			arrived = true
			if modelNames(rule.Values, s.Value) && s.Probability >= *rule.MinProbability {
				object(14, p.Name, s.Value)
			}
		}
		if !arrived && req.ToolCall != nil && rule.WhenAbsent == "hold" {
			object(14, p.Name, req.ToolCall.Name)
			silent = true
		}
	}
	if req.ToolCall != nil {
		for _, floor := range matched {
			if floor.WhenNoGrant != policy.WhenNoGrantHold {
				continue
			}
			for _, tool := range tools {
				granted := false
				for _, p := range matched {
					granted = granted || modelPinned(p.Target) && !strings.Contains(req.AgentID, "\n") &&
						(modelNames(p.AllowTool, tool) || modelNames(p.GrantTool, tool) || modelNames(p.GrantTool, "*"))
				}
				if !granted {
					object(15, floor.Name, tool)
					ungranted = true
				}
			}
		}
	}

	answer := func(decision string, rule int) modelVerdict {
		out.decision, out.rule = decision, rule
		out.policy, out.subject = objections[rule].policy, objections[rule].subject
		if rule == 1 {
			out.cacheable, out.preview = false, false
		}
		return out
	}
	for rule := 1; rule <= 12; rule++ {
		if _, no := objections[rule]; no {
			return answer(pdp.Deny, rule)
		}
	}
	for rule := 13; rule <= 15; rule++ {
		if _, no := objections[rule]; !no {
			continue
		}
		out.needsOK = true
		if rule == 15 {
			out.holdKind = pdp.HoldKindNoGrant
		}
		switch {
		case modelTokenOpens(tok, req, silent || ungranted):
			return answer(pdp.Allow, rule)
		case rule == 13 && silent && modelTokenOpens(tok, req, ungranted):
			// A good approval of the cost, and not of this call. The signal
			// that never arrived is still unanswered, and a missing signal
			// holds: it never turns an approval into a refusal.
			out.spared = true
			return answer(pdp.Hold, rule)
		case rule == 13 && tok.presented:
			return answer(pdp.Deny, rule)
		default:
			return answer(pdp.Hold, rule)
		}
	}
	return answer(pdp.Allow, 16)
}

func modelTokenOpens(tok modelToken, req pdp.DecideRequest, onlyThisCall bool) bool {
	if !tok.presented || !tok.genuine || tok.agent != req.AgentID || tok.run != req.RunID || req.EstCostUSD > tok.maxCost {
		return false
	}
	want, have := append([]string{}, tok.tools...), append([]string{}, req.ToolNames...)
	sort.Strings(want)
	sort.Strings(have)
	if strings.Join(want, "\x00") != strings.Join(have, "\x00") || len(want) != len(have) {
		return false
	}
	if tok.boundTo == nil {
		return !onlyThisCall
	}
	c := req.ToolCall
	return c != nil && c.Name == tok.boundTo.Name && c.Target == tok.boundTo.Target &&
		string(c.Arguments) == string(tok.boundTo.Arguments) && c.ArgumentsTruncated == tok.boundTo.ArgumentsTruncated
}

// modelSentence is what each rule's reason says and no other rule's does.
var modelSentence = map[int]string{
	1: "invalid on_behalf_of delegation chain", 2: "is denied by policy", 3: "is not in the allow_tool of policy",
	4: "max_chain_depth", 5: "require_root_principal", 6: "requires a proved delegation", 7: "requires a live attestation",
	8: "requires identity source", 9: "is not in the allow_models of policy", 10: "step budget exhausted",
	11: "is not allowed by policy", 12: "hard ceiling", 13: "threshold", 14: "hold_if_signal", 15: "when_no_grant", 16: "allowed: ",
}

func modelDiff(want modelVerdict, got pdp.DecideResponse) string {
	var diffs []string
	check := func(field string, w, g any) {
		if w != g {
			diffs = append(diffs, fmt.Sprintf("%s: the model says %v, Decide says %v", field, w, g))
		}
	}
	check("decision", want.decision, got.Decision)
	check("approval_token_required", want.needsOK, got.ApprovalTokenRequired)
	check("hold_kind", want.holdKind, got.HoldKind)
	check("require_preview", want.preview, got.RequirePreview)
	check("cacheable", want.cacheable, got.Cacheable)
	if s := modelSentence[want.rule]; !strings.Contains(got.Reason, s) {
		diffs = append(diffs, fmt.Sprintf("the model says rule %d (%q)", want.rule, s))
	}
	if want.policy != "" && !strings.Contains(got.Reason, fmt.Sprintf("policy %q", want.policy)) {
		diffs = append(diffs, fmt.Sprintf("the model says policy %q", want.policy))
	}
	if want.subject != "" && !strings.Contains(got.Reason, fmt.Sprintf("%q", want.subject)) {
		diffs = append(diffs, fmt.Sprintf("the model says it is about %q", want.subject))
	}
	return strings.Join(diffs, "\n  ")
}

// ---- the questions ----

type modelGen struct{ *rand.Rand }

func modelPick[T any](g modelGen, of ...T) T { return of[g.Intn(len(of))] }
func (g modelGen) one(in int) bool           { return g.Intn(in) == 0 }

func modelSome(g modelGen, atMost int, of ...string) []string {
	var out []string
	for range g.Intn(atMost + 1) {
		out = append(out, modelPick(g, of...))
	}
	return out
}

// Two spellings of one tool, one that folds to it only through Unicode, and two
// others.
var modelTools = []string{"send", " SEND", "\u017fend", "rm", "ls"}

func (g modelGen) usd() *float64 {
	v := modelPick(g, 0, 0.5, 1.0, 5.0)
	return &v
}

func (g modelGen) policy(i int) policy.Policy {
	p := policy.Policy{
		Name:   fmt.Sprintf("p%d", i),
		Target: modelPick(g, "*", "agent://*", "agent://acme/*", "agent://acme/bot", "agent://acme/bo?", "agent://ac*/bot", "agent://acme/bot*", "agent://other/*"),
		Org:    modelPick(g, "", "", "", "o1", "o2"),
	}
	// One to three fields each, so that no rule is always hidden behind an
	// earlier one.
	for range 1 + g.Intn(3) {
		switch g.Intn(18) {
		case 0:
			p.DenyTool = modelSome(g, 2, modelTools...)
		case 1:
			p.AllowTool = modelSome(g, 3, modelTools...)
		case 2:
			p.AllowModels = modelSome(g, 2, "gpt-5", "gpt*", "?pt-5", "*")
		case 3:
			p.AllowDomains = modelSome(g, 2, "a.example", "b.example")
		case 4, 5:
			p.RequireHumanAboveUSD = g.usd()
		case 6:
			p.DenyAboveUSD = g.usd()
		case 7:
			p.MaxSteps = g.Intn(4)
		case 8:
			p.DenyIfUnattested = true
		case 9:
			p.RequireIdentitySource = modelSome(g, 2, "agent-token", "client-key", "none")
		case 10:
			p.DenyIfChainUnproven = true
		case 11:
			p.MaxChainDepth = modelPick(g, 0, 1, 2, 32)
		case 12:
			p.RequireRootPrincipal = modelPick(g, "user://*", "user://ali?e", "agent://*")
		case 13, 14:
			at := modelPick(g, 0, 0.5, 0.8, 1.0)
			p.HoldIfSignal = &policy.SignalRule{Name: modelPick(g, "risk", "other"), Values: []string{modelPick(g, "bad", "worse")},
				MinProbability: &at, WhenAbsent: modelPick(g, "", "allow", "hold", "hold")}
		case 15:
			p.WhenNoGrant = modelPick(g, policy.WhenNoGrantHold, policy.WhenNoGrantHold, policy.WhenNoGrantAllow)
		case 16:
			p.GrantTool = modelSome(g, 2, append([]string{"*"}, modelTools...)...)
		case 17:
			p.RequirePreview = true
		}
	}
	// What Compile refuses: a grant on a target that pins no domain, and a
	// floor and a grant in one policy.
	if !modelPinned(p.Target) || p.WhenNoGrant == policy.WhenNoGrantHold {
		p.GrantTool = nil
	}
	return p
}

// gates is a cost threshold beside two signal rules, one of which holds on
// absence, in either order: which rule is asked first must not matter.
func (g modelGen) gates() []policy.Policy {
	at, threshold := 0.8, 0.5
	hold := func(name, signal, absent string) policy.Policy {
		return policy.Policy{Name: name, Target: "*", HoldIfSignal: &policy.SignalRule{Name: signal, Values: []string{"bad"}, MinProbability: &at, WhenAbsent: absent}}
	}
	names := []string{"g1", "g2"}
	g.Shuffle(2, func(i, j int) { names[i], names[j] = names[j], names[i] })
	return []policy.Policy{{Name: "g0", Target: "*", RequireHumanAboveUSD: &threshold}, hold(names[0], "risk", ""), hold(names[1], "other", "hold")}
}

func (g modelGen) request() pdp.DecideRequest {
	req := pdp.DecideRequest{
		AgentID:           modelPick(g, "agent://acme/bot", "agent://acme/bot", "agent://acme/box", "agent://acme/bo", "agent://other/bot", "bot", "agent://acme/bot\nx"),
		Org:               modelPick(g, "", "o1", "o1", "o2", "O1"),
		RunID:             modelPick(g, "r1", "r2"),
		ToolNames:         modelSome(g, 2, modelTools...),
		Domains:           modelSome(g, 2, "a.example", "a.example", "b.example", "A.example", " a.example"),
		Steps:             g.Intn(4),
		Model:             modelPick(g, "gpt-5", "gpt-5", "GPT-5", "", " ", "gpt-5\n", "gpt-5\t", "gpt-\xff"),
		ModelAbsent:       g.one(3),
		EstCostUSD:        modelPick(g, 0, 0.5, 0.75, 1, 2, 5, 6),
		AttestationMethod: modelPick(g, "spiffe-svid", "dpop-key", "nonesuch", "", "NONE ", " n/a", "Unknown", "-"),
		IdentitySource:    modelPick(g, "agent-token", "client-key", "none", "", "Agent-Token"),
		ChainProven:       g.one(2),
	}
	switch g.Intn(12) {
	case 0:
		req.OnBehalfOf = []string{"user://alice", "agent://acme/a", "user://alice"}
	case 1:
		req.OnBehalfOf = []string{"user://alice", "mailto:bob"}[g.Intn(2):]
	case 2:
		for i := range 32 + g.Intn(2) {
			req.OnBehalfOf = append(req.OnBehalfOf, fmt.Sprintf("user://u%d", i))
		}
	case 3, 4, 5, 6:
		req.OnBehalfOf = []string{modelPick(g, "user://alice", "user://bob", "agent://acme/a", "user://al\nice"), "agent://acme/b", "agent://acme/c"}[:1+g.Intn(3)]
	}
	for range g.Intn(3) {
		req.Signals = append(req.Signals, pdp.Signal{Name: modelPick(g, "risk", " Risk", "other"), Value: modelPick(g, "bad", "BAD ", "worse", "fine"),
			Probability: modelPick(g, 0, 0.5, 0.79, 0.8, 1, math.NaN())})
	}
	if !g.one(3) {
		req.ToolCall = g.call()
	}
	return req
}

func (g modelGen) call() *pdp.ToolCall {
	c := &pdp.ToolCall{Name: modelPick(g, modelTools...), Target: modelPick(g, "", "mail"), ArgumentsTruncated: g.one(4)}
	if !c.ArgumentsTruncated {
		c.Arguments = []byte(modelPick(g, "", `{"to":"a"}`, `{"to": "a"}`))
	}
	return c
}

// token presents, for req, an approval that fits it, or one that misses in
// exactly one respect.
func (g modelGen) token(t *testing.T, req pdp.DecideRequest) modelToken {
	tok := modelToken{presented: true, genuine: true, agent: req.AgentID, run: req.RunID,
		tools: append([]string{}, req.ToolNames...), maxCost: req.EstCostUSD, describe: "fits"}
	if g.one(3) {
		tok.maxCost++
	}
	g.Shuffle(len(tok.tools), func(i, j int) { tok.tools[i], tok.tools[j] = tok.tools[j], tok.tools[i] })
	if req.ToolCall != nil && !g.one(3) {
		tok.boundTo = req.ToolCall
	}
	secret, ttl := modelSecret, time.Hour
	switch g.Intn(16) {
	case 0, 1, 2:
		return modelToken{describe: "none"}
	case 3:
		return modelToken{presented: true, text: modelPick(g, "x", "a.b", "a.b.c", "."), describe: "garbage"}
	case 4:
		tok.agent, tok.describe = modelPick(g, "agent://acme/someone-else", strings.ToUpper(req.AgentID)), "another agent"
	case 5:
		tok.run, tok.describe = "r9", "another run"
	case 6:
		tok.describe = "another tool set"
		if len(tok.tools) > 0 && g.one(2) {
			tok.tools = tok.tools[:len(tok.tools)-1]
		} else {
			tok.tools = append(tok.tools, "ls")
		}
	case 7:
		tok.maxCost, tok.describe = req.EstCostUSD-0.25, "a lower cost"
	case 8:
		tok.genuine, secret, tok.describe = false, "another secret", "another secret"
	case 9:
		tok.genuine, ttl, tok.describe = false, -time.Hour, "expired"
	case 10:
		tok.boundTo, tok.describe = g.call(), "another call, perhaps"
	}
	digest := ""
	if tok.boundTo != nil {
		digest = approval.ToolCallDigest(tok.boundTo.Name, tok.boundTo.Target, tok.boundTo.Arguments, tok.boundTo.ArgumentsTruncated)
	}
	var err error
	if tok.text, _, err = approval.MintApprovalTokenForCall([]byte(secret), tok.agent, tok.run, tok.tools, tok.maxCost, digest, ttl); err != nil {
		t.Fatalf("mint: %v", err)
	}
	return tok
}

func modelEngine(t *testing.T, seed int64, ps []policy.Policy) *pdp.Engine {
	t.Helper()
	set, err := policy.Compile(ps)
	if err != nil {
		t.Fatalf("seed %d: the generator wrote a set Compile refuses, so nothing was compared: %v", seed, err)
	}
	return pdp.New(set, []byte(modelSecret))
}

const modelSets, modelQuestions = 6000, 10

func TestDecideAgreesWithItsModel(t *testing.T) {
	outcomes := map[string]int{}
	for seed := int64(1); seed <= modelSets; seed++ {
		g := modelGen{rand.New(rand.NewSource(seed))}
		var written []policy.Policy
		for i := range g.Intn(5) {
			written = append(written, g.policy(i))
		}
		if g.one(6) {
			written = append(written, g.gates()...)
		}
		engine := modelEngine(t, seed, written)

		// The same rules in another order, with a rule of an org nobody asks in.
		other := append([]policy.Policy{{Name: "foreign", Target: "*", Org: "o9", DenyTool: modelTools, MaxSteps: 1, WhenNoGrant: policy.WhenNoGrantHold}}, written...)
		g.Shuffle(len(other), func(i, j int) { other[i], other[j] = other[j], other[i] })
		shuffled := modelEngine(t, seed, other)

		for q := range modelQuestions {
			req := g.request()
			tok := g.token(t, req)
			req.ApprovalToken = tok.text
			before := fmt.Sprintf("%#v %+v", req, req.ToolCall)

			want, got := modelDecide(written, req, tok), engine.Decide(req)
			if diff := modelDiff(want, got); diff != "" {
				t.Fatalf("seed %d question %d:\n  %s\nreason: %s\ntoken: %s, bound to %+v\nrequest: %+v\ncall: %+v\npolicies:\n%s",
					seed, q, diff, got.Reason, tok.describe, tok.boundTo, req, req.ToolCall, modelPrint(written))
			}
			if after := fmt.Sprintf("%#v %+v", req, req.ToolCall); after != before {
				t.Fatalf("seed %d question %d: Decide changed the request:\n%s\n%s", seed, q, before, after)
			}
			again := shuffled.Decide(req)
			again.PolicyVersion = got.PolicyVersion
			if again != got {
				t.Fatalf("seed %d question %d: the order the policies were written in, or a policy of another org, changed the answer:\n%+v\n%+v\npolicies:\n%s",
					seed, q, got, again, modelPrint(written))
			}
			outcome := fmt.Sprintf("rule %d %s", want.rule, want.decision)
			if want.spared {
				outcome += ", the token names no call"
			}
			outcomes[outcome]++
		}
	}

	// A model asked no question a rule answers would agree with anything.
	var every []string
	for rule := 1; rule <= 12; rule++ {
		every = append(every, fmt.Sprintf("rule %d deny", rule))
	}
	every = append(every, "rule 13 hold", "rule 13 hold, the token names no call", "rule 13 allow", "rule 13 deny", "rule 14 hold", "rule 14 allow", "rule 15 hold", "rule 15 allow", "rule 16 allow")
	for _, o := range every {
		if outcomes[o] < 50 {
			t.Errorf("measured nothing for %q: %d of %d questions ended there, want at least 50", o, outcomes[o], modelSets*modelQuestions)
		}
	}
	if len(outcomes) != len(every) {
		t.Errorf("an outcome the rules do not have: %v", outcomes)
	}
	t.Logf("%d decisions compared: %v", modelSets*modelQuestions, outcomes)
}

func modelPrint(ps []policy.Policy) string {
	var b strings.Builder
	for _, p := range ps {
		v := reflect.ValueOf(p)
		for i := range v.NumField() {
			if f := v.Field(i); !f.IsZero() {
				if f.Kind() == reflect.Pointer {
					f = f.Elem()
				}
				fmt.Fprintf(&b, "  %s=%+v", v.Type().Field(i).Name, f.Interface())
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// TestTheModelReadsEveryField fails when a policy, a signal rule or a request
// gains a field: until the model and the generator learn it, the comparison
// above says nothing about it.
func TestTheModelReadsEveryField(t *testing.T) {
	for _, c := range []struct {
		of    any
		knows string
	}{
		{policy.Policy{}, "Name Target Org DenyTool AllowTool AllowModels AllowDomains RequireHumanAboveUSD DenyAboveUSD MaxSteps DenyIfUnattested " +
			"RequireIdentitySource DenyIfChainUnproven MaxChainDepth RequireRootPrincipal HoldIfSignal DenyIfSignal WhenNoGrant GrantTool RequirePreview"},
		{policy.SignalRule{}, "Name Values MinProbability WhenAbsent"},
		{pdp.DecideRequest{}, "AgentID Org RunID OnBehalfOf ToolNames Domains Steps Model ModelAbsent EstCostUSD AttestationMethod IdentitySource " +
			"ChainProven ApprovalToken Signals ToolCall"},
	} {
		typ := reflect.TypeOf(c.of)
		var has []string
		for i := range typ.NumField() {
			has = append(has, typ.Field(i).Name)
		}
		knows := strings.Fields(c.knows)
		sort.Strings(has)
		sort.Strings(knows)
		if !reflect.DeepEqual(has, knows) {
			t.Errorf("%v has the fields %v and the model knows %v: teach the model and its generator the difference", typ, has, knows)
		}
	}
}

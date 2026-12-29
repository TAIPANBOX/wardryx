package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/policy"
	"github.com/TAIPANBOX/wardryx/internal/sloburn"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

// A person grants a call as it was held: for a reason, under signals, from an agent
// known in some way. wardryx applies that grant by itself only while none of it is new
// or worse (CLAUDE.md invariant 59). Here one request is granted, and each case changes
// one thing about its repeat.

// surePol holds a destructive call from 0.95, so a probability can cross it without
// changing what a person reads as "destructive, about 0.9".
func surePol() policy.Policy {
	return policy.Policy{Name: "sure", Target: "agent://*",
		HoldIfSignal: &policy.SignalRule{Name: "risk", Values: []string{"destructive"}, MinProbability: usd(0.95)}}
}

func risk(value string, p float64, source, answer string) map[string]any {
	return map[string]any{"name": "risk", "value": value, "probability": p, "source": source, "answer_id": answer}
}

// circumstances is the body of the request that is granted, with change laid over it.
func circumstances(t *testing.T, change map[string]any) string {
	t.Helper()
	m := map[string]any{
		"agent_id": floorAgentID, "run_id": "mcp:run", "on_behalf_of": []string{"user://acme.example/alice"},
		"tool_names": []string{"fetch_url"}, "domains": []string{"a.example", "b.example"}, "model": "m-1",
		"est_cost_usd": 10, "steps": 3, "attestation_method": "spiffe-svid", "identity_source": "client-key",
		"chain_proven": true, "signals": []any{risk("destructive", 0.92, "classifier", "ans-1")},
		"tool_call": map[string]any{"name": "fetch_url", "target": "mcp-upstream", "arguments": json.RawMessage(retryArgs)},
	}
	maps.Copy(m, change)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// worse is every change that makes a repeat something nobody approved.
func worse() map[string]map[string]any {
	was := risk("destructive", 0.92, "classifier", "ans-1")
	return map[string]map[string]any{
		"a new signal":                      {"signals": []any{was, map[string]any{"name": "taint", "value": "web", "probability": 1, "source": "gateway"}}},
		"a signal with another answer":      {"signals": []any{risk("exfiltration", 0.92, "classifier", "ans-2")}},
		"a rule behind the reported one":    {"signals": []any{risk("destructive", 0.97, "classifier", "ans-2")}},
		"the reported rule no longer holds": {"est_cost_usd": 1, "signals": []any{risk("destructive", 0.92, "classifier", "ans-1")}},
		"a signal that is gone":             {"signals": []any{}},
		"a verdict that is less sure":       {"signals": []any{risk("destructive", 0.3, "classifier", "ans-2")}},
		"a weaker identity source":          {"identity_source": "none"},
		"no attestation":                    {"attestation_method": "none"},
		"another attestation method":        {"attestation_method": "self-signed"},
		"a chain nobody proved":             {"chain_proven": false},
		"a domain nobody was told of":       {"domains": []string{"a.example", "evil.example"}},
		"another model":                     {"model": "m-2"},
		"another principal":                 {"on_behalf_of": []string{"user://acme.example/bob"}},
	}
}

// same is every change a repeat makes by nature, and every one for the better.
func same() map[string]map[string]any {
	return map[string]map[string]any{
		"nothing at all":                    {},
		"more steps":                        {"steps": 900},
		"a new answer id and source":        {"signals": []any{risk("destructive", 0.92, "classifier-2", "ans-77")}},
		"a probability that moved a little": {"signals": []any{risk("destructive", 0.93, "classifier", "ans-2")}},
		"the same signal twice, respelled":  {"signals": []any{risk(" Destructive", 0.92, "classifier", "ans-1"), risk("destructive", 0.92, "classifier", "ans-1")}},
		"the same domains, other order":     {"domains": []string{"b.example", "a.example"}},
	}
}

func better() map[string]map[string]any {
	return map[string]map[string]any{
		"a lower cost":               {"est_cost_usd": 9},
		"a stronger identity source": {"identity_source": "agent-token"},
		"fewer domains":              {"domains": []string{"a.example"}},
	}
}

func circumstancesHarness(t *testing.T, more ...policy.Policy) *sigHarness {
	t.Helper()
	return newSigHarness(t, true, append([]policy.Policy{costPol(), surePol(), floorPol()}, more...)...)
}

func TestAGrantIsNotAppliedWhenTheCircumstancesGotWorse(t *testing.T) {
	for name, change := range worse() {
		h := circumstancesHarness(t)
		held := h.wire(t, circumstances(t, nil))
		h.grant(t, held["approval_id"].(string))
		got := h.wire(t, circumstances(t, change))
		if got["decision"] != pdp.Hold || got["approval_id"] == held["approval_id"] || got["approval_id"] == nil {
			t.Errorf("%s: %v by %v, want a hold with an approval of its own", name, got["decision"], got["approval_id"])
		}
		if st := h.state(t, held["approval_id"].(string)); st != store.GrantWaiting {
			t.Errorf("%s: the grant reads %q, want it still waiting for what it was given for", name, st)
		}
	}
}

func TestAGrantIsAppliedWhenNothingGotWorse(t *testing.T) {
	cases := same()
	maps.Copy(cases, better())
	cases["now attested"] = map[string]any{}
	for name, change := range cases {
		h := circumstancesHarness(t)
		first := map[string]any{}
		if name == "now attested" {
			first = map[string]any{"attestation_method": "none", "chain_proven": false}
		}
		held := h.wire(t, circumstances(t, first))
		h.grant(t, held["approval_id"].(string))
		if got := h.wire(t, circumstances(t, change)); got["decision"] != pdp.Allow || got["approval_id"] != held["approval_id"] {
			t.Errorf("%s: %v (%v), want the grant applied", name, got["decision"], got["reason"])
		}
	}
}

// A person decides on what a row says, so a repeat in other circumstances before the
// decision is a row of its own that says the present ones.
func TestARepeatInWorseCircumstancesBeforeTheDecisionIsItsOwnRow(t *testing.T) {
	for name, change := range worse() {
		h := circumstancesHarness(t)
		first := h.wire(t, circumstances(t, nil))
		second := h.wire(t, circumstances(t, change))
		if first["approval_id"] == second["approval_id"] || len(h.pending(t)) != 2 {
			t.Errorf("%s: %d row(s) wait, want one for each question", name, len(h.pending(t)))
			continue
		}
		again := h.wire(t, circumstances(t, change))
		if again["approval_id"] != second["approval_id"] {
			t.Errorf("%s: the same repeat got a third row", name)
		}
	}
	for name, change := range same() {
		h := circumstancesHarness(t)
		first := h.wire(t, circumstances(t, nil))
		for range 10 {
			if got := h.wire(t, circumstances(t, change)); got["approval_id"] != first["approval_id"] {
				t.Errorf("%s: a repeat got a row of its own", name)
				break
			}
		}
	}
}

// Signals that change at every repeat make a question each time, and one call never fills
// the queue with them.
func TestOneCallWaitsInABoundedNumberOfRowsWhateverChangesAboutIt(t *testing.T) {
	logged := captureLog(t)
	h := newSigHarness(t, true, costPol())
	flood := func(i int) map[string]any {
		return h.wire(t, circumstances(t, map[string]any{"signals": []any{risk(fmt.Sprintf("v%d", i), 1, "x", "")}}))
	}
	for i := range 40 {
		got := flood(i)
		asked := got["approval_id"] != nil
		if got["decision"] != pdp.Hold || asked != (i < store.MaxPendingPerCall) {
			t.Fatalf("repeat %d is %v with approval %v", i, got["decision"], got["approval_id"])
		}
		if !asked && got["approval_delivery"] != deliveryToken {
			t.Fatalf("repeat %d has nobody to ask and promises %v", i, got["approval_delivery"])
		}
	}
	rows := h.pending(t)
	if len(rows) != store.MaxPendingPerCall {
		t.Fatalf("%d rows wait for one call, want %d", len(rows), store.MaxPendingPerCall)
	}
	if line := lineWith(logged.String(), logPendingCapReached); !strings.Contains(line, fmt.Sprintf("pending_limit=%d", store.MaxPendingPerCall)) {
		t.Errorf("the log does not say which limit: %q", line)
	}
	for name, change := range map[string]map[string]any{
		"another call":                        {"tool_call": map[string]any{"name": "fetch_url", "target": "mcp-upstream", "arguments": map[string]any{"u": 2}}},
		"another run":                         {"run_id": "mcp:other"},
		"the same call for another principal": {"on_behalf_of": []string{"user://acme.example/bob"}},
	} {
		if got := h.wire(t, circumstances(t, change)); got["approval_id"] == nil {
			t.Errorf("%s has nobody to ask: the bound is one call's", name)
		}
	}
	h.grant(t, rows[0].ApprovalID)
	if got := flood(99); got["approval_id"] == nil {
		t.Error("an answered row did not free its place")
	}
}

func (h *sigHarness) policies(t *testing.T, pols ...policy.Policy) {
	t.Helper()
	set, err := policy.Compile(pols)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.engine.SetPolicies(set)
}

// What an edited policy does to this request is what counts, and not that a file changed.
func TestAPolicyEditedAfterTheGrantAsksAgainOnlyWhenItHoldsTheCallDifferently(t *testing.T) {
	shown, renamed, second := floorPol(), floorPol(), floorPol()
	shown.RequirePreview = true
	renamed.Name, second.Name = "other", "second"
	unrelated := costPol()
	for name, c := range map[string]struct {
		pols []policy.Policy
		want string
	}{
		"the arguments must now be shown": {[]policy.Policy{shown}, pdp.Hold},
		"another policy holds it":         {[]policy.Policy{renamed}, pdp.Hold},
		"one more policy holds it":        {[]policy.Policy{floorPol(), second}, pdp.Hold},
		"a rule that does not hold it":    {[]policy.Policy{floorPol(), unrelated}, pdp.Allow},
	} {
		h := newSigHarness(t, true, floorPol())
		h.granted(t, call{})
		h.policies(t, c.pols...)
		if got := h.ask(t, call{}); got.Decision != c.want {
			t.Errorf("%s: %s (%s), want %s", name, got.Decision, got.Reason, c.want)
		}
	}
}

// swapping changes the policy set while a kept grant is being applied.
type swapping struct {
	*store.Memory
	swap func()
}

func (s swapping) GetApproval(ctx context.Context, id string) (store.Approval, error) {
	defer s.swap()
	return s.Memory.GetApproval(ctx, id)
}

func TestAPolicySetSwappedWhileAGrantIsAppliedLeavesTheHold(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	h.granted(t, call{})
	second := floorPol()
	second.Name = "second"
	h.srv.store = swapping{h.srv.store.(*store.Memory), func() { h.policies(t, floorPol(), second) }}
	if got := h.ask(t, call{}); got.Decision != pdp.Hold {
		t.Fatalf("a grant checked under one policy set was applied under another: %+v", got)
	}
}

func TestARowThatCannotBeComparedIsNotApplied(t *testing.T) {
	for _, key := range []string{approval.ContextKeyHoldRules, "identity_source", "attestation_method", "chain_proven", "domains", "model", "est_cost_usd"} {
		h := newSigHarness(t, true, floorPol())
		h.granted(t, call{})
		h.srv.store = lacking{h.srv.store.(*store.Memory), key}
		if got := h.ask(t, call{}); got.Decision != pdp.Hold {
			t.Errorf("a row with no %s opened the call", key)
		}
	}
}

// lacking reads approvals back with one entry of their context gone.
type lacking struct {
	*store.Memory
	key string
}

func (l lacking) GetApproval(ctx context.Context, id string) (store.Approval, error) {
	a, err := l.Memory.GetApproval(ctx, id)
	delete(a.Context, l.key)
	return a, err
}

func TestTheBurnSignalIsTheOneWardryxReports(t *testing.T) {
	alarms := []string{sloburn.ValueExhausted, sloburn.ValueFastBurn, sloburn.ValueUnmeasured}
	if approval.BurnSignalName != sloburn.SignalName || approval.BurnSignalNone != sloburn.ValueNone || !slices.Equal(approval.BurnSignalAlarms(), alarms) {
		t.Fatal("the burn a grant reads is not the one wardryx reports")
	}
}

// forged hands out a kept grant whose token no longer verifies, as one does once the
// key that signed it is gone.
type forged struct{ *store.Memory }

func (f forged) WaitingGrants(ctx context.Context, key string) ([]store.Grant, error) {
	gs, err := f.Memory.WaitingGrants(ctx, key)
	for i := range gs {
		gs[i].Token += "x"
	}
	return gs, err
}

// Under a cost rule a presented token that does not verify is refused. A kept one was not
// presented by anybody, so the request stays the hold it was and nothing is claimed.
func TestAKeptTokenThatDoesNotVerifyLeavesTheHold(t *testing.T) {
	h := newSigHarness(t, true, costPol())
	id, _ := h.granted(t, call{cost: 10})
	h.srv.store = forged{h.srv.store.(*store.Memory)}
	if got := h.ask(t, call{cost: 10}); got.Decision != pdp.Hold || got.ApprovalID == id {
		t.Fatalf("%s (%s)", got.Decision, got.Reason)
	}
	if st := h.state(t, id); st != store.GrantWaiting {
		t.Fatalf("the grant reads %q", st)
	}
}

// A verdict can be what made a person say yes, and wardryx does not know which of a
// caller's signals is one: a clean one that is gone, turned round or less sure asks again.
func TestACleanVerdictThatIsGoneAsksAgain(t *testing.T) {
	clean := func(p float64) []any { return []any{risk("read_only", p, "classifier", "a")} }
	for name, c := range map[string]struct {
		signals []any
		want    string
	}{
		"still clean": {clean(0.98), pdp.Allow},
		"gone":        {[]any{}, pdp.Hold},
		"turned":      {[]any{risk("destructive", 0.98, "classifier", "b")}, pdp.Hold},
		"less sure":   {clean(0.51), pdp.Hold},
	} {
		h := newSigHarness(t, true, floorPol())
		held := h.wire(t, circumstances(t, map[string]any{"signals": clean(0.99)}))
		h.grant(t, held["approval_id"].(string))
		if got := h.wire(t, circumstances(t, map[string]any{"signals": c.signals})); got["decision"] != c.want {
			t.Errorf("%s: %v, want %s", name, got["decision"], c.want)
		}
	}
}

// A hold written before its rules were listed cannot be compared with its repeat, so
// nothing is kept for it and every answer says so.
func TestAHoldThatDoesNotListItsRulesIsAnsweredWithTheToken(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	c := h.srv.holdContext(pdp.DecideRequest{Org: "acme", AgentID: floorAgentID, RunID: "mcp:run", ToolNames: []string{"fetch_url"},
		ToolCall: &pdp.ToolCall{Name: "fetch_url", Arguments: json.RawMessage(retryArgs), Target: "mcp-upstream"}}, pdp.DecideResponse{PolicyVersion: h.srv.engine.PolicyVersion()})
	delete(c, approval.ContextKeyHoldRules)
	old, err := approval.Request(context.Background(), h.srv.store, floorAgentID, "mcp:run", []string{"fetch_url"}, c)
	if err != nil {
		t.Fatal(err)
	}
	rec := doRequest(t, h.srv.Handler(), http.MethodPost, "/v1/approvals/"+old.ApprovalID+"/decide", adminKey, map[string]string{"decision": "grant"})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"grant":{`) || h.state(t, old.ApprovalID) != "" {
		t.Fatalf("a grant was kept that no repeat can use: %d %s", rec.Code, rec.Body)
	}
	events, err := os.ReadFile(h.events)
	if err != nil || !strings.Contains(string(events), `"approval_delivery":"token"`) || strings.Contains(string(events), `"approval_delivery":"retry"`) {
		t.Fatalf("the event does not say token: %s %v", events, err)
	}
	if got := h.ask(t, call{}); got.Decision != pdp.Hold {
		t.Fatalf("the repeat is %s", got.Decision)
	}
}

// Rules read from another policy set than the verdict's did not hold this request.
func TestAHoldListsItsRulesOnlyFromThePolicySetThatHeldIt(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	req := pdp.DecideRequest{AgentID: floorAgentID, RunID: "r", ToolNames: []string{"t"}, ToolCall: &pdp.ToolCall{Name: "t"}}
	resp := h.srv.engine.Decide(req)
	if rules, ok := h.srv.holdContext(req, resp)[approval.ContextKeyHoldRules].([]string); !ok || len(rules) != 1 {
		t.Fatalf("setup: %v", rules)
	}
	second := floorPol()
	second.Name = "second"
	h.policies(t, floorPol(), second)
	if rules, ok := h.srv.holdContext(req, resp)[approval.ContextKeyHoldRules]; ok {
		t.Fatalf("the hold lists %v, read from a set that did not decide it", rules)
	}
}

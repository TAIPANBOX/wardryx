package pdp

import (
	"slices"
	"strings"
	"testing"

	"github.com/TAIPANBOX/wardryx/internal/policy"
)

func TestHoldRulesNamesEveryRuleThatHoldsAndTheReportedOneFirst(t *testing.T) {
	usd := func(v float64) *float64 { return &v }
	signal := func(name, sig, absent string) policy.Policy {
		return policy.Policy{Name: name, Target: "agent://*",
			HoldIfSignal: &policy.SignalRule{Name: sig, Values: []string{"bad"}, MinProbability: usd(0.5), WhenAbsent: absent}}
	}
	set, err := policy.Compile([]policy.Policy{
		{Name: "a-cost-20", Target: "agent://*", RequireHumanAboveUSD: usd(20)},
		{Name: "b-cost-5", Target: "agent://*", RequireHumanAboveUSD: usd(5)},
		signal("c-risk", "risk", ""), signal("d-must", "must", policy.WhenAbsentHold),
		{Name: "e-floor", Target: "agent://*", WhenNoGrant: policy.WhenNoGrantHold},
		{Name: "f-other", Target: "agent://elsewhere/*", RequireHumanAboveUSD: usd(0)},
	})
	if err != nil {
		t.Fatal(err)
	}
	e := New(set, []byte("s"))
	call := &ToolCall{Name: "t"}
	bad, answered := Signal{Name: "risk", Value: "bad", Probability: 0.9}, Signal{Name: "must", Value: "fine", Probability: 1}
	for name, c := range map[string]struct {
		cost    float64
		signals []Signal
		call    *ToolCall
		want    []string
	}{
		"everything":            {30, []Signal{bad}, call, []string{"b-cost-5", "a-cost-20", "c-risk", "d-must", "e-floor"}},
		"one threshold":         {10, []Signal{answered}, call, []string{"b-cost-5", "e-floor"}},
		"signals and the floor": {0, []Signal{bad}, call, []string{"c-risk", "d-must", "e-floor"}},
		"the floor alone":       {0, []Signal{answered}, call, []string{"e-floor"}},
		"no call":               {0, nil, nil, nil},
	} {
		req := DecideRequest{AgentID: "agent://x/a", RunID: "r", EstCostUSD: c.cost, Signals: c.signals, ToolCall: c.call}
		rules, version := e.HoldRules(req)
		var names []string
		for _, r := range rules {
			names = append(names, strings.Split(r, `"`)[1])
		}
		resp := e.Decide(req)
		if !slices.Equal(names, c.want) || version != resp.PolicyVersion {
			t.Errorf("%s: %v, want %v", name, names, c.want)
		}
		if len(names) > 0 && (resp.Decision != Hold || !strings.Contains(resp.Reason, names[0])) {
			t.Errorf("%s: Decide reports %q, the list starts with %s", name, resp.Reason, names[0])
		}
	}
	absent, _ := e.HoldRules(DecideRequest{AgentID: "agent://x/a", ToolCall: call})
	answer, _ := e.HoldRules(DecideRequest{AgentID: "agent://x/a", ToolCall: call, Signals: []Signal{{Name: "must", Value: "bad", Probability: 1}}})
	if absent[0] == answer[0] {
		t.Errorf("a missing signal and a bad one read as one reason: %s", absent[0])
	}
}

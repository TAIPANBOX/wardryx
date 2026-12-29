package api

import "github.com/TAIPANBOX/wardryx/internal/policy"

// mustAskPol holds every tool call that came with no signal; costPol every request
// over five dollars. Neither is the floor.
func mustAskPol() policy.Policy {
	return policy.Policy{
		Name: "must-ask", Target: "agent://*",
		HoldIfSignal: &policy.SignalRule{Name: "s", Values: []string{"v"}, MinProbability: usd(0), WhenAbsent: policy.WhenAbsentHold},
	}
}

func costPol() policy.Policy {
	return policy.Policy{Name: "pricey", Target: "agent://*", RequireHumanAboveUSD: usd(5)}
}

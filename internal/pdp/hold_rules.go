package pdp

import (
	"fmt"

	"github.com/TAIPANBOX/wardryx/internal/policy"
)

// HoldRules names every rule that would hold req, and the policy version they were read
// from. Decide reports the first and stops; what a person approves is the request as all
// of them see it, so an approval wardryx applies by itself is compared against the whole
// list (CLAUDE.md invariant 59). It changes no verdict.
//
// The first entry is the rule Decide's reason reports for a request it holds: the cost
// gate with the lowest threshold passed, then the signal rules, then the floor, the
// policies in compiled order. An entry carries the policy's name and target, and a
// signal rule's signal, so an edit that turns a policy into another rule is another entry.
func (e *Engine) HoldRules(req DecideRequest) (rules []string, policyVersion string) {
	set := e.policies.Load()
	matched := set.MatchIn(req.AgentID, req.Org)
	if first, ok := overThreshold(matched, req.EstCostUSD); ok {
		rules = append(rules, holdRule("require_human_above_usd", first))
		for _, p := range matched {
			if p.RequireHumanAboveUSD != nil && req.EstCostUSD > *p.RequireHumanAboveUSD && holdRule("require_human_above_usd", p) != rules[0] {
				rules = append(rules, holdRule("require_human_above_usd", p))
			}
		}
	}
	for _, p := range matched {
		if h, ok := ruleHolds(p, req.Signals, req.ToolCall); ok {
			kind := "hold_if_signal"
			if h.absent {
				kind = "hold_if_signal when_absent"
			}
			rules = append(rules, holdRule(kind, p)+fmt.Sprintf(" signal %q", p.HoldIfSignal.Name))
		}
	}
	if _, ok := heldWithoutGrant(matched, req); ok {
		for _, p := range matched {
			if p.WhenNoGrant == policy.WhenNoGrantHold {
				rules = append(rules, holdRule("when_no_grant", p))
			}
		}
	}
	return rules, set.Version()
}

func holdRule(kind string, p policy.Policy) string {
	return fmt.Sprintf("%s policy %q target %q", kind, p.Name, p.Target)
}

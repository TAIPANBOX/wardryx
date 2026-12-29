package approval

import (
	"maps"
	"testing"
)

func sig(name, value string, p any) map[string]any {
	return map[string]any{"name": name, "value": value, "probability": p}
}

func heldUnder(change map[string]any) map[string]any {
	ctx := map[string]any{
		ContextKeyHoldRules: []any{"cost p", "floor q"}, "tool_names": []any{"b", "a"}, "domains": []any{"d1", "d2"},
		"on_behalf_of": []any{"user://x/alice"}, "model": "m", "attestation_method": "svid", "identity_source": "client-key",
		"chain_proven": true, "est_cost_usd": 5.0, "signals": []any{sig("risk", "high", 0.55)},
	}
	maps.Copy(ctx, change)
	return ctx
}

func under(t *testing.T, change map[string]any) Circumstances {
	t.Helper()
	c, ok := CircumstancesOf(heldUnder(change))
	if !ok {
		t.Fatalf("%v cannot be read", change)
	}
	return c
}

func TestCircumstancesThatCannotBeReadAreNone(t *testing.T) {
	for _, key := range []string{ContextKeyHoldRules, "tool_names", "domains", "on_behalf_of", "model", "attestation_method", "identity_source", "chain_proven", "est_cost_usd"} {
		ctx := heldUnder(nil)
		delete(ctx, key)
		if _, ok := CircumstancesOf(ctx); ok {
			t.Errorf("a context with no %s was read", key)
		}
	}
	for _, change := range []map[string]any{
		{ContextKeyHoldRules: []any{}}, {ContextKeyHoldRules: "cost p"}, {"domains": []any{1.0}}, {"chain_proven": "true"},
		{"est_cost_usd": "5"}, {ContextKeyRequirePreview: "yes"}, {"signals": "none"}, {"signals": []any{"risk"}},
		{"signals": []any{sig("risk", "high", "0.5")}},
	} {
		if _, ok := CircumstancesOf(heldUnder(change)); ok {
			t.Errorf("%v was read", change)
		}
	}
}

func TestAGrantCoversTheSameAndTheBetterAndNothingElse(t *testing.T) {
	was := under(t, nil)
	for name, c := range map[string]struct {
		change map[string]any
		want   bool
	}{
		"the same":                   {nil, true},
		"the second rule gone":       {map[string]any{ContextKeyHoldRules: []any{"cost p"}}, true},
		"the reported rule gone":     {map[string]any{ContextKeyHoldRules: []any{"floor q"}}, false},
		"one more rule":              {map[string]any{ContextKeyHoldRules: []any{"cost p", "floor q", "signal r"}}, false},
		"a preview now required":     {map[string]any{ContextKeyRequirePreview: true}, false},
		"the same tenth":             {map[string]any{"signals": []any{sig("risk", "high", 0.59)}}, true},
		"a surer signal":             {map[string]any{"signals": []any{sig("risk", "high", 0.61)}}, false},
		"respelled":                  {map[string]any{"signals": []any{sig("RISK ", "high", 0.55)}}, true},
		"a less sure one":            {map[string]any{"signals": []any{sig("risk", "high", 0.1)}}, false},
		"sure and less sure at once": {map[string]any{"signals": []any{sig("risk", "high", 0.9), sig("risk", "high", 0.1)}}, false},
		"another answer":             {map[string]any{"signals": []any{sig("risk", "low", 0.55)}}, false},
		"another question":           {map[string]any{"signals": []any{sig("risk", "high", 0.55), sig("taint", "high", 0.1)}}, false},
		"no signal":                  {map[string]any{"signals": nil}, false},
		"a burn that ended":          {map[string]any{"signals": []any{sig("risk", "high", 0.55), sig("slo_burn", "none", 1.0)}}, true},
		"a burn that began":          {map[string]any{"signals": []any{sig("risk", "high", 0.55), sig("slo_burn", "exhausted", 1.0)}}, false},
		"another tool":               {map[string]any{"tool_names": []any{"a", "b", "c"}}, false},
		"the tools reordered":        {map[string]any{"tool_names": []any{"a", "b", "a"}}, true},
		"a new domain":               {map[string]any{"domains": []any{"d1", "d3"}}, false},
		"one domain":                 {map[string]any{"domains": []any{"d1"}}, true},
		"another model":              {map[string]any{"model": ""}, false},
		"cheaper":                    {map[string]any{"est_cost_usd": 4.9}, true},
		"dearer":                     {map[string]any{"est_cost_usd": 5.1}, false},
		"another principal":          {map[string]any{"on_behalf_of": []any{"user://x/bob"}}, false},
		"an unproven chain":          {map[string]any{"chain_proven": false}, false},
		"no attestation":             {map[string]any{"attestation_method": " None"}, false},
		"another attestation":        {map[string]any{"attestation_method": "other"}, false},
		"a weaker source":            {map[string]any{"identity_source": "none"}, false},
		"a source nobody knows":      {map[string]any{"identity_source": "root"}, false},
		"a stronger source":          {map[string]any{"identity_source": "agent-token"}, true},
	} {
		if got := was.Cover(under(t, c.change)); got != c.want {
			t.Errorf("%s: covered %v, want %v", name, got, c.want)
		}
	}
	burning := func(v string) map[string]any { return map[string]any{"signals": []any{sig("slo_burn", v, 1.0)}} }
	quiet := map[string]any{"signals": nil}
	for _, c := range []struct {
		was, now map[string]any
		want     bool
	}{
		{burning("exhausted"), burning("none"), true}, {burning("exhausted"), quiet, true}, {burning("unmeasured"), quiet, true},
		{quiet, burning("none"), true}, {burning("none"), burning("none"), true},
		{burning("none"), quiet, false}, {burning("none"), burning("fast_burn"), false}, {burning("fast_burn"), burning("exhausted"), false},
		{burning("a word nobody knows"), quiet, false},
	} {
		if got := under(t, c.was).Cover(under(t, c.now)); got != c.want {
			t.Errorf("approved under %v, held under %v: covered %v, want %v", c.was["signals"], c.now["signals"], got, c.want)
		}
	}
	weak := map[string]any{"attestation_method": "", "chain_proven": false, ContextKeyRequirePreview: true}
	if !under(t, weak).Cover(was) {
		t.Error("a repeat attested, proven and free of the preview since is not covered")
	}
}

// Everything a person would weigh differently is another question; what moves with every
// repeat is not.
func TestThePendingKeySeparatesTheCircumstances(t *testing.T) {
	key := func(change map[string]any) string { return PendingKey("acme", "d", under(t, change)) }
	seen := map[string]string{key(nil): "the first"}
	for name, change := range map[string]map[string]any{
		"rules":          {ContextKeyHoldRules: []any{"floor q", "cost p"}},
		"preview":        {ContextKeyRequirePreview: true},
		"signal value":   {"signals": []any{sig("risk", "low", 0.55)}},
		"signal name":    {"signals": []any{sig("risk2", "high", 0.55)}},
		"surer":          {"signals": []any{sig("risk", "high", 0.95)}},
		"no signals":     {"signals": nil},
		"no burn":        {"signals": []any{sig("risk", "high", 0.55), sig("slo_burn", "none", 1.0)}},
		"tools":          {"tool_names": []any{"a"}},
		"domains":        {"domains": []any{"d1"}},
		"model":          {"model": "m2"},
		"principals":     {"on_behalf_of": []any{}},
		"chain":          {"chain_proven": false},
		"attestation":    {"attestation_method": "none"},
		"identity":       {"identity_source": "none"},
		"moved a string": {"tool_names": []any{"a", "b", "d1"}, "domains": []any{"d2"}},
	} {
		k := key(change)
		if other, ok := seen[k]; ok {
			t.Errorf("%s and %s are one question", name, other)
		}
		seen[k] = name
	}
	for name, change := range map[string]map[string]any{
		"cost":           {"est_cost_usd": 6.0},
		"the same tenth": {"signals": []any{sig("risk", "high", 0.51)}},
		"order of tools": {"tool_names": []any{"a", "b"}},
	} {
		if key(change) != key(nil) {
			t.Errorf("%s made another question", name)
		}
	}
}

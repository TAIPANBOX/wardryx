package approval

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/wardryx/internal/store"
)

func heldCall(mut func(ctx, call map[string]any)) store.Approval {
	call := map[string]any{"name": "t", ContextKeyDigest: strings.Repeat("a", 64), ContextKeyTruncated: false}
	ctx := heldUnder(map[string]any{"org": "acme", "on_behalf_of": []any{"agent://x/root"}, ContextKeyToolCall: call})
	mut(ctx, call)
	return store.Approval{ApprovalID: "ap", AgentID: "agent://x/a", RunID: "r", Context: ctx}
}

// Only a call a person could open in full is delivered at the retry, and anything that
// does not plainly say it is one reads as not.
func TestOnlyAWholeDigestedCallIsKept(t *testing.T) {
	want := GrantKey("acme", "agent://x/a", "r", []string{"agent://x/root"}, strings.Repeat("a", 64))
	if key, ok := GrantKeyOf(heldCall(func(_, _ map[string]any) {})); !ok || key != want {
		t.Fatalf("a whole call: %q %v", key, ok)
	}
	for name, mut := range map[string]func(ctx, call map[string]any){
		"truncated":                func(_, c map[string]any) { c[ContextKeyTruncated] = true },
		"truncation not said":      func(_, c map[string]any) { delete(c, ContextKeyTruncated) },
		"truncation not a boolean": func(_, c map[string]any) { c[ContextKeyTruncated] = "false" },
		"no digest":                func(_, c map[string]any) { delete(c, ContextKeyDigest) },
		"a digest of nothing":      func(_, c map[string]any) { c[ContextKeyDigest] = "" },
		"the word none":            func(_, c map[string]any) { c[ContextKeyDigest] = "none" },
		"no call":                  func(x, _ map[string]any) { delete(x, ContextKeyToolCall) },
		"a call that is no record": func(x, _ map[string]any) { x[ContextKeyToolCall] = "t" },
		"a chain that is no list":  func(x, _ map[string]any) { x["on_behalf_of"] = "agent://x/root" },
		"a row from before the rules were listed": func(x, _ map[string]any) { delete(x, ContextKeyHoldRules) },
		"a chain with a number":                   func(x, _ map[string]any) { x["on_behalf_of"] = []any{1.0} },
	} {
		if key, ok := GrantKeyOf(heldCall(mut)); ok || key != "" {
			t.Errorf("%s: kept under %q", name, key)
		}
	}
}

func TestTheGrantKeyTellsEveryPartApart(t *testing.T) {
	d := strings.Repeat("a", 64)
	seen := map[string]string{}
	for name, key := range map[string]string{
		"base":                 GrantKey("o", "a", "r", []string{"p", "q"}, d),
		"org":                  GrantKey("o2", "a", "r", []string{"p", "q"}, d),
		"agent":                GrantKey("o", "a2", "r", []string{"p", "q"}, d),
		"run":                  GrantKey("o", "a", "r2", []string{"p", "q"}, d),
		"digest":               GrantKey("o", "a", "r", []string{"p", "q"}, strings.Repeat("b", 64)),
		"chain order":          GrantKey("o", "a", "r", []string{"q", "p"}, d),
		"chain joined":         GrantKey("o", "a", "r", []string{"pq"}, d),
		"no chain":             GrantKey("o", "a", "r", nil, d),
		"agent moved into run": GrantKey("o", "", "ar", []string{"p", "q"}, d),
		"org moved into agent": GrantKey("", "oa", "r", []string{"p", "q"}, d),
	} {
		if other, ok := seen[key]; ok {
			t.Errorf("%s and %s share a key", name, other)
		}
		seen[key] = name
	}
	if GrantKey("o", "a", "r", nil, d) != GrantKey("o", "a", "r", []string{}, d) {
		t.Error("no chain and an empty chain are one thing")
	}
}

// The row says when the token stops verifying, under either signature.
func TestAKeptGrantExpiresWithItsToken(t *testing.T) {
	for _, keep := range []bool{true, false} {
		st := store.NewMemory()
		a := heldCall(func(_, _ map[string]any) {})
		a.RequestedAt = time.Now()
		if err := st.CreateApproval(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		keys := Keys{Secret: []byte("s"), V2: V2Rule{Accepted: true}, KeepGrants: keep}
		_, tok, err := DecideWith(context.Background(), st, keys, "ap", "grant", "key:x", "", 90*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c, err := keys.parse(tok)
		if err != nil {
			t.Fatal(err)
		}
		g, err := st.GetGrant(context.Background(), "ap")
		if keep != (err == nil) {
			t.Fatalf("keep %v: %v", keep, err)
		}
		if keep && g.ExpiresAt.Unix() != c.Exp {
			t.Errorf("the row expires at %d, the token at %d", g.ExpiresAt.Unix(), c.Exp)
		}
	}
}

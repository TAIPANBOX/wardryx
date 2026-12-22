package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/policy"
)

// A deny_tool or an allow_domains that holds only blank entries names nothing,
// and used to be stored and answered 200 as if it were a rule.
func TestAPolicyWriteWithAListThatNamesNothingIsRefused(t *testing.T) {
	for _, field := range []string{"deny_tool", "allow_domains"} {
		h := newSigHarness(t, true, policy.Policy{Name: "base", Target: "agent://*"})
		before := h.srv.engine.PolicyVersion()
		rec := doRaw(t, h.srv.Handler(), http.MethodPut, "/v1/policies/shop", adminKey, `{"target":"*","`+field+`":["", " "]}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), field) {
			t.Errorf("%s: PUT answered %d: %s, want a 400 that names the field", field, rec.Code, rec.Body.String())
		}
		if stored, _ := h.srv.store.ListPolicies(context.Background()); len(stored) != 0 || h.srv.engine.PolicyVersion() != before {
			t.Errorf("%s: a refused write changed what is stored or in force", field)
		}
	}
}

// A row an earlier version stored must not take the service down with it, nor
// lock the rest of the policies: it is restored as it was, and any policy, that
// one included, can still be written and removed.
func TestAStoredListThatNamesNothingLocksNothing(t *testing.T) {
	h := newSigHarness(t, true)
	ctx := context.Background()
	if err := h.srv.store.PutPolicy(ctx, "old", policy.Policy{Name: "old", Target: "*", DenyTool: []string{""}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := ComputePolicySet(ctx, h.srv.store, nil); err != nil {
		t.Fatalf("the start fails on a row an earlier version stored: %v", err)
	}
	if said, err := StoredListsThatNameNothing(ctx, h.srv.store); err != nil || len(said) != 1 || !strings.Contains(said[0], `"old"`) || !strings.Contains(said[0], "deny_tool") {
		t.Errorf("the start says %q (%v), want one sentence naming the row and the field", said, err)
	}
	for _, step := range []struct {
		method, id, body string
		want             int
	}{
		{http.MethodPut, "new", `{"target":"*","deny_tool":["exec"]}`, http.StatusOK},
		{http.MethodDelete, "new", "", http.StatusNoContent},
		{http.MethodDelete, "old", "", http.StatusNoContent},
	} {
		if rec := doRaw(t, h.srv.Handler(), step.method, "/v1/policies/"+step.id, adminKey, step.body); rec.Code != step.want {
			t.Errorf("%s %s beside a stored list of blanks: %d: %s, want %d", step.method, step.id, rec.Code, rec.Body.String(), step.want)
		}
	}
}

// The wire takes an agent id as sent, so a rule on every agent has to reach one
// with a line break in it there too.
func TestARuleOnEveryAgentReachesAnIDWithALineBreakOverTheWire(t *testing.T) {
	h := newSigHarness(t, true, policy.Policy{Name: "fleet", Target: "*", DenyTool: []string{"exec"}})
	got := h.decideRaw(t, `{"agent_id":"agent://x/y\nz","run_id":"r","tool_names":["exec"]}`)
	if got.Decision != pdp.Deny {
		t.Fatalf("%s (%s), want deny", got.Decision, got.Reason)
	}
}

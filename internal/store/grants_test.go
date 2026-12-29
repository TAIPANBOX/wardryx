package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// grantStoreContract is what both stores do with a grant kept for the retry of its call
// (CLAUDE.md invariant 59). setNow moves the clock expiry is read against, and tokenOf
// reads the raw row, so a token left behind is seen where it lies.
func grantStoreContract(t *testing.T, st Store, setNow func(time.Time), tokenOf func(id string) string) {
	ctx := context.Background()
	base := time.Now().UTC()
	hold := func(id string) {
		t.Helper()
		if err := st.CreateApproval(ctx, Approval{ApprovalID: id, AgentID: "agent://a", RunID: "r", RequestedAt: base, Context: map[string]any{"org": "acme"}}); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(id, key string, ttl time.Duration) error {
		_, err := st.GrantApproval(ctx, id, "key:x", "Alice", base,
			Grant{ApprovalID: id, Key: key, Token: "tok-" + id, RedemptionKey: "red-" + id, ExpiresAt: base.Add(ttl)})
		return err
	}
	state := func(id, want string) {
		t.Helper()
		if g, err := st.GetGrant(ctx, id); err != nil || g.State != want {
			t.Fatalf("grant %s reads %q, %v; want %q", id, g.State, err, want)
		}
	}
	waiting := func(key string, want ...string) {
		t.Helper()
		got, err := st.WaitingGrants(ctx, key)
		if err != nil || len(got) != len(want) {
			t.Fatalf("under %q: %d grant(s) %v, want %v", key, len(got), err, want)
		}
		for i, g := range got {
			if g.ApprovalID != want[i] || g.Token != "tok-"+want[i] || g.Key != key || g.RedemptionKey != "red-"+want[i] || g.ExpiresAt.IsZero() {
				t.Fatalf("under %q, grant %d is %+v, want %s", key, i, g, want[i])
			}
		}
	}

	// The decision and the grant are one write.
	for _, id := range []string{"g1", "g2", "g3", "denied"} {
		hold(id)
	}
	if err := keep("g1", "k", 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if a, err := st.GetApproval(ctx, "g1"); err != nil || a.Decision != "grant" || a.DecidedBy != "key:x" || a.DecidedByLabel != "Alice" {
		t.Fatalf("the decision was not written with its grant: %+v %v", a, err)
	}
	if err := keep("g1", "k", time.Hour); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("a second grant: %v", err)
	}
	if err := keep("none", "k", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a grant of nothing: %v", err)
	}
	if _, err := st.DecideApproval(ctx, "denied", "deny", "key:x", "", base); err != nil {
		t.Fatal(err)
	}
	if err := keep("denied", "k", time.Hour); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("a grant over a denial: %v", err)
	}
	for _, id := range []string{"none", "denied"} {
		if _, err := st.GetGrant(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a grant was kept for %s: %v", id, err)
		}
	}
	// By key, the earliest to expire first.
	if err := keep("g2", "k", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := keep("g3", "other", time.Minute); err != nil {
		t.Fatal(err)
	}
	waiting("k", "g2", "g1")
	waiting("other", "g3")
	waiting("nothing")
	state("g1", GrantWaiting)

	// Settled once, and the token goes with it.
	if err := st.SettleGrant(ctx, "g2", GrantCancelled, "key:y", base.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := st.SettleGrant(ctx, "g2", GrantRedeemed, "", base.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.GetGrant(ctx, "g2"); g.State != GrantCancelled || g.SettledBy != "key:y" || g.SettledAt.Sub(base.Add(time.Second)).Abs() > time.Millisecond {
		t.Fatalf("the first settlement did not stand: %+v", g)
	}
	if tok := tokenOf("g2"); tok != "" {
		t.Fatalf("a settled grant still holds %q", tok)
	}
	waiting("k", "g1")
	if err := st.SettleGrant(ctx, "none", GrantRedeemed, "", base); err != nil {
		t.Fatalf("settling nothing: %v", err)
	}

	// A use claimed by the token itself reads as redeemed, and its token is purged.
	if ok, err := st.TryRedeem(ctx, "red-g3"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	state("g3", GrantRedeemed)
	state("g1", GrantWaiting)
	if n, err := st.PurgeGrants(ctx); err != nil || n != 1 || tokenOf("g3") != "" || tokenOf("g1") == "" {
		t.Fatalf("the purge of a used token dropped %d, %v; g3 holds %q, g1 %q", n, err, tokenOf("g3"), tokenOf("g1"))
	}

	// Past its time it is not handed out, purged or not.
	setNow(base.Add(3 * time.Minute))
	waiting("k")
	state("g1", GrantExpired)
	state("g2", GrantCancelled)
	state("g3", GrantRedeemed)
	if tokenOf("g1") == "" {
		t.Fatal("setup: the token went before the purge")
	}
	if n, err := st.PurgeGrants(ctx); err != nil || n != 1 || tokenOf("g1") != "" {
		t.Fatalf("the purge of an expired token dropped %d, %v; it holds %q", n, err, tokenOf("g1"))
	}
	all, err := st.ListGrants(ctx, []string{"g3", "g1", "nobody"})
	if err != nil || len(all) != 2 || all[0].ApprovalID != "g1" || all[0].State != GrantExpired || all[1].State != GrantRedeemed {
		t.Fatalf("the list is %+v, %v", all, err)
	}
	if none, err := st.ListGrants(ctx, nil); err != nil || len(none) != 0 {
		t.Fatalf("asked for nothing, got %+v, %v", none, err)
	}

	// A use claimed by a cancellation reads as one, with who did it, before the row says so.
	hold("g4")
	if err := keep("g4", "k4", time.Hour); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.TryRedeemAs(ctx, "red-g4", "key:z"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := st.TryRedeem(ctx, "red-g4"); err != nil || ok {
		t.Fatalf("a cancelled use was claimed again: %v %v", ok, err)
	}
	if ok, err := st.TryRedeemAs(ctx, "red-g3", "key:z"); err != nil || ok {
		t.Fatalf("a use by a call was cancelled: %v %v", ok, err)
	}
	state("g3", GrantRedeemed)
	if g, err := st.GetGrant(ctx, "g4"); err != nil || g.State != GrantCancelled || g.SettledBy != "key:z" || !g.SettledAt.IsZero() {
		t.Fatalf("an unwritten cancellation reads %+v, %v", g, err)
	}

	// A day past its token a row is gone; the approval stays.
	setNow(base.Add(2*time.Minute + GrantKeptFor - time.Second))
	if _, err := st.PurgeGrants(ctx); err != nil {
		t.Fatal(err)
	}
	state("g1", GrantExpired)
	setNow(base.Add(2*time.Minute + GrantKeptFor + time.Second))
	if _, err := st.PurgeGrants(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"g1", "g2", "g3"} {
		if _, err := st.GetGrant(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the row of %s is still there: %v", id, err)
		}
	}
	state("g4", GrantCancelled)
	if _, err := st.GetApproval(ctx, "g1"); err != nil {
		t.Fatalf("the approval went with its grant: %v", err)
	}
	setNow(base)
}

// manyGrantsAreAllWaiting: no bound hides a grant from the call it may fit.
func manyGrantsAreAllWaiting(t *testing.T, st Store) {
	ctx := context.Background()
	base := time.Now().UTC()
	for i := 0; i < 60; i++ {
		id := "m" + time.Duration(i).String()
		if err := st.CreateApproval(ctx, Approval{ApprovalID: id, AgentID: "agent://a", RunID: "r", RequestedAt: base}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.GrantApproval(ctx, id, "key:x", "", base, Grant{Key: "many", Token: "t", RedemptionKey: id, ExpiresAt: base.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := st.WaitingGrants(ctx, "many"); err != nil || len(got) != 60 {
		t.Fatalf("%d of 60 waiting grants were returned, %v", len(got), err)
	}
}

func TestTheMemoryStoreKeepsAGrantUntilItIsUsedCancelledOrExpires(t *testing.T) {
	m := NewMemory()
	now := time.Now().UTC()
	m.SetClock(func() time.Time { return now })
	grantStoreContract(t, m, func(at time.Time) { now = at }, func(id string) string { return m.grants[id].Token })
}

func TestTheMemoryStoreReturnsEveryWaitingGrant(t *testing.T) {
	manyGrantsAreAllWaiting(t, NewMemory())
}

// oneCallIsBounded holds one call again and again, each time as another question.
func oneCallIsBounded(t *testing.T, st Store) {
	t.Helper()
	ctx := context.Background()
	hold := func(id, run, org, digest string, chain any) PendingOutcome {
		t.Helper()
		a := Approval{ApprovalID: id, AgentID: "agent://x/a", RunID: run, RequestedAt: time.Now().UTC(),
			Context: map[string]any{"org": org, "on_behalf_of": chain, "tool_call": map[string]any{"digest": digest}}}
		got, outcome, err := st.CreateApprovalOnce(ctx, a, "key-"+id, 1000)
		if err != nil || (outcome == PendingCreated) != (got.ApprovalID == id) {
			t.Fatalf("%s: %+v %v %v", id, got, outcome, err)
		}
		return outcome
	}
	var nobody []string
	for i := range MaxPendingPerCall {
		if out := hold(fmt.Sprintf("v%d", i), "r", "acme", "d", nobody); out != PendingCreated {
			t.Fatalf("question %d: %v", i, out)
		}
	}
	if out := hold("over", "r", "acme", "d", []string{}); out != PendingCallFull {
		t.Fatalf("past the bound: %v, want PendingCallFull", out)
	}
	for id, out := range map[string]PendingOutcome{
		"run": hold("run", "r2", "acme", "d", nobody), "org": hold("org", "r", "other", "d", nobody),
		"call": hold("call", "r", "acme", "d2", nobody), "none": hold("none", "r", "acme", "", nobody),
		"none2": hold("none2", "r", "acme", "", nobody), "chain": hold("chain", "r", "acme", "d", []string{"user://x/bob"}),
	} {
		if out != PendingCreated {
			t.Errorf("another %s is stopped by the bound of the first call: %v", id, out)
		}
	}
	if _, err := st.DecideApproval(ctx, "v0", "deny", "key:x", "", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if out := hold("freed", "r", "acme", "d", nobody); out != PendingCreated {
		t.Errorf("an answered row did not free its place: %v", out)
	}
}

func TestTheMemoryStoreBoundsTheQuestionsAboutOneCall(t *testing.T) {
	oneCallIsBounded(t, NewMemory())
}

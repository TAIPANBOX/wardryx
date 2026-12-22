package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/wardryx/internal/policy"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

// TestTheStartNamesAStoredListThatNamesNothing: the row is restored, and the one
// line an operator gets about it names the row and the field.
func TestTheStartNamesAStoredListThatNamesNothing(t *testing.T) {
	st := store.NewMemory()
	if err := st.PutPolicy(context.Background(), "old", policy.Policy{Target: "*", DenyTool: []string{""}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	set, err := restorePolicies(context.Background(), st, []policy.Policy{{Target: "agent://a/*", MaxSteps: 1}}, &out)
	if err != nil || set.Len() != 2 {
		t.Fatalf("restored %v, %v, want the file's policy and the stored one", set, err)
	}
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, `WARNING: stored policy "old": its deny_tool`) {
		t.Fatalf("the start printed %q, want one warning naming the row and the field", got)
	}
}

//go:build integration

package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/TAIPANBOX/wardryx/internal/api"
	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/policy"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

// Two wardryx on one database, each with its own connections and its own process state:
// a call held by one, granted through the other and repeated against both at once is
// allowed once (invariant 59).
func TestPgAGrantedCallRepeatedAgainstTwoInstancesIsAllowedOnce(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	keys, _ := api.ParseKeys("gw:acme:pep,adm:acme:admin", false)
	set, err := policy.Compile([]policy.Policy{{Name: "tool-hold", Target: "*", WhenNoGrant: policy.WhenNoGrantHold}})
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("integration-secret")
	var instances []http.Handler
	for i := 0; i < 2; i++ {
		st, err := store.OpenPostgres(ctx, dsn)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		instances = append(instances, api.New(pdp.New(set, secret), st, nil, nil, keys, secret, true, set.Policies()).Handler())
	}
	do := func(h http.Handler, path, key, body string) map[string]any {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Errorf("%s answered %d %s", path, rec.Code, rec.Body)
		}
		return out
	}
	for round := 0; round < 10; round++ {
		body := fmt.Sprintf(`{"agent_id":"agent://acme.example/ops/grants","run_id":"run-%d-%d","tool_names":["t"],"tool_call":{"name":"t","target":"x","arguments":{"a":1}}}`, os.Getpid(), round)
		// Ten asks before the decision, on both instances, are one question.
		ids := map[any]bool{}
		for i := 0; i < 10; i++ {
			held := do(instances[i%2], "/v1/decide", "gw", body)
			if held["decision"] != "hold" || held["approval_delivery"] != "retry" {
				t.Fatalf("round %d: %v", round, held)
			}
			ids[held["approval_id"]] = true
		}
		if len(ids) != 1 {
			t.Fatalf("round %d: ten repeats made %d rows", round, len(ids))
		}
		var id string
		for k := range ids {
			id, _ = k.(string)
		}
		do(instances[1], "/v1/approvals/"+id+"/decide", "adm", `{"decision":"grant"}`)
		var (
			wg    sync.WaitGroup
			mu    sync.Mutex
			won   int
			start = make(chan struct{})
		)
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				got := do(instances[i%2], "/v1/decide", "gw", body)
				if got["decision"] == "allow" {
					mu.Lock()
					won++
					mu.Unlock()
					if got["approval_id"] != id || got["approval_delivery"] != "retry" {
						t.Errorf("the allow names %v delivered %v", got["approval_id"], got["approval_delivery"])
					}
				}
			}()
		}
		close(start)
		wg.Wait()
		if won != 1 {
			t.Fatalf("round %d: %d allows for one grant, want one", round, won)
		}
	}
}

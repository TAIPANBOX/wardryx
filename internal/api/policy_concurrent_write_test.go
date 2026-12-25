package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/policy"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

// slowList widens the window between a policy write's read of the stored set
// and its write, so two writers that are not serialised overlap every time.
type slowList struct{ store.Store }

func (s slowList) ListPolicies(ctx context.Context) ([]store.PolicyRecord, error) {
	out, err := s.Store.ListPolicies(ctx)
	time.Sleep(20 * time.Millisecond)
	return out, err
}

func denyTool(i int) map[string]any {
	return map[string]any{
		"name":      fmt.Sprintf("p%d", i),
		"target":    "agent://acme.example/finance/*",
		"deny_tool": []string{fmt.Sprintf("tool_%d", i)},
	}
}

func verdictForTool(t *testing.T, srv *Server, tool string) string {
	t.Helper()
	w := doRequest(t, srv.Handler(), http.MethodPost, "/v1/decide", adminKey, decideRequestDTO{
		AgentID: "agent://acme.example/finance/bot", RunID: "r1", ToolNames: []string{tool},
	})
	return decodeBody[decideResponseDTO](t, w).Decision
}

func putPolicy(t *testing.T, srv *Server, i int) {
	t.Helper()
	w := doRequest(t, srv.Handler(), http.MethodPut, fmt.Sprintf("/v1/policies/p%d", i), adminKey, denyTool(i))
	if w.Code != http.StatusOK {
		t.Errorf("PUT p%d: %d %s", i, w.Code, w.Body.String())
	}
}

func TestParallelPolicyPutsAllStayInForce(t *testing.T) {
	srv := newTestServer(t)
	srv.store = slowList{srv.store}
	const n = 8
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); putPolicy(t, srv, i) }()
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if got := verdictForTool(t, srv, fmt.Sprintf("tool_%d", i)); got != pdp.Deny {
			t.Errorf("policy p%d was answered 200 and is not in force: %s", i, got)
		}
	}
}

func TestParallelPolicyPutsAndDeletesLeaveTheEngineOnTheStoredSet(t *testing.T) {
	srv := newTestServer(t)
	const n = 6
	for i := 0; i < n; i++ {
		putPolicy(t, srv, i)
	}
	srv.store = slowList{srv.store}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			w := doRequest(t, srv.Handler(), http.MethodDelete, fmt.Sprintf("/v1/policies/p%d", i), adminKey, nil)
			if w.Code != http.StatusNoContent {
				t.Errorf("DELETE p%d: %d %s", i, w.Code, w.Body.String())
			}
		}()
		go func() { defer wg.Done(); putPolicy(t, srv, n+i) }()
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if got := verdictForTool(t, srv, fmt.Sprintf("tool_%d", i)); got != pdp.Allow {
			t.Errorf("deleted policy p%d is still in force: %s", i, got)
		}
		if got := verdictForTool(t, srv, fmt.Sprintf("tool_%d", n+i)); got != pdp.Deny {
			t.Errorf("stored policy p%d is not in force: %s", n+i, got)
		}
	}
}

// A writer waiting for another is bounded by the same deadline as a store call.
func TestAPolicyWriteWaitingPastTheStoreTimeoutAnswers503(t *testing.T) {
	srv := newTestServer(t)
	block := &blockingList{Store: srv.store, entered: make(chan struct{}), release: make(chan struct{})}
	srv.store = block
	srv.storeTimeout = 200 * time.Millisecond
	done := make(chan struct{})
	go func() { defer close(done); putPolicy(t, srv, 1) }()
	<-block.entered
	for _, m := range []string{http.MethodPut, http.MethodDelete} {
		w := doRequest(t, srv.Handler(), m, "/v1/policies/p2", adminKey, denyTool(2))
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s behind a stuck writer: %d, want 503", m, w.Code)
		}
	}
	close(block.release)
	<-done
}

// blockingList holds the first ListPolicies until released, ignoring its
// deadline, the way a stuck writer would.
type blockingList struct {
	store.Store
	first            atomic.Bool
	entered, release chan struct{}
}

func (b *blockingList) ListPolicies(ctx context.Context) ([]store.PolicyRecord, error) {
	if b.first.CompareAndSwap(false, true) {
		close(b.entered)
		<-b.release
	}
	return b.Store.ListPolicies(ctx)
}

// deadlineAtPut records how much time the store write is given.
type deadlineAtPut struct {
	*blockingList
	left chan time.Duration
}

func (d deadlineAtPut) PutPolicy(ctx context.Context, id string, p policy.Policy, at time.Time) error {
	if dl, ok := ctx.Deadline(); ok {
		d.left <- time.Until(dl)
	}
	return d.blockingList.PutPolicy(ctx, id, p, at)
}

// Waiting for a turn does not eat into the time the store is then given.
func TestAPolicyWriteThatWaitedGetsTheFullStoreDeadline(t *testing.T) {
	srv := newTestServer(t)
	block := &blockingList{Store: srv.store, entered: make(chan struct{}), release: make(chan struct{})}
	left := make(chan time.Duration, 2)
	srv.store = deadlineAtPut{block, left}
	srv.storeTimeout = 2 * time.Second
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); putPolicy(t, srv, 1) }()
	<-block.entered
	go func() { defer wg.Done(); putPolicy(t, srv, 2) }()
	time.Sleep(600 * time.Millisecond)
	close(block.release)
	wg.Wait()
	<-left // the first writer's, which spent its own time waiting on the store
	if got := <-left; got < 1800*time.Millisecond {
		t.Fatalf("the writer that waited had %v left for the store, want the whole %v", got, srv.storeTimeout)
	}
}

// A request its client gave up on is not reported as another writer's fault.
func TestAPolicyWriteCancelledWhileWaitingSaysSo(t *testing.T) {
	srv := newTestServer(t)
	block := &blockingList{Store: srv.store, entered: make(chan struct{}), release: make(chan struct{})}
	srv.store = block
	done := make(chan struct{})
	go func() { defer close(done); putPolicy(t, srv, 1) }()
	<-block.entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodDelete, "/v1/policies/p2", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+adminKey)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	close(block.release)
	<-done
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "did not finish") {
		t.Fatalf("cancelled while waiting: %d %s, want a 503 that does not blame another write", w.Code, w.Body.String())
	}
}

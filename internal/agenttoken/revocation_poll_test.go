package agenttoken

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
)

// handTicker is a clock the test ticks by hand: the loop under test never waits
// on the wall clock.
type handTicker struct {
	ch      chan time.Time
	asked   chan time.Duration
	stopped atomic.Bool
}

func newHandTicker() *handTicker {
	return &handTicker{ch: make(chan time.Time), asked: make(chan time.Duration, 4)}
}

func (h *handTicker) factory() func(time.Duration) (<-chan time.Time, func()) {
	return func(d time.Duration) (<-chan time.Time, func()) {
		h.asked <- d
		return h.ch, func() { h.stopped.Store(true) }
	}
}

// waitAsked returns the interval the loop asked its clock for.
func (h *handTicker) waitAsked(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-h.asked:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("the loop never asked its clock for a ticker")
		return 0
	}
}

// tick delivers one tick; it returns once the loop has taken it.
func (h *handTicker) tick(t *testing.T) {
	t.Helper()
	select {
	case h.ch <- time.Now():
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not take a tick")
	}
}

type countingSnapshot struct {
	hits atomic.Int64
	mu   sync.Mutex
	body string
	srv  *httptest.Server
}

func newCountingSnapshot(t *testing.T, body string) *countingSnapshot {
	t.Helper()
	s := &countingSnapshot{body: body}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.body))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *countingSnapshot) set(body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = body
}

// verifierWithURLs is a verifier whose key set and revocation list both come
// over HTTP, so the test can count what each loop fetches.
func verifierWithURLs(t *testing.T, key *ecdsa.PrivateKey, rev *countingSnapshot) (*Verifier, *countingSnapshot) {
	t.Helper()
	keys := newCountingSnapshot(t, string(mustJWKS(t, key)))
	v, err := New(Config{
		Issuer: testIssuer, Audiences: []string{testAudience}, JWKSURL: keys.srv.URL,
		RevocationURL: rev.srv.URL, DoorOrigins: []string{testDoor},
	}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	return v, keys
}

func mustJWKS(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	raw, err := json.Marshal(delegation.Set{Keys: []delegation.JWK{delegation.FromPublic(&key.PublicKey, testKid)}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// The revocation list has a loop of its own: a tick of it fetches the list and
// leaves the key set alone, which is what lets the list be polled every few
// seconds while the key set keeps its slower pace.
func TestARevocationTickFetchesTheListAndNotTheKeySet(t *testing.T) {
	key := newKey(t)
	rev := newCountingSnapshot(t, `{"as_of": 100, "revocations": []}`)
	v, keys := verifierWithURLs(t, key, rev)
	revAfterLoad, keysAfterLoad := rev.hits.Load(), keys.hits.Load()

	h := newHandTicker()
	v.newTicker = h.factory()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go v.RunRevocations(ctx, 3*time.Second, nil)
	if got := h.waitAsked(t); got != 3*time.Second {
		t.Fatalf("the loop asked its clock for %v, want the interval it was given, 3s", got)
	}
	for i := int64(1); i <= 3; i++ {
		h.tick(t)
		want := revAfterLoad + i
		waitFor(t, "the revocation list to be fetched", func() bool { return rev.hits.Load() >= want })
	}
	if got := keys.hits.Load(); got != keysAfterLoad {
		t.Fatalf("the key set was fetched %d more times by the revocation loop, want none", got-keysAfterLoad)
	}
}

// The key loop is the mirror: it never fetches the revocation list, or the
// list's pace would be the key set's.
func TestAKeyTickFetchesTheKeySetAndNotTheList(t *testing.T) {
	key := newKey(t)
	rev := newCountingSnapshot(t, `{"as_of": 100, "revocations": []}`)
	v, keys := verifierWithURLs(t, key, rev)
	revAfterLoad, keysAfterLoad := rev.hits.Load(), keys.hits.Load()

	h := newHandTicker()
	v.newTicker = h.factory()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go v.RunKeys(ctx, 30*time.Second, nil)
	h.waitAsked(t)
	h.tick(t)
	waitFor(t, "the key set to be fetched", func() bool { return keys.hits.Load() > keysAfterLoad })
	if got := rev.hits.Load(); got != revAfterLoad {
		t.Fatalf("the revocation list was fetched %d more times by the key loop, want none", got-revAfterLoad)
	}
}

// What the interval is for: a token that verified is refused at the next tick
// after it appears on the list, and not before it.
func TestARevokedTokenIsRefusedAtTheNextRevocationTick(t *testing.T) {
	key := newKey(t)
	rev := newCountingSnapshot(t, `{"as_of": 100, "revocations": []}`)
	v, _ := verifierWithURLs(t, key, rev)
	n := now()
	tok := mint(t, key, testKid, "ES256", claimsFor(n, map[string]any{"jti": "tick-revoked"}))
	if _, err := v.Verify(tok, n); err != nil {
		t.Fatalf("the token was refused before any revocation: %v", err)
	}
	h := newHandTicker()
	v.newTicker = h.factory()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go v.RunRevocations(ctx, 3*time.Second, nil)
	h.waitAsked(t)

	rev.set(`{"as_of": 200, "revocations": [{"jti": "tick-revoked"}]}`)
	if _, err := v.Verify(tok, n); err != nil {
		t.Fatalf("the token was refused before the tick fetched the list: %v", err)
	}
	h.tick(t)
	waitFor(t, "the token to be refused after the tick", func() bool {
		_, err := v.Verify(tok, n)
		return err != nil
	})
}

// A failed poll of the list is reported and keeps the list held, and the loop
// goes on: the next tick that succeeds is the one that counts.
func TestAFailedRevocationPollIsReportedAndTheLoopGoesOn(t *testing.T) {
	key := newKey(t)
	rev := newCountingSnapshot(t, `{"as_of": 100, "revocations": []}`)
	v, _ := verifierWithURLs(t, key, rev)
	rev.set(`not json`)
	h := newHandTicker()
	v.newTicker = h.factory()
	var reported atomic.Int64
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go v.RunRevocations(ctx, 3*time.Second, func(error) { reported.Add(1) })
	h.waitAsked(t)
	h.tick(t)
	waitFor(t, "the failure to be reported", func() bool { return reported.Load() == 1 })
	rev.set(`{"as_of": 300, "revocations": []}`)
	h.tick(t)
	h.tick(t) // taken only once the loop is back at its clock after the second poll
	if reported.Load() != 1 {
		t.Fatalf("reported %d failures, want exactly the one", reported.Load())
	}
}

// The loop ends with its context and stops its clock.
func TestTheRevocationLoopStopsItsClockWhenItsContextEnds(t *testing.T) {
	key := newKey(t)
	rev := newCountingSnapshot(t, `{"as_of": 100, "revocations": []}`)
	v, _ := verifierWithURLs(t, key, rev)
	h := newHandTicker()
	v.newTicker = h.factory()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { v.RunRevocations(ctx, 3*time.Second, nil); close(done) }()
	h.waitAsked(t)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end with its context")
	}
	if !h.stopped.Load() {
		t.Fatal("the loop left its clock running")
	}
}

// With no revocation list configured there is nothing to poll, and the loop
// says so by ending at once instead of ticking for nothing.
func TestWithNoRevocationListTheRevocationLoopEndsAtOnce(t *testing.T) {
	key := newKey(t)
	v := newVerifier(t, map[string]*ecdsa.PrivateKey{testKid: key}, "")
	done := make(chan struct{})
	go func() { v.RunRevocations(t.Context(), time.Second, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop kept running with no list to poll")
	}
}

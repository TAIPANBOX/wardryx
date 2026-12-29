package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/replay"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

// A person grants a held call, and the agent repeats it: the approval is applied by
// wardryx itself, once, with nothing carried from the person to the agent
// (CLAUDE.md invariant 59). These tests drive the whole path through the real
// handler, in the bodies TokenFuse's broker sends.

const retryArgs = `{"url":"https://example.org/a"}`

// wire is a decide answer read by its wire names and nothing else, which is how an
// enforcement point reads it.
func (h *sigHarness) wire(t *testing.T, body string) map[string]any {
	t.Helper()
	rec := doRaw(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("decide answered %d: %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func (h *sigHarness) wireCall(t *testing.T, args string) map[string]any {
	t.Helper()
	return h.wire(t, brokerCall(floorAgentID, "mcp:run", "fetch_url", args, ""))
}

func TestARetryOfTheGrantedCallPassesOnceWithNoTokenPresented(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	held := h.wireCall(t, retryArgs)
	if held["decision"] != pdp.Hold {
		t.Fatalf("setup: %v", held)
	}
	h.grant(t, held["approval_id"].(string))

	got := h.wireCall(t, retryArgs)
	if got["decision"] != pdp.Allow {
		t.Fatalf("the granted call repeated with no token is %v (%v), want allow", got["decision"], got["reason"])
	}
	if got["approval_id"] != held["approval_id"] || got["approval_delivery"] != "retry" || got["cacheable"] != false {
		t.Fatalf("the allow does not say which approval opened it, or may be cached: %v", got)
	}
	if again := h.wireCall(t, retryArgs); again["decision"] != pdp.Hold || again["approval_id"] == held["approval_id"] {
		t.Fatalf("the second repeat is %v, want a new hold: one approval is one use", again)
	}
}

func TestTenRepeatsBeforeTheDecisionAreOneQueueRow(t *testing.T) {
	for name, h := range map[string]*sigHarness{
		"held by the floor":  newSigHarness(t, true, floorPol()),
		"held by a signal":   newSigHarness(t, true, mustAskPol()),
		"held on its cost":   newSigHarness(t, true, costPol()),
		"held with none set": newSigHarness(t, false, mustAskPol()),
	} {
		ids := map[string]bool{}
		for i := 0; i < 10; i++ {
			got := h.decideRaw(t, pricedBrokerCall(retryArgs, 10))
			if got.Decision != pdp.Hold || got.ApprovalID == "" {
				t.Fatalf("%s: repeat %d is %s with approval %q", name, i, got.Decision, got.ApprovalID)
			}
			ids[got.ApprovalID] = true
		}
		if rows := len(h.pending(t)); rows != 1 || len(ids) != 1 {
			t.Errorf("%s: ten repeats before the decision made %d queue row(s) under %d id(s), want one", name, rows, len(ids))
		}
	}
}

// pricedBrokerCall is the broker's body with a cost, for a hold over a threshold.
func pricedBrokerCall(args string, cost float64) string {
	return fmt.Sprintf(`{"agent_id":%q,"run_id":"mcp:run","on_behalf_of":[],"tool_names":["fetch_url"],"est_cost_usd":%v,"tool_call":{"name":"fetch_url","arguments":%s,"target":"mcp-upstream"}}`,
		floorAgentID, cost, args)
}

// call is a decide body with the parts a kept grant is bound to spelled out.
type call struct {
	agent, run string
	chain      []string
	args       string
	cost       float64
	tools      []string
	token      string
	truncated  bool
	noCall     bool
}

func (c call) body(t *testing.T) string {
	t.Helper()
	or := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	m := map[string]any{"agent_id": or(c.agent, floorAgentID), "run_id": or(c.run, "mcp:run"), "est_cost_usd": c.cost, "tool_names": []string{"fetch_url"}}
	if c.tools != nil {
		m["tool_names"] = c.tools
	}
	if c.chain != nil {
		m["on_behalf_of"] = c.chain
	}
	if c.token != "" {
		m["approval_token"] = c.token
	}
	if !c.noCall {
		tc := map[string]any{"name": "fetch_url", "target": "mcp-upstream"}
		if c.truncated {
			tc["arguments_truncated"] = true
		} else {
			tc["arguments"] = json.RawMessage(or(c.args, retryArgs))
		}
		m["tool_call"] = tc
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (h *sigHarness) ask(t *testing.T, c call) decideResponseDTO {
	t.Helper()
	return h.decideRaw(t, c.body(t))
}

// granted holds c and grants it, and returns the approval and its token.
func (h *sigHarness) granted(t *testing.T, c call) (string, string) {
	t.Helper()
	held := h.ask(t, c)
	if held.Decision != pdp.Hold || held.ApprovalID == "" {
		t.Fatalf("setup: %+v", held)
	}
	return held.ApprovalID, h.grant(t, held.ApprovalID)
}

// state is what GET /v1/approvals says became of an approval's grant, "" for none kept.
func (h *sigHarness) state(t *testing.T, id string) string {
	t.Helper()
	for _, a := range decodeBody[[]approvalDTO](t, doRequest(t, h.srv.Handler(), http.MethodGet, "/v1/approvals", adminKey, nil)) {
		if a.ApprovalID == id {
			if a.Grant == nil {
				return ""
			}
			return a.Grant.State
		}
	}
	t.Fatalf("approval %s is not listed", id)
	return ""
}

func (h *sigHarness) cancel(t *testing.T, id string) *httptest.ResponseRecorder {
	t.Helper()
	return doRequest(t, h.srv.Handler(), http.MethodPost, "/v1/approvals/"+id+"/cancel-grant", adminKey, nil)
}

func TestAnyOtherCallIsHeldAndLearnsNothingOfTheGrant(t *testing.T) {
	for name, other := range map[string]call{
		"other arguments":              {args: `{"url":"https://example.org/b"}`},
		"another run":                  {run: "mcp:other"},
		"another agent":                {agent: "agent://acme.example/agents/other"},
		"acting for another principal": {chain: []string{"agent://acme.example/desk/mallory"}},
		"acting for nobody":            {chain: []string{}},
		"a truncated call":             {truncated: true},
		"no tool call":                 {noCall: true},
	} {
		h := newSigHarness(t, true, floorPol(), costPol())
		mine := call{chain: []string{"agent://acme.example/desk/alice"}, cost: 10}
		if other.chain == nil {
			other.chain = mine.chain
		}
		other.cost = mine.cost
		id, _ := h.granted(t, mine)
		got := h.ask(t, other)
		if got.Decision != pdp.Hold || got.ApprovalID == id || got.ApprovalID == "" {
			t.Errorf("%s: %s with approval %q, want a hold of its own", name, got.Decision, got.ApprovalID)
		}
		if st := h.state(t, id); st != store.GrantWaiting {
			t.Errorf("%s: the grant it is not for is now %q", name, st)
		}
		if got := h.ask(t, mine); got.Decision != pdp.Allow || got.ApprovalID != id {
			t.Errorf("%s: the granted call itself is then %s (%s)", name, got.Decision, got.Reason)
		}
	}
}

func TestTheSameCallInAnotherOrgIsNotOpened(t *testing.T) {
	h := newOrgHarness(t, holdKeys, true, floorPol())
	c := call{agent: bot1}
	held := decodeBody[decideResponseDTO](t, h.raw(t, http.MethodPost, "/v1/decide", "gw", c.body(t)))
	if rec := h.do(t, http.MethodPost, "/v1/approvals/"+held.ApprovalID+"/decide", "adm", approvalDecideRequestDTO{Decision: "grant"}); rec.Code != http.StatusOK {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	if got := decodeBody[decideResponseDTO](t, h.raw(t, http.MethodPost, "/v1/decide", "gwb", c.body(t))); got.Decision != pdp.Hold {
		t.Fatalf("another org's identical call is %s", got.Decision)
	}
	if got := decodeBody[decideResponseDTO](t, h.raw(t, http.MethodPost, "/v1/decide", "gw", c.body(t))); got.Decision != pdp.Allow {
		t.Fatalf("the granted call is %s (%s)", got.Decision, got.Reason)
	}
}

// What a person could not have read in full, or cannot be told from another request, is
// answered with the token and nothing is kept for it.
func TestAHoldWithNoCallOrATruncatedOneIsAnsweredWithTheToken(t *testing.T) {
	for name, c := range map[string]call{
		"no tool call":     {noCall: true, cost: 10},
		"a truncated call": {truncated: true, cost: 10},
	} {
		h := newSigHarness(t, true, costPol())
		held := h.ask(t, c)
		if held.ApprovalDelivery != deliveryToken {
			t.Errorf("%s: approval_delivery is %q, want token", name, held.ApprovalDelivery)
		}
		tok := h.grant(t, held.ApprovalID)
		if st := h.state(t, held.ApprovalID); st != "" {
			t.Errorf("%s: a grant was kept, state %q", name, st)
		}
		if got := h.ask(t, c); got.Decision != pdp.Hold {
			t.Errorf("%s: the repeat with no token is %s", name, got.Decision)
		}
		c.token = tok
		if got := h.ask(t, c); got.Decision != pdp.Allow || got.ApprovalDelivery != "" || got.ApprovalID != "" {
			t.Errorf("%s: the token presented by hand is %+v, want the plain allow it always was", name, got)
		}
	}
}

func TestNothingIsKeptWithSingleUseOffOrDeliveryByToken(t *testing.T) {
	off := newSigHarness(t, false, floorPol())
	byToken := newSigHarness(t, true, floorPol())
	byToken.srv.SetGrantDelivery(deliveryToken)
	for name, h := range map[string]*sigHarness{"single-use off": off, "delivery by token": byToken} {
		held := h.ask(t, call{})
		if held.ApprovalDelivery != deliveryToken {
			t.Errorf("%s: approval_delivery is %q", name, held.ApprovalDelivery)
		}
		tok := h.grant(t, held.ApprovalID)
		if kept, err := h.srv.store.ListGrants(context.Background(), []string{held.ApprovalID}); err != nil || len(kept) != 0 {
			t.Errorf("%s: %d grant(s) kept, %v", name, len(kept), err)
		}
		if got := h.ask(t, call{}); got.Decision != pdp.Hold {
			t.Errorf("%s: the repeat is %s", name, got.Decision)
		}
		if got := h.ask(t, call{token: tok}); got.Decision != pdp.Allow {
			t.Errorf("%s: the token by hand is %s (%s)", name, got.Decision, got.Reason)
		}
	}
}

// A grant kept before the setting changed is not applied after it.
func TestAKeptGrantIsNotAppliedOnceDeliveryIsByToken(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	h.granted(t, call{})
	h.srv.SetGrantDelivery(deliveryToken)
	if got := h.ask(t, call{}); got.Decision != pdp.Hold {
		t.Fatalf("the repeat is %s", got.Decision)
	}
}

func TestParallelRetriesAreOneAllow(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	// Two servers on one store: what two instances on one database are.
	twin := New(h.srv.engine, h.srv.store, nil, nil, h.srv.keys, []byte(testHMAC), true, nil)
	for round := 0; round < 20; round++ {
		c := call{run: fmt.Sprintf("r%d", round)}
		id, tok := h.granted(t, c)
		byHand := c
		byHand.token = tok
		var (
			wg    sync.WaitGroup
			mu    sync.Mutex
			allow int
			start = make(chan struct{})
		)
		for i := 0; i < 24; i++ {
			body := c.body(t)
			if i%8 == 7 {
				body = byHand.body(t)
			}
			srv := h.srv
			if i%2 == 1 {
				srv = twin
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				rec := doRaw(t, srv.Handler(), http.MethodPost, "/v1/decide", adminKey, body)
				if strings.Contains(strings.ReplaceAll(rec.Body.String(), " ", ""), `"decision":"allow"`) {
					mu.Lock()
					allow++
					mu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		if allow != 1 {
			t.Fatalf("round %d: %d allows for one grant, want one", round, allow)
		}
		if st := h.state(t, id); st != store.GrantRedeemed {
			t.Fatalf("round %d: the used grant reads %q", round, st)
		}
	}
}

func TestATokenPresentedByHandAndARetryShareOneUse(t *testing.T) {
	for _, handFirst := range []bool{true, false} {
		h := newSigHarness(t, true, floorPol())
		id, tok := h.granted(t, call{})
		order := []call{{}, {token: tok}}
		if handFirst {
			order = []call{{token: tok}, {}}
		}
		if got := h.ask(t, order[0]); got.Decision != pdp.Allow {
			t.Fatalf("hand first %v: the first use is %s (%s)", handFirst, got.Decision, got.Reason)
		}
		if got := h.ask(t, order[1]); got.Decision != pdp.Hold {
			t.Fatalf("hand first %v: the second use is %s", handFirst, got.Decision)
		}
		if st := h.state(t, id); st != store.GrantRedeemed {
			t.Fatalf("hand first %v: the used grant reads %q", handFirst, st)
		}
	}
}

// A presented token stands or falls on its own: the kept grant is not a second chance
// for a caller whose token did not open the call.
func TestAPresentedTokenNeverReadsTheKeptGrant(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	id, _ := h.granted(t, call{})
	if got := h.ask(t, call{token: "forged.token"}); got.Decision != pdp.Hold {
		t.Fatalf("a forged token over a waiting grant is %s (%s)", got.Decision, got.Reason)
	}
	if st := h.state(t, id); st != store.GrantWaiting {
		t.Fatalf("the waiting grant is now %q", st)
	}
}

func TestAnExpiredGrantIsNotApplied(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	id, _ := h.granted(t, call{})
	mem := h.srv.store.(*store.Memory)
	mem.SetClock(func() time.Time { return time.Now().Add(approval.DefaultTTL + time.Second) })
	if got := h.ask(t, call{}); got.Decision != pdp.Hold {
		t.Fatalf("a repeat past the grant's time is %s", got.Decision)
	}
	if st := h.state(t, id); st != store.GrantExpired {
		t.Fatalf("the grant reads %q, want expired", st)
	}
	// And a store whose clock runs behind hands out a token the engine refuses.
	late := newSigHarness(t, true, floorPol())
	late.srv.approvalTTL = -2 * time.Second
	late.granted(t, call{})
	late.srv.store.(*store.Memory).SetClock(func() time.Time { return time.Now().Add(-time.Hour) })
	if got := late.ask(t, call{}); got.Decision != pdp.Hold {
		t.Fatalf("an expired token the store still handed out is %s", got.Decision)
	}
}

// Every waiting grant of a call is tried, however many do not fit it: here twelve
// grants of one call at rising costs, and only the last covers what is asked.
func TestAGrantThatFitsIsFoundBehindOnesThatDoNot(t *testing.T) {
	h := newSigHarness(t, true, costPol())
	var last string
	for i := 1; i <= 12; i++ {
		last, _ = h.granted(t, call{cost: float64(10 * i)})
	}
	got := h.ask(t, call{cost: 120})
	if got.Decision != pdp.Allow || got.ApprovalID != last {
		t.Fatalf("the call the twelfth grant covers is %s by %q, want allow by %q", got.Decision, got.ApprovalID, last)
	}
}

// Under a cost rule a presented token that does not fit denies. A kept grant that does
// not fit is not a presented token: the hold stays a hold, with its reason, and the
// grant stays for the request it covers.
func TestAKeptGrantThatDoesNotFitLeavesTheHoldAsItWas(t *testing.T) {
	h := newSigHarness(t, true, costPol())
	id, _ := h.granted(t, call{cost: 10})
	fresh := h.ask(t, call{cost: 20, run: "fresh"})
	for name, c := range map[string]call{
		"a higher cost": {cost: 20},
		"another tool":  {cost: 10, tools: []string{"fetch_url", "exec"}},
	} {
		got := h.ask(t, c)
		if got.Decision != pdp.Hold || !strings.Contains(got.Reason, "human approval required") {
			t.Errorf("%s: %s (%s), want the hold a request with no grant gets, like %q", name, got.Decision, got.Reason, fresh.Reason)
		}
	}
	if got := h.ask(t, call{cost: 9}); got.Decision != pdp.Allow || got.ApprovalID != id {
		t.Errorf("the repeat the grant covers is %s (%s)", got.Decision, got.Reason)
	}
}

func TestARetryUnderAKeyryxSignedApprovalPassesOnce(t *testing.T) {
	h, _ := v3Harness(t)
	id := h.hold(t, costAsk())
	h.grant(t, id)
	if got := h.present(t, costAsk(), ""); got.Decision != pdp.Allow || got.ApprovalID != id {
		t.Fatalf("the repeat is %s (%s) by %q", got.Decision, got.Reason, got.ApprovalID)
	}
	if got := h.present(t, costAsk(), ""); got.Decision != pdp.Hold {
		t.Fatalf("the second repeat is %s", got.Decision)
	}
}

func TestReplayOfAnAppliedGrantIsNotADivergence(t *testing.T) {
	h := newSigHarness(t, true, costPol())
	h.granted(t, call{cost: 10})
	h.ask(t, call{cost: 20}) // the grant does not fit: an ordinary hold
	h.ask(t, call{cost: 10}) // applied
	h.ask(t, call{cost: 10}) // spent: an ordinary hold
	report := replay.Run(h.read(t), h.arch, nil)
	if report.Total != 4 || report.Diverged != 0 || report.ApprovalDecided != 1 || report.Reproduced != 3 {
		t.Fatalf("want three holds reproduced and the allow as approval-decided: %+v", report)
	}
}

func TestTheRecordNamesTheApprovalThatOpenedTheCall(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	id, _ := h.granted(t, call{})
	h.ask(t, call{})
	want := map[string]string{evApprovalRequested: "retry", evApprovalGranted: "retry", evPolicyAllow: "retry"}
	for _, ev := range h.read(t) {
		if w, ok := want[ev.Type]; ok {
			if ev.Data["approval_id"] != id || ev.Data["approval_delivery"] != w {
				t.Errorf("%s carries approval %v delivered %v", ev.Type, ev.Data["approval_id"], ev.Data["approval_delivery"])
			}
			delete(want, ev.Type)
		}
	}
	if len(want) != 0 {
		t.Fatalf("not recorded: %v", want)
	}
}

func TestApprovalDeliveryIsSaidOnHoldsAndOnAnAppliedGrantOnly(t *testing.T) {
	h := newSigHarness(t, true, floorPol(), supportFloor())
	h.srv.SetPendingPerAgent(1)
	has := func(m map[string]any) bool { _, ok := m["approval_delivery"]; return ok }
	if got := h.wireCall(t, retryArgs); got["approval_delivery"] != "retry" {
		t.Errorf("a hold a repeat can lift says %v", got["approval_delivery"])
	}
	if got := h.wireCall(t, `{"u":2}`); got["decision"] != pdp.Hold || got["approval_id"] != nil || got["approval_delivery"] != "token" {
		t.Errorf("a hold past the queue's cap has no approval to deliver: %v", got)
	}
	if got := h.wire(t, gatewayCallWithTools(floorAgentID)); got["decision"] != pdp.Allow || has(got) {
		t.Errorf("a plain allow carries it: %v", got)
	}
	if got := h.wire(t, brokerCall(floorAgentID, "r", "shell_exec", `{}`, "")); got["decision"] != pdp.Deny || has(got) {
		t.Errorf("a deny carries it: %v", got)
	}
}

// A repeat that joins a row asked for another principal is told the truth: that row's
// grant will not be applied to it.
// A row is joined at a higher cost, since an estimate moves with every repeat, and the
// answer says that a grant of the row will not open this one.
func TestARepeatThatCostsMoreIsNotPromisedTheGrant(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	first := h.ask(t, call{cost: 1})
	dearer := h.ask(t, call{cost: 2})
	if first.ApprovalID != dearer.ApprovalID || first.ApprovalDelivery != deliveryRetry || dearer.ApprovalDelivery != deliveryToken {
		t.Fatalf("first %+v, dearer %+v", first, dearer)
	}
}

func TestACancelledGrantOpensNothingAndItsTokenIsSpent(t *testing.T) {
	logged := captureLog(t)
	h := newSigHarness(t, true, floorPol())
	id, tok := h.granted(t, call{})
	rec := h.cancel(t, id)
	got := decodeBody[cancelGrantResponseDTO](t, rec)
	if rec.Code != http.StatusOK || got.ApprovalID != id || got.Grant == nil || got.Grant.State != store.GrantCancelled || got.Grant.SettledBy != "key:"+fp(adminKey) {
		t.Fatalf("cancel answered %d %s", rec.Code, rec.Body)
	}
	if got := h.ask(t, call{}); got.Decision != pdp.Hold || got.ApprovalID == id {
		t.Errorf("the repeat after a cancel is %s", got.Decision)
	}
	if got := h.ask(t, call{token: tok}); got.Decision != pdp.Hold {
		t.Errorf("the token by hand after a cancel is %s", got.Decision)
	}
	if again := h.cancel(t, id); again.Code != http.StatusConflict {
		t.Errorf("a second cancel answered %d", again.Code)
	}
	if st := h.state(t, id); st != store.GrantCancelled {
		t.Errorf("the grant reads %q", st)
	}
	line := lineWith(logged.String(), logGrantCancelled)
	if !strings.Contains(line, "approval_id="+id) || !strings.Contains(line, "key_fp="+fp(adminKey)) {
		t.Errorf("the log does not say who cancelled what: %q", line)
	}
	if a, err := h.srv.store.GetApproval(context.Background(), id); err != nil || a.Decision != "grant" {
		t.Errorf("the approval now reads %q, %v: a cancelled grant was still granted", a.Decision, err)
	}
}

func TestOnlyAWaitingGrantIsCancelled(t *testing.T) {
	h := newSigHarness(t, true, floorPol(), costPol())
	pending := h.ask(t, call{run: "p"}).ApprovalID
	noCall, _ := h.granted(t, call{noCall: true, cost: 10})
	used, _ := h.granted(t, call{run: "u"})
	h.ask(t, call{run: "u"})
	byHand, tok := h.granted(t, call{run: "h"})
	h.ask(t, call{run: "h", token: tok})
	for name, id := range map[string]string{"pending": pending, "kept no grant": noCall, "used at the retry": used, "used by hand": byHand} {
		if rec := h.cancel(t, id); rec.Code != http.StatusConflict {
			t.Errorf("%s: cancel answered %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := h.cancel(t, "ap_none"); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown id answered %d", rec.Code)
	}
	if st := h.state(t, byHand); st != store.GrantRedeemed {
		t.Errorf("a grant used by hand reads %q", st)
	}
}

func TestOnlyAnAdminOfTheOrgCancelsAGrant(t *testing.T) {
	h := newOrgHarness(t, holdKeys+",admb:beta:admin", true, floorPol())
	c := call{agent: bot1}
	id := decodeBody[decideResponseDTO](t, h.raw(t, http.MethodPost, "/v1/decide", "gw", c.body(t))).ApprovalID
	h.do(t, http.MethodPost, "/v1/approvals/"+id+"/decide", "adm", approvalDecideRequestDTO{Decision: "grant"})
	path := "/v1/approvals/" + id + "/cancel-grant"
	for key, want := range map[string]int{"gw": http.StatusForbidden, "vw": http.StatusForbidden, "admb": http.StatusNotFound} {
		if rec := h.do(t, http.MethodPost, path, key, nil); rec.Code != want {
			t.Errorf("%s: %d, want %d", key, rec.Code, want)
		}
	}
	unknown := h.do(t, http.MethodPost, "/v1/approvals/ap_none/cancel-grant", "admb", nil)
	if other := h.do(t, http.MethodPost, path, "admb", nil); other.Body.String() != unknown.Body.String() {
		t.Errorf("another org's approval answers %q, an unknown id %q", other.Body, unknown.Body)
	}
	if rec := h.do(t, http.MethodPost, path, "adm", nil); rec.Code != http.StatusOK {
		t.Errorf("the org's own admin: %d %s", rec.Code, rec.Body)
	}
}

func TestACancelAndARetryAtOnceHaveOneWinner(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	h.srv.SetPendingPerAgent(1000)
	for round := 0; round < 50; round++ {
		c := call{run: fmt.Sprintf("r%d", round)}
		id, _ := h.granted(t, c)
		var (
			wg              sync.WaitGroup
			allowed, denied bool
			body            = c.body(t)
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			rec := doRaw(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, body)
			allowed = strings.Contains(strings.ReplaceAll(rec.Body.String(), " ", ""), `"decision":"allow"`)
		}()
		go func() { defer wg.Done(); denied = h.cancel(t, id).Code == http.StatusOK }()
		wg.Wait()
		if allowed == denied {
			t.Fatalf("round %d: allowed %v, cancelled %v: want exactly one", round, allowed, denied)
		}
		want := store.GrantRedeemed
		if denied {
			want = store.GrantCancelled
		}
		if st := h.state(t, id); st != want {
			t.Fatalf("round %d: the grant reads %q, want %q", round, st, want)
		}
	}
}

// The token leaves wardryx once, in the answer to the grant, as before. Everything else
// this feature writes or answers is read here in full.
func TestTheKeptTokenIsInNoAnswerEventOrLog(t *testing.T) {
	logged := captureLog(t)
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	h := newSigHarness(t, true, floorPol())
	var answers strings.Builder
	keep := func(rec *httptest.ResponseRecorder) { answers.WriteString(rec.Body.String()) }
	list := func() { keep(doRequest(t, h.srv.Handler(), http.MethodGet, "/v1/approvals", adminKey, nil)) }

	_, applied := h.granted(t, call{})
	list()
	keep(doRaw(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, call{}.body(t)))
	list()
	id, cancelled := h.granted(t, call{run: "c"})
	keep(h.cancel(t, id))
	list()
	h.srv.store = settleFails{h.srv.store.(*store.Memory)}
	_, unsettled := h.granted(t, call{run: "f"})
	keep(doRaw(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, call{run: "f"}.body(t)))

	events, err := os.ReadFile(h.events)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"an answer": answers.String(), "the log": logged.String(), "an event": string(events)} {
		if text == "" {
			t.Fatalf("setup: %s is empty, so this read nothing", name)
		}
		for _, tok := range []string{applied, cancelled, unsettled} {
			payload, sig, _ := strings.Cut(tok, ".")
			if strings.Contains(text, payload) || strings.Contains(text, sig) {
				t.Errorf("the kept token, or half of it, is in %s", name)
			}
		}
	}
}

// settleFails is a store that claims a use and then cannot write the row.
type settleFails struct{ *store.Memory }

func (settleFails) SettleGrant(context.Context, string, string, string, time.Time) error {
	return errors.New("the database went away")
}

func TestAUseThatCannotBeSettledIsStillOneUse(t *testing.T) {
	logged := captureLog(t)
	h := newSigHarness(t, true, floorPol())
	h.srv.store = settleFails{h.srv.store.(*store.Memory)}
	id, _ := h.granted(t, call{})
	if got := h.ask(t, call{}); got.Decision != pdp.Allow {
		t.Fatalf("a claimed use was refused: %s (%s)", got.Decision, got.Reason)
	}
	if got := h.ask(t, call{}); got.Decision != pdp.Hold {
		t.Fatalf("the unsettled grant was applied again: %s", got.Decision)
	}
	if !strings.Contains(logged.String(), id) {
		t.Error("the log does not name the approval")
	}
	// The purge drops what the settle could not.
	if n, err := h.srv.store.PurgeGrants(context.Background()); err != nil || n != 1 {
		t.Errorf("the purge dropped %d token(s), %v", n, err)
	}
}

// grantReadFails is a store that cannot say whether a grant is waiting.
type grantReadFails struct{ *store.Memory }

func (grantReadFails) WaitingGrants(context.Context, string) ([]store.Grant, error) {
	return nil, errStoreIsDown
}

func TestAStoreThatCannotReadTheKeptGrantsAnswersAnErrorAndNotAnAllow(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	id, _ := h.granted(t, call{})
	h.srv.store = grantReadFails{h.srv.store.(*store.Memory)}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"decide": doRaw(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, call{}.body(t)),
		"cancel": h.cancel(t, id),
	} {
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), leakyDSN) {
			t.Errorf("%s answered %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestTheWatcherDropsExpiredTokensAtItsStart(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	h.granted(t, call{})
	mem := h.srv.store.(*store.Memory)
	mem.SetClock(func() time.Time { return time.Now().Add(time.Hour) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	purged := make(chan struct{})
	h.srv.store = purgeSeen{mem, purged}
	go func() { h.srv.WatchGrants(ctx); close(done) }()
	select {
	case <-purged:
	case <-time.After(5 * time.Second):
		t.Error("no purge at the start")
	}
	cancel()
	<-done
	if n, err := mem.PurgeGrants(context.Background()); err != nil || n != 0 {
		t.Errorf("%d expired token(s) were left, %v", n, err)
	}
}

type purgeSeen struct {
	*store.Memory
	seen chan struct{}
}

func (p purgeSeen) PurgeGrants(ctx context.Context) (int64, error) {
	defer close(p.seen)
	return p.Memory.PurgeGrants(ctx)
}

func TestGrantDeliveryIsRetryOrTokenAndNothingElse(t *testing.T) {
	for raw, want := range map[string]string{"": "retry", "retry": "retry", "token": "token"} {
		if got, err := ParseGrantDelivery(raw); err != nil || got != want {
			t.Errorf("%q reads %q, %v", raw, got, err)
		}
	}
	for _, bad := range []string{"none", "Retry", " token", "false", "0"} {
		if got, err := ParseGrantDelivery(bad); err == nil {
			t.Errorf("%q read as %q", bad, got)
		}
	}
}

// redeemFails is a store that cannot say whether a use was claimed.
type redeemFails struct{ *store.Memory }

func (redeemFails) TryRedeem(context.Context, string) (bool, error) { return false, errStoreIsDown }
func (redeemFails) TryRedeemAs(context.Context, string, string) (bool, error) {
	return false, errStoreIsDown
}

// A failure on the way never reads as an allow or as a cancellation that happened.
func TestAStoreThatFailsPartWayNeverAnswersThatItWorked(t *testing.T) {
	for name, wrap := range map[string]func(*store.Memory) store.Store{
		"claiming the use": func(m *store.Memory) store.Store { return redeemFails{m} },
		"settling it":      func(m *store.Memory) store.Store { return settleFails{m} },
		"reading the hold": func(*store.Memory) store.Store { return brokenStore{} },
	} {
		h := newSigHarness(t, true, floorPol())
		id, _ := h.granted(t, call{})
		mem := h.srv.store.(*store.Memory)
		h.srv.store = wrap(mem)
		if rec := h.cancel(t, id); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), leakyDSN) {
			t.Errorf("%s: cancel answered %d %s", name, rec.Code, rec.Body)
		}
	}
	h := newSigHarness(t, true, floorPol())
	h.granted(t, call{})
	h.srv.store = redeemFails{h.srv.store.(*store.Memory)}
	if rec := doRaw(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, call{}.body(t)); rec.Code != http.StatusInternalServerError {
		t.Errorf("a repeat whose use could not be claimed answered %d %s", rec.Code, rec.Body)
	}
}

// The use of a cancelled grant is claimed before its row is written. When the row then
// cannot be, the cancellation has still happened: it reads as one and never as a call
// that was opened, it is in the log, and asking again completes the row.
func TestACancellationWhoseRowCouldNotBeWrittenIsCompletedByTheNextOne(t *testing.T) {
	for _, purged := range []bool{false, true} {
		logged := captureLog(t)
		h := newSigHarness(t, true, floorPol())
		id, tok := h.granted(t, call{})
		mem := h.srv.store.(*store.Memory)
		h.srv.store = settleFails{mem}
		if rec := h.cancel(t, id); rec.Code != http.StatusInternalServerError {
			t.Fatalf("setup: %d", rec.Code)
		}
		if line := lineWith(logged.String(), logGrantCancelled); !strings.Contains(line, "approval_id="+id) {
			t.Errorf("the token is spent and the log does not say by whom: %q", line)
		}
		if st := h.state(t, id); st != store.GrantCancelled {
			t.Errorf("the grant reads %q, want cancelled: no call was opened", st)
		}
		if got := h.ask(t, call{token: tok}); got.Decision != pdp.Hold {
			t.Errorf("the token by hand is %s", got.Decision)
		}
		h.srv.store = mem
		if purged {
			if _, err := mem.PurgeGrants(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		rec := h.cancel(t, id)
		if rec.Code != http.StatusOK {
			t.Fatalf("the second cancel answered %d %s", rec.Code, rec.Body)
		}
		if g := decodeBody[cancelGrantResponseDTO](t, rec).Grant; g == nil || g.State != store.GrantCancelled || g.SettledAt == "" || g.SettledBy != "key:"+fp(adminKey) {
			t.Errorf("the record is still not complete: %+v", g)
		}
		if rec := h.cancel(t, id); rec.Code != http.StatusConflict {
			t.Errorf("a cancel of a cancelled grant answered %d", rec.Code)
		}
	}
	h := newSigHarness(t, true, floorPol())
	id, tok := h.granted(t, call{})
	h.ask(t, call{token: tok})
	if rec := h.cancel(t, id); rec.Code != http.StatusConflict || h.state(t, id) != store.GrantRedeemed {
		t.Errorf("a use by hand was cancelled: %d, %s", rec.Code, h.state(t, id))
	}
}

// An allow whose record cannot be written is refused (invariant 40). The approval's use
// was claimed by then, so it is spent: the closed side, and the next repeat asks again.
func TestAGrantSpentOnAnAllowThatCouldNotBeRecordedIsSpent(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	id, _ := h.granted(t, call{})
	records := h.srv.records
	h.srv.records = &refusingSink{}
	assertRecordRefused(t, doRaw(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, call{}.body(t)), "a kept grant's allow")
	h.srv.records = records
	if st := h.state(t, id); st != store.GrantRedeemed {
		t.Errorf("the grant reads %q", st)
	}
	if got := h.ask(t, call{}); got.Decision != pdp.Hold || got.ApprovalID == id {
		t.Errorf("the next repeat is %s by %q, want a new question", got.Decision, got.ApprovalID)
	}
}

// listsGrants records which grants the listing asked for.
type listsGrants struct {
	*store.Memory
	asked *[]string
}

func (l listsGrants) ListGrants(ctx context.Context, ids []string) ([]store.GrantStatus, error) {
	*l.asked = append(*l.asked, ids...)
	return l.Memory.ListGrants(ctx, ids)
}

func TestTheListingAsksOnlyForTheGrantsItShows(t *testing.T) {
	h := newSigHarness(t, true, floorPol())
	id, _ := h.granted(t, call{})
	h.ask(t, call{run: "pending"})
	other, err := approval.Request(context.Background(), h.srv.store, floorAgentID, "r", nil, map[string]any{"org": "elsewhere"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.store.DecideApproval(context.Background(), other.ApprovalID, "grant", "key:x", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	h.srv.allow.singleOrg = false
	var asked []string
	h.srv.store = listsGrants{h.srv.store.(*store.Memory), &asked}
	if st := h.state(t, id); st != store.GrantWaiting || !slices.Equal(asked, []string{id}) {
		t.Fatalf("state %q; asked for %v, want %s alone", st, asked, id)
	}
}

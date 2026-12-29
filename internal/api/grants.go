package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"time"

	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

// A granted approval is applied by wardryx itself when the agent repeats the same call
// (CLAUDE.md invariant 59). The store keeps the signed token for its lifetime, and a
// repeat that is held and presents no token is decided again with it. The store is a
// mailbox and not an authority: signature, agent, run, tools, cost, call and expiry are
// checked by the engine that checks a presented token, and the one use is claimed by
// approval.Keys.Redeem, which claims a presented one.

// How a hold's approval reaches the call it is for: approval_delivery in a decide
// answer and delivery in GET /v1/approvals.
const (
	// deliveryRetry: the agent repeats the same call and wardryx applies the grant.
	deliveryRetry = "retry"
	// deliveryToken: the grant's token has to be presented in approval_token.
	deliveryToken = "token"
)

// DefaultGrantDelivery is WARDRYX_GRANT_DELIVERY when it is unset.
const DefaultGrantDelivery = deliveryRetry

// logGrantCancelled is the line a cancelled grant writes. SPEC 6.2 lists no event type
// for it under wardryx, so it is a line and a row, and not an event (invariant 50).
const logGrantCancelled = "wardryx: a waiting grant was cancelled"

// grantPurgeEvery is how often tokens nobody can use any more are dropped.
const grantPurgeEvery = time.Minute

// ParseGrantDelivery reads WARDRYX_GRANT_DELIVERY: unset is the default, "retry" and
// "token" are themselves, and anything else is an error serve refuses to start on.
func ParseGrantDelivery(raw string) (string, error) {
	switch raw {
	case "":
		return DefaultGrantDelivery, nil
	case deliveryRetry, deliveryToken:
		return raw, nil
	}
	return "", fmt.Errorf(`WARDRYX_GRANT_DELIVERY is "retry" or "token"`)
}

// SetGrantDelivery overrides [DefaultGrantDelivery]. serve passes what
// ParseGrantDelivery read.
func (s *Server) SetGrantDelivery(d string) { s.grantDelivery = d }

// keepsGrants is whether a grant is kept and applied at the retry. With single-use off
// nothing is kept: a token that stays valid for its whole lifetime, applied by wardryx
// to every repeat, would be an open door and not one approval.
func (s *Server) keepsGrants() bool {
	return s.approvalSingleUse && s.grantDelivery == deliveryRetry
}

// deliveryOf says how a grant of held would reach this request's repeat. It is "retry"
// only when the grant will be kept and covers this request as it is now, so an answer
// never promises a delivery that cannot happen.
func (s *Server) deliveryOf(held store.Approval, now map[string]any) string {
	if held.ApprovalID == "" || !s.keepsGrants() {
		return deliveryToken
	}
	if _, ok := approval.GrantKeyOf(held); !ok || !covers(held, now) {
		return deliveryToken
	}
	return deliveryRetry
}

// requestGrantKey is the key a request's kept grant is under. Only for a request that
// carries a tool call.
func requestGrantKey(req pdp.DecideRequest) string {
	return approval.GrantKey(req.Org, req.AgentID, req.RunID, req.OnBehalfOf, req.ToolCall.Digest())
}

// covers reports whether what a person approved in a covers a request held with the
// context now. What cannot be read on either side covers nothing.
func covers(a store.Approval, now map[string]any) bool {
	approved, ok := approval.CircumstancesOf(a.Context)
	if !ok {
		return false
	}
	present, ok := approval.CircumstancesOf(now)
	return ok && approved.Cover(present)
}

// applyWaitingGrant looks for a kept grant that opens req, which was held with no token
// presented, and claims its one use. It returns the allow and the approval that gave it,
// or ok false when nothing fits, and then the hold stands as it was.
//
// now is the context req was held with. The client did not choose to present this grant,
// so it is held to more than a presented token is: the approval's row must cover the
// request as it is now (approval.Circumstances), and the token must then open it through
// the engine as any token does. Every waiting grant is tried: one that does not fit is
// left for the request it does fit, and must not hide the next. Only an allow that an
// approval produced under the policy set that held req counts, so a set swapped in
// between changes nothing here.
func (s *Server) applyWaitingGrant(ctx context.Context, req pdp.DecideRequest, held pdp.DecideResponse, now map[string]any) (pdp.DecideResponse, string, bool, error) {
	if !s.keepsGrants() || req.ToolCall == nil {
		return pdp.DecideResponse{}, "", false, nil
	}
	grants, err := s.store.WaitingGrants(ctx, requestGrantKey(req))
	if err != nil {
		return pdp.DecideResponse{}, "", false, err
	}
	for _, g := range grants {
		approved, err := s.store.GetApproval(ctx, g.ApprovalID)
		if err != nil {
			return pdp.DecideResponse{}, "", false, err
		}
		if !covers(approved, now) {
			continue
		}
		withToken := req
		withToken.ApprovalToken = g.Token
		resp := s.engine.Decide(withToken)
		if resp.Decision != pdp.Allow || !resp.ApprovalTokenRequired || resp.PolicyVersion != held.PolicyVersion {
			continue
		}
		won, err := s.approvals.Redeem(ctx, s.store, g.Token)
		if err != nil {
			return pdp.DecideResponse{}, "", false, err
		}
		if !won {
			continue
		}
		if err := s.store.SettleGrant(ctx, g.ApprovalID, store.GrantRedeemed, "", time.Now().UTC()); err != nil {
			// The use is claimed, so the token opens nothing any more and the purge
			// drops it. Refusing here would spend a person's approval on nothing.
			log.Printf("wardryx: the use of approval %s is claimed and its kept grant could not be settled: %v", g.ApprovalID, err)
		}
		return resp, g.ApprovalID, true, nil
	}
	return pdp.DecideResponse{}, "", false, nil
}

// WatchGrants drops the tokens nobody can use any more, once at start and then once a
// minute until ctx ends. An expired grant is never applied whether or not this has run;
// this keeps the table from holding credentials past their time. It runs whatever
// WARDRYX_GRANT_DELIVERY says: a process restarted with "token" still finds what the
// one before it kept.
func (s *Server) WatchGrants(ctx context.Context) {
	t := time.NewTicker(grantPurgeEvery)
	defer t.Stop()
	failing := false
	for {
		pctx, cancel := context.WithTimeout(ctx, grantPurgeEvery)
		_, err := s.store.PurgeGrants(pctx)
		cancel()
		if err != nil && !failing && ctx.Err() == nil {
			log.Printf("wardryx: the tokens of used and expired grants could not be dropped: %v; retrying every %s", err, grantPurgeEvery)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// grantDTO is what GET /v1/approvals, a grant's answer and a cancellation say about a
// kept grant. The token is not here and has no field to be in.
type grantDTO struct {
	Delivery  string `json:"delivery"`
	State     string `json:"state"`
	ExpiresAt string `json:"expires_at"`
	SettledAt string `json:"settled_at,omitempty"`
	SettledBy string `json:"settled_by,omitempty"`
}

func grantToDTO(g store.GrantStatus) *grantDTO {
	dto := &grantDTO{Delivery: deliveryRetry, State: g.State, ExpiresAt: g.ExpiresAt.UTC().Format(time.RFC3339), SettledBy: g.SettledBy}
	if !g.SettledAt.IsZero() {
		dto.SettledAt = g.SettledAt.UTC().Format(time.RFC3339)
	}
	return dto
}

// keptGrantOf is the status of the grant just kept for id, or nil when none was. The
// approval is granted by now, so a store that fails here costs the answer this field
// and nothing else.
func (s *Server) keptGrantOf(ctx context.Context, id string) *grantDTO {
	g, err := s.store.GetGrant(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			log.Printf("wardryx: reading the kept grant of %s: %v", id, err)
		}
		return nil
	}
	return grantToDTO(g)
}

type cancelGrantResponseDTO struct {
	ApprovalID string    `json:"approval_id"`
	Grant      *grantDTO `json:"grant,omitempty"`
}

// handleCancelGrant takes back a granted approval nobody has used yet (POST
// /v1/approvals/{id}/cancel-grant, admin). It claims the approval's one use, so of a
// cancellation and a repeat of the call at the same moment exactly one wins, and the
// token handed to the admin at the grant opens nothing afterwards either.
//
// It closes no hold: the hold was closed when a person granted it, and stays recorded as
// granted (invariant 52). It gives nothing, so it asks for no approver statement. An
// approval of another org is the 404 of an id that does not exist, as on the decide
// route; one with no waiting grant is 409.
func (s *Server) handleCancelGrant(w http.ResponseWriter, r *http.Request, principal Principal) {
	id := r.PathValue("id")
	existing, err := s.store.GetApproval(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "approval not found")
		return
	case err != nil:
		writeInternalError(w, "reading the approval", err)
		return
	}
	if org, _ := existing.Context["org"].(string); org != principal.Org && !s.allow.acrossOrgs(principal) {
		writeError(w, http.StatusNotFound, "approval not found")
		return
	}
	g, err := s.store.GetGrant(r.Context(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeInternalError(w, "reading the kept grant", err)
		return
	}
	if g.State == store.GrantCancelled && g.SettledAt.IsZero() {
		// The use was claimed by an earlier cancellation whose row could not be written.
		s.recordCancelled(w, r, id, g.SettledBy)
		return
	}
	token, err := s.waitingToken(r.Context(), existing)
	if err != nil {
		writeInternalError(w, "reading the waiting grant", err)
		return
	}
	if token == "" {
		writeError(w, http.StatusConflict, "this approval has no waiting grant")
		return
	}
	won, err := s.approvals.Cancel(r.Context(), s.store, token, approverID(principal))
	if err != nil {
		writeInternalError(w, "cancelling the grant", err)
		return
	}
	if !won {
		writeError(w, http.StatusConflict, "this approval was already used")
		return
	}
	// The token opens nothing from here on, whatever happens to the row.
	slog.Info(logGrantCancelled, "approval_id", id, "agent_id", existing.AgentID, "run_id", existing.RunID, "key_fp", principal.KeyFP)
	s.recordCancelled(w, r, id, approverID(principal))
}

// recordCancelled writes a cancellation into the grant's row and answers it.
func (s *Server) recordCancelled(w http.ResponseWriter, r *http.Request, id, by string) {
	if err := s.store.SettleGrant(r.Context(), id, store.GrantCancelled, by, time.Now().UTC()); err != nil {
		writeInternalError(w, "recording the cancelled grant", err)
		return
	}
	writeJSON(w, http.StatusOK, cancelGrantResponseDTO{ApprovalID: id, Grant: s.keptGrantOf(r.Context(), id)})
}

// waitingToken is the token of the waiting grant of a, or "" when it has none.
func (s *Server) waitingToken(ctx context.Context, a store.Approval) (string, error) {
	key, ok := approval.GrantKeyOf(a)
	if !ok {
		return "", nil
	}
	grants, err := s.store.WaitingGrants(ctx, key)
	if err != nil {
		return "", err
	}
	for _, g := range grants {
		if g.ApprovalID == a.ApprovalID {
			return g.Token, nil
		}
	}
	return "", nil
}

// Package store persists pending and decided approvals, and Wardryx's
// policy-as-code documents. Approvals are the durable half of Wardryx's
// stateless human-in-the-loop design (see internal/approval): a hold
// creates one row here; a later admin decision updates it in place. Nothing
// about a hold parks a connection or blocks a goroutine waiting for a
// human -- the caller polls or is notified out of band, and the eventual
// grant is proven by a signed token (internal/approval), not by this store
// being consulted again on the hot path. Policies are the durable half of
// the policy-as-code admin API (internal/api's admin policy routes):
// internal/pdp's Engine holds the compiled, in-memory policy.Set it decides
// against, and this store is what an admin write persists so the next
// process restart (or, for Postgres, a peer wardryx instance) can rebuild
// that Set rather than losing an API-managed policy on every restart the
// way file-based -policy never had to worry about.
//
// Two implementations satisfy Store: Memory (used when no Postgres DSN is
// configured) and Postgres (pgx/v5, embedded schema.sql, additive
// migrations). Both have identical observable behavior, so callers -- the
// HTTP API, the approvals CLI -- depend only on the interface.
package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/TAIPANBOX/wardryx/internal/policy"
)

// Sentinel errors returned by Store implementations. Wrapped with
// additional context via fmt.Errorf's %w verb, so callers can branch with
// errors.Is.
var (
	// ErrNotFound means no approval (or, for the policy methods below, no
	// policy) exists with the given id.
	ErrNotFound = errors.New("store: approval not found")
	// ErrAlreadyDecided means DecideApproval was called on an approval that
	// already carries a decision. An approval may be decided exactly once.
	ErrAlreadyDecided = errors.New("store: approval already decided")
)

// Approval is one pending or decided human-in-the-loop approval, the Go
// shape of one row of the `approvals` table (schema.sql).
type Approval struct {
	// ApprovalID uniquely identifies this approval. Assigned by
	// internal/approval when the hold is created.
	ApprovalID string
	// AgentID is the agent:// URI the held DecideRequest named.
	AgentID string
	// RunID is the run the held DecideRequest named.
	RunID string
	// RequestedAt is when the hold was created.
	RequestedAt time.Time
	// DecidedAt is the zero time until an admin decides the approval.
	DecidedAt time.Time
	// DecidedBy is who decided it: the principal that authenticated the
	// decision, which internal/api writes as "key:" and the fingerprint of the
	// bearer key, never the text the request carried. Empty until decided.
	// Rows decided before 2026-10-17 hold whatever text the request sent.
	DecidedBy string
	// DecidedByLabel is the display text the request sent beside the
	// decision (the API's decided_by field): what a console calls the person.
	// It is the caller's claim and is never read as who decided. Empty when
	// none was sent, and on rows decided before the field existed.
	DecidedByLabel string
	// Decision is "" while pending, then "grant" or "deny" once decided.
	Decision string
	// Context carries the rest of the held request (tool_names, model,
	// est_cost_usd, attestation_method, on_behalf_of, the org that owns
	// this approval, and the Reason/PolicyVersion the PDP computed) as
	// free-form data, stored as the `context_json` column. internal/api
	// uses Context["org"] to scope GET /v1/approvals per caller, and
	// internal/approval uses Context["tool_names"] to rebind a minted
	// token to the exact tool set that was held.
	Context map[string]any
}

// Pending reports whether the approval has not yet been decided.
func (a Approval) Pending() bool { return a.Decision == "" }

// The two ways a hold is closed that are not a person's decision (CLAUDE.md
// invariant 52). Neither mints a token, and neither is "deny": deny means a
// person said no.
const (
	// DecisionExpired closes a hold that waited longer than WARDRYX_HOLD_TTL.
	// Only ExpireApprovals writes it.
	DecisionExpired = "expired"
	// DecisionWithdrawn closes a hold the held agent withdrew itself, through
	// POST /v1/approvals/{id}/withdraw.
	DecisionWithdrawn = "withdrawn"
)

// HoldExpirer closes the holds nobody decided in time. Both Memory and
// Postgres implement it; a Store that does not keeps every hold until a person
// decides it, as every store did before invariant 52.
type HoldExpirer interface {
	// ExpireApprovals closes every pending approval requested at or before
	// requestedBefore as DecisionExpired, decided by decidedBy at decidedAt, and
	// returns the approvals it closed. A row decided by anybody else first is
	// left alone, and of concurrent calls (on one process or many instances on
	// one database) each row is closed and returned by exactly one, so nothing
	// downstream reports a hold closed twice. The approval's sealed preview is
	// deleted with it, atomically, as DecideApproval does. A closed approval
	// leaves the pending count, so its place under the pending cap is free.
	ExpireApprovals(ctx context.Context, requestedBefore time.Time, decidedBy string, decidedAt time.Time) ([]Approval, error)
}

// PendingOutcome says what CreateApprovalOnce did.
type PendingOutcome int

const (
	// PendingCreated: a new pending approval was written.
	PendingCreated PendingOutcome = iota
	// PendingExisting: the same call is already pending, and that approval was
	// returned.
	PendingExisting
	// PendingQueueFull: the agent is at its limit, and nothing was written.
	PendingQueueFull
	// PendingCallFull: the call already waits in MaxPendingPerCall approvals, and
	// nothing was written.
	PendingCallFull
)

// GrantKeptFor is how long the row of a kept grant outlives its token.
const GrantKeptFor = 24 * time.Hour

// MaxPendingPerCall is how many approvals of one call (one agent, run, org, principal
// chain and call digest) may be pending at once. A call held again in other circumstances
// is a question of its own (approval.PendingKey), and this is what keeps a caller whose
// signals change at every repeat from filling the queue with one call.
const MaxPendingPerCall = 8

// Preview is what a person deciding a held tool call is shown of its arguments,
// sealed to the console's preview key (internal/previewseal; CLAUDE.md
// invariant 51). The store holds ciphertext only.
type Preview struct {
	// ApprovalID is the hold this preview belongs to.
	ApprovalID string
	// Org is the org of that hold, so a read can be scoped without the hold.
	Org string
	// Sealed is the HPKE encapsulated key followed by the ciphertext.
	Sealed []byte
	// Digest is the preview's digest (pvd), the value the hold records.
	Digest string
	// Ruleset is the preview rules it was built under.
	Ruleset string
	// Suite names the HPKE ciphersuite, as previewseal.Recipient.Suite.
	Suite string
	// ExpiresAt is when the preview stops being served.
	ExpiresAt time.Time
}

// PreviewStore keeps sealed previews. Both Memory and Postgres implement it.
// A Store that does not is one that keeps no preview, and a hold made under it
// records the preview as unavailable.
type PreviewStore interface {
	// PutPreview writes p for its approval, and does nothing when that
	// approval already has one: a repeated call is the same call, so its
	// preview is the same.
	PutPreview(ctx context.Context, p Preview) error
	// GetPreview returns the preview of an approval, or ErrNotFound when there
	// is none or it has expired. An expired row is never handed out, purged or
	// not.
	GetPreview(ctx context.Context, approvalID string) (Preview, error)
	// PurgePreviews removes the expired rows and reports how many went.
	PurgePreviews(ctx context.Context) (int64, error)
}

// Grant is a granted approval kept for delivery at the retry of its call
// (CLAUDE.md invariant 59): the signed token itself, for as long as it verifies
// and until it is used. It gives no authority of its own. Whoever reads one
// presents Token to the decision engine like any other token, and the engine checks
// the signature, every binding and the expiry; the one use is Keys.Redeem's.
type Grant struct {
	// ApprovalID is the approval that was granted.
	ApprovalID string
	// Key names the call the grant is for (approval.GrantKey).
	Key string
	// Token is the signed approval token. A live credential: it leaves the store
	// through WaitingGrants only, and never reaches an answer, a log or an event.
	Token string
	// RedemptionKey is approval.RedemptionKey(Token), the slot a use of this token
	// claims in TryRedeem, so the status of a grant can say it was used without
	// reading the token.
	RedemptionKey string
	// ExpiresAt is when the token stops verifying.
	ExpiresAt time.Time
}

// The states of a kept grant.
const (
	// GrantWaiting: not used, not cancelled, not expired.
	GrantWaiting = "waiting"
	// GrantRedeemed: its one use was claimed, at the retry or by its token.
	GrantRedeemed = "redeemed"
	// GrantCancelled: an admin cancelled it before it was used.
	GrantCancelled = "cancelled"
	// GrantExpired: nobody used it in time.
	GrantExpired = "expired"
)

// GrantStatus is what may be told about a kept grant. It has no token on purpose.
type GrantStatus struct {
	ApprovalID string
	// State is one of the Grant* states, read by the store's own clock.
	State     string
	ExpiresAt time.Time
	// SettledAt is when it was redeemed at a retry or cancelled; zero otherwise.
	SettledAt time.Time
	// SettledBy is who cancelled it; empty otherwise.
	SettledBy string
}

// PolicyRecord is one stored policy-as-code document: an operator-assigned
// id (distinct from Policy.Name, which need not be unique or URL-safe),
// the policy body itself, and when it was last written. Reusing
// policy.Policy's existing JSON-tagged struct as the stored value (rather
// than a separate schema) means a PolicyRecord round-trips through
// policy.Compile unchanged -- see internal/api's admin policy routes.
type PolicyRecord struct {
	// ID addresses this policy for Get/Put/Delete, e.g. in
	// PUT /v1/policies/{id}. Assigned by the caller (internal/api), not
	// generated by the store: a policy update is a replace-by-id, not an
	// append.
	ID string
	// Policy is the stored document.
	Policy policy.Policy
	// UpdatedAt is when this id was last written by PutPolicy.
	UpdatedAt time.Time
}

// Store persists approvals and policy-as-code documents. Implementations
// must make DecideApproval atomic: a second decision on an already-decided
// approval must fail with ErrAlreadyDecided rather than silently
// overwriting the first one, since the first decision may already have
// minted a live approval_token.
type Store interface {
	// Ping reports whether the store can be reached right now, as cheaply as
	// the backend allows: a round trip for Postgres, nothing at all for
	// Memory. It is what GET /readyz reads (internal/api), so a launcher can
	// tell a wardryx deciding from memory with its store gone from a healthy
	// one. Honour ctx: a ping that hangs is the outage it exists to report.
	Ping(ctx context.Context) error

	// CreateApproval inserts a new pending approval. ApprovalID must be
	// unique; Decision, DecidedAt, and DecidedBy on a must be zero values.
	CreateApproval(ctx context.Context, a Approval) error

	// CreateApprovalOnce inserts a as a pending approval for one call, keeping the
	// queue bounded for a caller that repeats itself. key names the call
	// (approval.PendingKey). When an approval of the same agent and run with the
	// same key is pending, nothing is written and that approval is returned, with
	// PendingExisting. When the agent already has limit approvals pending in the
	// org a.Context["org"] names, nothing is written and the zero Approval is
	// returned, with PendingQueueFull. Otherwise a is written and returned, with
	// PendingCreated. When a carries a tool call that already waits in
	// MaxPendingPerCall approvals under other keys, nothing is written either and
	// the outcome is PendingCallFull. A repeat of a pending call is told as such even when the
	// agent is at its limit: it adds nothing.
	//
	// An approval that has been decided no longer counts, so the same call held
	// after a person answered is a new approval. Implementations must make the
	// key race-safe: of concurrent calls with one key, exactly one writes.
	CreateApprovalOnce(ctx context.Context, a Approval, key string, limit int) (Approval, PendingOutcome, error)

	// GetApproval returns the approval with the given id, or ErrNotFound.
	GetApproval(ctx context.Context, id string) (Approval, error)

	// ListApprovals returns every approval (pending and decided), ordered
	// by RequestedAt ascending. Callers that need to scope the list (e.g.
	// by org) filter the result themselves using Approval.Context.
	ListApprovals(ctx context.Context) ([]Approval, error)

	// ListPendingApprovals returns the approvals nobody has decided, ordered by
	// RequestedAt ascending. It is what the unanswered-approval sweep reads, so
	// the cost of a tick follows what is waiting and not everything ever decided.
	ListPendingApprovals(ctx context.Context) ([]Approval, error)

	// DecideApproval records decision ("grant" or "deny" for a person,
	// DecisionWithdrawn for the held agent), decidedBy and
	// label against the approval with the given id, and returns the updated
	// approval. It returns ErrNotFound if no such approval exists, or
	// ErrAlreadyDecided if it was already decided. The approval's sealed
	// preview, when it has one, is deleted in the same transaction: once a
	// person has answered, nobody needs to read the arguments again
	// (invariant 51).
	DecideApproval(ctx context.Context, id, decision, decidedBy, label string, decidedAt time.Time) (Approval, error)

	// GrantApproval is DecideApproval with the decision "grant" that also keeps g for
	// delivery at the retry (invariant 59). Both are written or neither is, so no
	// grant is kept for an approval that was not granted and no kept grant is
	// missing after one was. g.ApprovalID is id.
	GrantApproval(ctx context.Context, id, decidedBy, label string, decidedAt time.Time, g Grant) (Approval, error)

	// WaitingGrants returns every grant kept under key whose token is still held and
	// has not expired, the earliest to expire first. It is the only method that
	// returns a token. There is no limit on how many: a caller that tried only the
	// first few could miss the one that fits.
	WaitingGrants(ctx context.Context, key string) ([]Grant, error)

	// SettleGrant records what became of a kept grant, GrantRedeemed or
	// GrantCancelled, and drops its token. Called by whoever claimed the token's one
	// use, so at most once for an approval; a grant already settled is left as it is.
	SettleGrant(ctx context.Context, id, state, by string, at time.Time) error

	// GetGrant returns the status of the grant kept for an approval, or ErrNotFound.
	GetGrant(ctx context.Context, id string) (GrantStatus, error)

	// ListGrants returns the status of the grants kept for the approvals in ids, by
	// approval id. An id with none is left out.
	ListGrants(ctx context.Context, ids []string) ([]GrantStatus, error)

	// PurgeGrants drops the token of every kept grant that expired or was used, and
	// reports how many. The rows stay for GrantKeptFor after the token's expiry, to say
	// what became of an approval, and are then deleted.
	PurgeGrants(ctx context.Context) (int64, error)

	// TryRedeem atomically claims key if (and only if) it has not already
	// been claimed, and reports whether this call was the one that did so:
	// true the first time a given key is presented, false on every
	// subsequent call with that same key. It is the check-and-set primitive
	// WARDRYX_APPROVAL_SINGLE_USE is built on (internal/api, keyed by
	// approval.Keys.Redeem), and implementations must make it race-safe
	// under concurrent callers -- exactly one concurrent caller for a given
	// key may ever observe true.
	TryRedeem(ctx context.Context, key string) (bool, error)

	// TryRedeemAs is TryRedeem for a cancellation: of the two exactly one ever claims a
	// key, and a key claimed here says that by cancelled the approval and no call was
	// opened, so the status of its grant is GrantCancelled from the same write on.
	TryRedeemAs(ctx context.Context, key, by string) (bool, error)

	// Close releases any resources held by the store (e.g. a Postgres
	// connection pool). Memory's Close is a no-op.
	Close() error

	// PutPolicy inserts a new policy, or replaces the existing one, under
	// id. Unlike CreateApproval, this is upsert semantics throughout: the
	// admin policy API's PUT /v1/policies/{id} is a replace-by-id, not a
	// create-only operation, so callers never need a separate "does this id
	// already exist" check before writing.
	PutPolicy(ctx context.Context, id string, p policy.Policy, updatedAt time.Time) error

	// GetPolicy returns the policy stored under id, or ErrNotFound.
	GetPolicy(ctx context.Context, id string) (PolicyRecord, error)

	// ListPolicies returns every stored policy, ordered by id, for
	// rebuilding a policy.Set (e.g. at startup, or after ANY write, via
	// policy.Compile) and for GET /v1/policies.
	ListPolicies(ctx context.Context) ([]PolicyRecord, error)

	// DeletePolicy removes the policy stored under id. Returns ErrNotFound
	// if no such policy exists.
	DeletePolicy(ctx context.Context, id string) error
}

// IsUnavailable reports whether err says the store could not be reached or
// did not answer before the caller's deadline, as opposed to the store
// answering with a failure of its own (a row that is not there, a document
// that does not marshal, a constraint). The API answers 503 for the first
// kind and 500 for the second, and logs the first once per outage rather
// than once per request.
//
// A connection that died during the call reads as an EOF, which is not a net
// error: the driver had a socket and the socket ended. And a database that is
// stopping, starting, full or read-only answers, and what it says is that it is
// not there for this call (serverGone).
//
// A cancelled context is deliberately not an outage: in the API the only
// cancellation a store call can see comes from the client going away, and a
// client that hung up did not find the store down.
func IsUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && serverGone(pgErr.Code)
}

// serverGone reads a Postgres SQLSTATE: class 08 is a connection failure, 53 a
// server out of connections, memory or disk, 57P its shutdown, start or crash, and
// 25006 a read-only server, which is a replica mid-failover. Anything else is the
// store answering with a failure of its own.
func serverGone(code string) bool {
	return strings.HasPrefix(code, "08") || strings.HasPrefix(code, "53") ||
		strings.HasPrefix(code, "57P") || code == "25006"
}

// Package config reads Wardryx's WARDRYX_* environment variables exactly
// once at process startup. Nothing else in this codebase calls os.Getenv on
// this prefix: every other package receives configuration as plain
// function/struct arguments, so a value read here never drifts or gets
// re-read mid-request.
package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds every WARDRYX_* environment variable. Fields are the raw
// string (or, for the approval secret, byte) values; callers apply their
// own defaults where a corresponding CLI flag has one (e.g. -addr defaults
// to ":8090" when both the flag and WARDRYX_ADDR are empty).
type Config struct {
	// Addr is WARDRYX_ADDR: the listen address for `serve`.
	Addr string
	// Keys is WARDRYX_KEYS: the "key:org[:role],..." bearer-key spec. No
	// CLI flag mirrors this one; it is env-only.
	Keys string
	// AllowDevkey is WARDRYX_ALLOW_DEVKEY: an explicit operator opt-in to the
	// insecure devkey -> default/admin fallback when Keys has no valid
	// entries. No CLI flag mirrors this one; it is env-only. Defaults to
	// false, which means an empty or entirely malformed Keys spec yields no
	// keys at all (see api.ParseKeys) and `serve` refuses to start rather
	// than silently authenticating everyone as devkey. This is the fix for
	// the finding that a bare `wardryx serve` was a policy decision point on
	// every interface whose admin password was the word "devkey".
	AllowDevkey bool
	// DB is WARDRYX_DB: a Postgres DSN. Empty selects the in-memory store.
	DB string
	// Policy is WARDRYX_POLICY: a policy file or directory.
	Policy string
	// EventsPath is WARDRYX_EVENTS_PATH: the NDJSON agent-event output
	// path. Empty disables event emission entirely (opt-in, no-op).
	EventsPath string
	// PolicyArchive is WARDRYX_POLICY_ARCHIVE: a directory keeping every
	// policy set this process makes effective, named by its PolicyVersion.
	// Empty disables archiving; what that costs is the ability to replay
	// this deployment's own recorded decisions, because the version those
	// events name will have no rules behind it.
	PolicyArchive string
	// ApprovalSecret is WARDRYX_APPROVAL_SECRET: the HMAC key approval
	// tokens are signed and verified with. No CLI flag mirrors this one;
	// it is env-only, and empty fails closed wherever it is used
	// (internal/approval), never falls back to an unsigned token.
	ApprovalSecret string
	// ApprovalSingleUse is WARDRYX_APPROVAL_SINGLE_USE: when true, a
	// redeemed approval_token allows exactly one /v1/decide call for the
	// approval it was minted for; a second presentation of that same
	// token returns a fresh hold instead of allow (internal/api). No CLI
	// flag mirrors this one; it is env-only. Defaults to TRUE since 1.0
	// (decided 2026-09-13, invariant 5): replay of an approval is the whole
	// attack, and the stack is closed by default everywhere else. Unset,
	// or any value that does not parse as a bool, is true, the closed
	// side; only an explicit false ("false", "0", "f") restores the pre-1.0
	// behaviour of a token staying reusable for its full TTL.
	ApprovalSingleUse bool
	// ApprovalUnanswered is WARDRYX_APPROVAL_UNANSWERED_AFTER: how long a
	// hold may sit undecided before wardryx raises `approval_unanswered`
	// for it. Env-only, a Go duration ("15m", "1h"). Unset uses
	// api.DefaultUnansweredAfter; "0" disables the sweep, which is a real
	// choice for an operator who watches the queue themselves.
	//
	// Unparsable input is a zero duration and therefore OFF, not a default:
	// a typo that silently enabled a background sweep would be worse than
	// one that silently did not, since the sweep writes events.
	ApprovalUnanswered time.Duration
	// OTLPEndpoint is WARDRYX_OTLP_ENDPOINT (or -otlp-endpoint): the
	// OTLP/HTTP endpoint internal/otel.Exporter posts one span to per
	// /v1/decide outcome. Empty disables OTLP export entirely -- see
	// internal/otel and internal/api.Server.exportSpan.
	OTLPEndpoint string
	// RecordFailMode is WARDRYX_RECORD_FAILMODE: what a decision does when its
	// record cannot be written. "closed", the default, refuses an allow or a
	// hold whose record was not written (answering 503 record_unavailable);
	// "open" returns it anyway and makes /readyz answer 503 with the record
	// named as failing until a write succeeds. Only "open" (case and
	// surrounding space aside) selects the open mode; anything else reads as
	// closed, the safe side. Invariant 40.
	RecordFailMode string
	// ApprovalSigner is WARDRYX_APPROVAL_SIGNER: where a grant's approval token
	// is signed. Empty, the default, mints the v2 HMAC token under
	// ApprovalSecret, as before. "keyryx" mints a v3 ES256 token through Keyryx
	// (CLAUDE.md invariant 41) and needs KeyryxURL. Any other value is refused
	// at start by cmd/wardryx, so a typo never falls back to HMAC silently.
	ApprovalSigner string
	// KeyryxURL is WARDRYX_KEYRYX_URL: the Keyryx custody endpoint, an http or
	// https URL, or unix:///path for its socket. Read with ApprovalSigner
	// "keyryx".
	KeyryxURL string
	// KeyryxCredentialFile is WARDRYX_KEYRYX_CREDENTIAL_FILE: a file holding the
	// bearer key wardryx presents to Keyryx over http. A socket needs none.
	KeyryxCredentialFile string
	// AgentTokenIssuer is WARDRYX_AGENT_TOKEN_ISSUER: the exact iss of the agent
	// tokens wardryx verifies. Empty means no agent token is verified.
	AgentTokenIssuer string
	// ApproverJWKSFile is WARDRYX_APPROVER_JWKS: the file holding the JWK set of
	// the console keys whose approval statements wardryx verifies (invariant 43).
	// Unset, no statement is accepted.
	ApproverJWKSFile string
	// AllowKeyApprovals is WARDRYX_ALLOW_KEY_APPROVALS=1: an operator's explicit
	// choice to accept a key-kind approval while a console key set is configured.
	AllowKeyApprovals bool
	// AgentTokenJWKSURL and AgentTokenJWKSFile are WARDRYX_AGENT_TOKEN_JWKS_URL
	// and WARDRYX_AGENT_TOKEN_JWKS_FILE: where the key set comes from.
	AgentTokenJWKSURL  string
	AgentTokenJWKSFile string
	// AgentTokenAudiences is WARDRYX_AGENT_TOKEN_AUDIENCES, a comma list.
	AgentTokenAudiences string
	// AgentTokenRevocationURL is WARDRYX_AGENT_TOKEN_REVOCATION_URL, optional.
	AgentTokenRevocationURL string
	// AgentTokenRevocationIntervalSeconds is WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS:
	// how often the revocation list is polled. Unset is 3; the cmd layer checks the rest.
	AgentTokenRevocationIntervalSeconds string
	// AgentTokenDoorOrigins is WARDRYX_AGENT_TOKEN_DOOR_ORIGINS, a comma list of the
	// scheme://host:port origins whose DPoP proofs are accepted. Required with the issuer.
	AgentTokenDoorOrigins string
	// AgentTokenRequireProof is WARDRYX_AGENT_TOKEN_REQUIRE_PROOF. Unset requires a proof
	// with every agent token; "0" turns that off, with a warning at startup.
	AgentTokenRequireProof string
	// AgentTokenProofMaxAgeSeconds is WARDRYX_AGENT_TOKEN_PROOF_MAX_AGE_SECONDS: how far a
	// proof's iat may sit from now. Unset is 60; the largest allowed is 300.
	AgentTokenProofMaxAgeSeconds string
	// ApprovalV2Until is WARDRYX_APPROVAL_V2_UNTIL: an RFC 3339 instant after
	// which v2 HMAC tokens are refused. Set, v2 verifies before it; unset, v2
	// verifies forever without a signer and not at all with one.
	ApprovalV2Until string
	// SignalEvents is WARDRYX_SIGNAL_EVENTS: the quality plane's event file, read
	// for the slo_burn signal of a decision (invariant 45). Unset, no file is read.
	SignalEvents string
	// SignalEventsMaxAge is WARDRYX_SIGNAL_EVENTS_MAX_AGE: how long after its time
	// an event keeps signalling. Unset is 48h; the cmd layer checks the rest.
	SignalEventsMaxAge string
	// PendingPerAgent is WARDRYX_PENDING_PER_AGENT: how many approvals an agent may
	// have waiting before a hold of the floor adds no row (invariant 48). Unset is
	// api.DefaultPendingPerAgent; api.ParsePendingPerAgent reads the rest, and
	// serve refuses to start on what it refuses.
	PendingPerAgent string
	// PreviewRecipient is WARDRYX_PREVIEW_RECIPIENT: the console's public preview
	// key, "hpke:<kem id>:<base64url>" (invariant 51). Unset, no preview is kept.
	PreviewRecipient string
	// PreviewTTL is WARDRYX_PREVIEW_TTL: how long a sealed preview is kept for a
	// hold nobody answers. Unset is api.DefaultPreviewTTL; api.ParsePreviewTTL
	// reads the rest, and serve refuses to start on what it refuses.
	PreviewTTL string
	// HoldTTL is WARDRYX_HOLD_TTL: how long a hold waits for a person before
	// wardryx closes it as expired (invariant 52). Unset is api.DefaultHoldTTL;
	// api.ParseHoldTTL reads the rest, and serve refuses to start on what it
	// refuses.
	HoldTTL string
	// GrantDelivery is WARDRYX_GRANT_DELIVERY: whether a grant of a tool call is kept
	// and applied at the retry of the call ("retry") or only handed over as a token
	// ("token") (invariant 59). Unset is api.DefaultGrantDelivery;
	// api.ParseGrantDelivery reads the rest, and serve refuses to start on what it
	// refuses.
	GrantDelivery string
}

// FromEnv reads every WARDRYX_* variable once. Call it a single time per
// process (main, or each CLI subcommand's entry point) and thread the
// result through as a value.
func FromEnv() Config {
	return Config{
		Addr:                                os.Getenv("WARDRYX_ADDR"),
		Keys:                                os.Getenv("WARDRYX_KEYS"),
		AllowDevkey:                         parseBool(os.Getenv("WARDRYX_ALLOW_DEVKEY")),
		DB:                                  os.Getenv("WARDRYX_DB"),
		Policy:                              os.Getenv("WARDRYX_POLICY"),
		EventsPath:                          os.Getenv("WARDRYX_EVENTS_PATH"),
		PolicyArchive:                       os.Getenv("WARDRYX_POLICY_ARCHIVE"),
		ApprovalSecret:                      os.Getenv("WARDRYX_APPROVAL_SECRET"),
		ApprovalSingleUse:                   parseBoolClosed(os.Getenv("WARDRYX_APPROVAL_SINGLE_USE")),
		ApprovalUnanswered:                  parseDuration(os.Getenv("WARDRYX_APPROVAL_UNANSWERED_AFTER")),
		OTLPEndpoint:                        os.Getenv("WARDRYX_OTLP_ENDPOINT"),
		RecordFailMode:                      recordFailMode(os.Getenv("WARDRYX_RECORD_FAILMODE")),
		ApprovalSigner:                      os.Getenv("WARDRYX_APPROVAL_SIGNER"),
		KeyryxURL:                           os.Getenv("WARDRYX_KEYRYX_URL"),
		KeyryxCredentialFile:                os.Getenv("WARDRYX_KEYRYX_CREDENTIAL_FILE"),
		AgentTokenIssuer:                    os.Getenv("WARDRYX_AGENT_TOKEN_ISSUER"),
		ApproverJWKSFile:                    os.Getenv("WARDRYX_APPROVER_JWKS"),
		AllowKeyApprovals:                   os.Getenv("WARDRYX_ALLOW_KEY_APPROVALS") == "1",
		AgentTokenJWKSURL:                   os.Getenv("WARDRYX_AGENT_TOKEN_JWKS_URL"),
		AgentTokenJWKSFile:                  os.Getenv("WARDRYX_AGENT_TOKEN_JWKS_FILE"),
		AgentTokenAudiences:                 os.Getenv("WARDRYX_AGENT_TOKEN_AUDIENCES"),
		AgentTokenRevocationURL:             os.Getenv("WARDRYX_AGENT_TOKEN_REVOCATION_URL"),
		AgentTokenDoorOrigins:               os.Getenv("WARDRYX_AGENT_TOKEN_DOOR_ORIGINS"),
		AgentTokenRevocationIntervalSeconds: os.Getenv("WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS"),
		AgentTokenRequireProof:              os.Getenv("WARDRYX_AGENT_TOKEN_REQUIRE_PROOF"),
		AgentTokenProofMaxAgeSeconds:        os.Getenv("WARDRYX_AGENT_TOKEN_PROOF_MAX_AGE_SECONDS"),
		ApprovalV2Until:                     os.Getenv("WARDRYX_APPROVAL_V2_UNTIL"),
		SignalEvents:                        os.Getenv("WARDRYX_SIGNAL_EVENTS"),
		SignalEventsMaxAge:                  os.Getenv("WARDRYX_SIGNAL_EVENTS_MAX_AGE"),
		PendingPerAgent:                     os.Getenv("WARDRYX_PENDING_PER_AGENT"),
		PreviewRecipient:                    os.Getenv("WARDRYX_PREVIEW_RECIPIENT"),
		PreviewTTL:                          os.Getenv("WARDRYX_PREVIEW_TTL"),
		HoldTTL:                             os.Getenv("WARDRYX_HOLD_TTL"),
		GrantDelivery:                       os.Getenv("WARDRYX_GRANT_DELIVERY"),
	}
}

// recordFailMode reads WARDRYX_RECORD_FAILMODE. Only the word open selects the
// open mode; unset, empty or anything else is closed.
func recordFailMode(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), "open") {
		return "open"
	}
	return "closed"
}

// parseDuration reports a Go duration, or zero when the variable is unset or
// unparsable. The caller distinguishes "unset" from "0" by checking the raw
// environment, since both arrive here as the zero value.
func parseDuration(s string) time.Duration {
	d, _ := time.ParseDuration(s)
	return d
}

// parseBool reports whether s parses as a true-ish value (strconv.ParseBool:
// "1", "t", "T", "TRUE", "true", "True", and so on). Unset, empty, or
// unparsable input is treated as false rather than an error, matching every
// other field in this package: FromEnv never fails on a missing or
// malformed environment variable, it just falls back to the zero value.
func parseBool(s string) bool {
	b, _ := strconv.ParseBool(s)
	return b
}

// parseBoolClosed reads a switch whose safe side is ON: unset and unparsable
// both read as true, and only a value strconv.ParseBool accepts as false turns
// it off. The mirror of parseBool, for the one variable (invariant 5) whose
// default flipped to the closed side at 1.0.
func parseBoolClosed(s string) bool {
	b, err := strconv.ParseBool(s)
	if err != nil {
		return true
	}
	return b
}

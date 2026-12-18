package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/wardryx/internal/agenttoken"
	"github.com/TAIPANBOX/wardryx/internal/config"
)

// keySetPollEvery is how often the agent-token key set is polled. Keys rotate
// on a scale of hours, so thirty seconds is plenty.
const keySetPollEvery = 30 * time.Second

// defaultRevocationPollEvery is how often the revocation list is polled when
// WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS is unset. It is the longest a
// revocation waits to be seen here, plus the fetch itself.
const defaultRevocationPollEvery = 3 * time.Second

// maxRevocationPollEvery is the slowest poll the setting allows: half the list's
// max age, so at least two polls land inside it. A list older than
// delegation.DefaultRevocationMaxAge fails closed (every token is refused), and
// with a poll slower than half of it one lost poll would do that.
const maxRevocationPollEvery = delegation.DefaultRevocationMaxAge / 2

// revocationPollEvery reads WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS: unset
// is the default, otherwise a whole number of seconds from 1 up to the cap. The
// number is compared before it becomes a duration, so a huge one cannot overflow
// into a small or negative interval.
func revocationPollEvery(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultRevocationPollEvery, nil
	}
	limit := int64(maxRevocationPollEvery / time.Second)
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 || n > limit {
		return 0, fmt.Errorf("WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS must be a whole number from 1 to %d, not %q", limit, raw)
	}
	return time.Duration(n) * time.Second, nil
}

// proofPurgeEvery is how often the shared proof record is purged. A row lives ten
// minutes or more, so a minute leaves the table within a tenth of its size.
const proofPurgeEvery = time.Minute

// buildAgentTokens turns WARDRYX_AGENT_TOKEN_* into a verifier, and the warnings
// the operator must read at startup. With no issuer and no other setting,
// verification is off and nothing is returned. A partial configuration is
// refused: a verifier missing a setting would verify less than the operator asked
// for, or nothing. The key set is loaded here, so a process whose key set cannot
// be read does not start. record is the shared proof record, nil with no database.
func buildAgentTokens(cfg config.Config, record agenttoken.ProofRecord) (*agenttoken.Verifier, func(context.Context, func(error)), []string, error) {
	others := cfg.AgentTokenJWKSURL != "" || cfg.AgentTokenJWKSFile != "" ||
		cfg.AgentTokenAudiences != "" || cfg.AgentTokenRevocationURL != "" ||
		cfg.AgentTokenDoorOrigins != "" || cfg.AgentTokenRequireProof != "" ||
		cfg.AgentTokenProofMaxAgeSeconds != "" || cfg.AgentTokenRevocationIntervalSeconds != ""
	if strings.TrimSpace(cfg.AgentTokenIssuer) == "" {
		if others {
			return nil, nil, nil, errors.New("WARDRYX_AGENT_TOKEN_* names a setting but WARDRYX_AGENT_TOKEN_ISSUER is not set: set the issuer or unset the rest")
		}
		return nil, nil, nil, nil
	}

	// Proofs are required unless WARDRYX_AGENT_TOKEN_REQUIRE_PROOF=0, which is
	// said at startup, because a token alone is then usable by whoever holds it.
	var warnings []string
	proofOptional := false
	switch strings.TrimSpace(cfg.AgentTokenRequireProof) {
	case "", "1":
	case "0":
		proofOptional = true
		warnings = append(warnings, "WARDRYX_AGENT_TOKEN_REQUIRE_PROOF=0: agent tokens are accepted with no DPoP proof, so a token alone is usable by whoever holds it, through any door, for its five-minute life")
	default:
		return nil, nil, nil, fmt.Errorf("WARDRYX_AGENT_TOKEN_REQUIRE_PROOF must be 0 or 1, not %q", cfg.AgentTokenRequireProof)
	}
	var maxAge time.Duration
	if raw := strings.TrimSpace(cfg.AgentTokenProofMaxAgeSeconds); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 300 {
			return nil, nil, nil, fmt.Errorf("WARDRYX_AGENT_TOKEN_PROOF_MAX_AGE_SECONDS must be a whole number from 1 to 300, not %q", raw)
		}
		maxAge = time.Duration(n) * time.Second
	}

	pollRevocations, err := revocationPollEvery(cfg.AgentTokenRevocationIntervalSeconds)
	if err != nil {
		return nil, nil, nil, err
	}
	if strings.TrimSpace(cfg.AgentTokenRevocationIntervalSeconds) != "" && strings.TrimSpace(cfg.AgentTokenRevocationURL) == "" {
		return nil, nil, nil, errors.New("WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS is set but WARDRYX_AGENT_TOKEN_REVOCATION_URL is not: there is no list to poll")
	}

	v, err := agenttoken.New(agenttoken.Config{
		Issuer:        cfg.AgentTokenIssuer,
		Audiences:     strings.Split(cfg.AgentTokenAudiences, ","),
		JWKSURL:       cfg.AgentTokenJWKSURL,
		JWKSFile:      cfg.AgentTokenJWKSFile,
		RevocationURL: cfg.AgentTokenRevocationURL,
		DoorOrigins:   strings.Split(cfg.AgentTokenDoorOrigins, ","),
		ProofOptional: proofOptional,
		ProofMaxAge:   maxAge,
		ProofRecord:   record,
	}, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := v.Load(context.Background()); err != nil {
		return nil, nil, nil, err
	}
	run := func(ctx context.Context, report func(error)) {
		go v.RunProofPurge(ctx, proofPurgeEvery, func(err error) {
			fmt.Fprintf(os.Stderr, "wardryx: the shared DPoP proof record was not purged, so its old rows wait for the next purge: %v\n", err)
		})
		go v.RunRevocations(ctx, pollRevocations, report)
		v.RunKeys(ctx, keySetPollEvery, report)
	}
	return v, run, warnings, nil
}

// proofRecordWarning says at start what a record of accepted proofs held in this
// process costs (invariant 44): with no -db/WARDRYX_DB a restart forgets it and
// another instance never had it. Nothing to say with a database, or with no
// tokens to verify.
func proofRecordWarning(issuer, dbDSN string) string {
	if strings.TrimSpace(issuer) == "" || dbDSN != "" {
		return ""
	}
	return "the record of accepted DPoP proofs is in this process, because no -db/WARDRYX_DB is set: a restart forgets it, and each other instance accepts a proof once more, within its window (at most 300 seconds). Set WARDRYX_DB to share it across instances and restarts"
}

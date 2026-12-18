package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/wardryx/internal/config"
)

// writeKeyFile writes a valid key set, so a test that fails on a setting fails
// on that setting and not on an unreadable file.
func writeKeyFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(delegation.Set{Keys: []delegation.JWK{delegation.FromPublic(&key.PublicKey, "k1")}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A verifier that is half configured would verify less than the operator asked
// for, or nothing, so the process refuses to start rather than run with a setting
// missing.
func TestAPartialAgentTokenConfigurationRefusesToStart(t *testing.T) {
	partial := config.Config{
		AgentTokenAudiences: "https://wardryx.example",
		AgentTokenJWKSFile:  filepath.Join(t.TempDir(), "jwks.json"),
	}
	if v, _, _, err := buildAgentTokens(partial, nil); err == nil || v != nil {
		t.Fatalf("audiences and a key file without an issuer: err %v, verifier %v; want a refusal naming WARDRYX_AGENT_TOKEN_ISSUER", err, v)
	}
	// Nothing configured is not a partial configuration: no verifier, no error.
	if v, _, _, err := buildAgentTokens(config.Config{}, nil); err != nil || v != nil {
		t.Fatalf("nothing configured: err %v, verifier %v; want neither", err, v)
	}
}

// With an issuer, the door origins are required: a proof is checked against them.
func TestAnIssuerWithoutDoorOriginsRefusesToStart(t *testing.T) {
	cfg := config.Config{
		AgentTokenIssuer:    "https://vouchryx.example",
		AgentTokenAudiences: "https://wardryx.example",
		AgentTokenJWKSFile:  writeKeyFile(t),
	}
	if _, _, _, err := buildAgentTokens(cfg, nil); err == nil || !strings.Contains(err.Error(), "WARDRYX_AGENT_TOKEN_DOOR_ORIGINS") {
		t.Fatalf("an issuer with no door origins: err %v, want a refusal naming WARDRYX_AGENT_TOKEN_DOOR_ORIGINS", err)
	}
}

// Turning the proof requirement off is allowed, and says so at startup.
func TestTurningOffTheProofRequirementWarnsAtStartup(t *testing.T) {
	cfg := config.Config{
		AgentTokenIssuer:       "https://vouchryx.example",
		AgentTokenAudiences:    "https://wardryx.example",
		AgentTokenJWKSFile:     writeKeyFile(t),
		AgentTokenDoorOrigins:  "https://pep.example",
		AgentTokenRequireProof: "0",
	}
	v, _, warnings, err := buildAgentTokens(cfg, nil)
	if err != nil || v == nil {
		t.Fatalf("a configuration with the proof requirement off: err %v, verifier %v; want a verifier", err, v)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "REQUIRE_PROOF") {
		t.Fatalf("warnings %q, want one naming WARDRYX_AGENT_TOKEN_REQUIRE_PROOF", warnings)
	}
}

// The proof window is a number of seconds from 1 to 300; anything else refuses
// the start, rather than silently taking the default.
func TestAProofWindowOutsideOneToThreeHundredSecondsRefusesToStart(t *testing.T) {
	for _, raw := range []string{"0", "-5", "301", "soon"} {
		cfg := config.Config{
			AgentTokenIssuer:             "https://vouchryx.example",
			AgentTokenAudiences:          "https://wardryx.example",
			AgentTokenJWKSFile:           writeKeyFile(t),
			AgentTokenDoorOrigins:        "https://pep.example",
			AgentTokenProofMaxAgeSeconds: raw,
		}
		if _, _, _, err := buildAgentTokens(cfg, nil); err == nil {
			t.Errorf("WARDRYX_AGENT_TOKEN_PROOF_MAX_AGE_SECONDS=%q was accepted, want a refusal", raw)
		}
	}
}

// With no database the record of accepted proofs lives in this process, and the
// start says what that costs. With a database, or with no tokens to verify,
// there is nothing to say.
func TestThePerProcessProofRecordIsWarnedAtStartup(t *testing.T) {
	warn := proofRecordWarning("https://vouchryx.example", "")
	for _, want := range []string{"WARDRYX_DB", "restart", "instance"} {
		if !strings.Contains(warn, want) {
			t.Fatalf("the warning %q does not name %q", warn, want)
		}
	}
	if got := proofRecordWarning("https://vouchryx.example", "postgres://db/wardryx"); got != "" {
		t.Fatalf("a warning with a database configured: %q", got)
	}
	if got := proofRecordWarning("", ""); got != "" {
		t.Fatalf("a warning with no token verification configured: %q", got)
	}
}

// proofRecordStub counts purges; a purge is how a record given to
// buildAgentTokens shows it reached the verifier.
type proofRecordStub struct{ purged chan struct{} }

func (proofRecordStub) TryRecordProof(context.Context, string, time.Time) (bool, error) {
	return true, nil
}

func (s proofRecordStub) PurgeProofs(context.Context, time.Duration) (int64, error) {
	select {
	case s.purged <- struct{}{}:
	default:
	}
	return 0, nil
}

// What serve hands buildAgentTokens is what the verifier uses, and the run
// function it returns keeps the table purged.
func TestTheRecordGivenToBuildAgentTokensReachesTheVerifierAndIsPurged(t *testing.T) {
	cfg := config.Config{
		AgentTokenIssuer:      "https://vouchryx.example",
		AgentTokenAudiences:   "https://wardryx.example",
		AgentTokenJWKSFile:    writeKeyFile(t),
		AgentTokenDoorOrigins: "https://pep.example",
	}
	record := proofRecordStub{purged: make(chan struct{}, 1)}
	_, run, _, err := buildAgentTokens(cfg, record)
	if err != nil {
		t.Fatalf("buildAgentTokens: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go run(ctx, nil)
	select {
	case <-record.purged:
	case <-time.After(5 * time.Second):
		t.Fatal("the record was never purged: it did not reach the verifier, or the purge loop was not started")
	}
}

// The revocation list is polled every three seconds unless the operator says
// otherwise, and the setting takes a whole number of seconds from 1 to 30.
func TestTheRevocationListIsPolledEveryThreeSecondsByDefault(t *testing.T) {
	for _, raw := range []string{"", "  "} {
		got, err := revocationPollEvery(raw)
		if err != nil || got != 3*time.Second {
			t.Errorf("revocationPollEvery(%q) = %v, %v; want 3s", raw, got, err)
		}
	}
}

func TestTheRevocationIntervalTakesWholeSecondsFromOneToThirty(t *testing.T) {
	for raw, want := range map[string]time.Duration{"1": time.Second, "7": 7 * time.Second, " 30 ": 30 * time.Second} {
		got, err := revocationPollEvery(raw)
		if err != nil || got != want {
			t.Errorf("revocationPollEvery(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
}

func TestARevocationIntervalOutsideOneToThirtyRefusesTheStart(t *testing.T) {
	// Each value is compared as a number before it becomes a duration, so one
	// that would overflow when multiplied is refused like any other.
	for _, raw := range []string{"0", "-1", "31", "1.5", "3s", "soon", "9223372036854775807", "99999999999999999999"} {
		if got, err := revocationPollEvery(raw); err == nil {
			t.Errorf("revocationPollEvery(%q) = %v, want a refusal", raw, got)
		}
		cfg := config.Config{
			AgentTokenIssuer:                    "https://vouchryx.example",
			AgentTokenAudiences:                 "https://wardryx.example",
			AgentTokenJWKSFile:                  writeKeyFile(t),
			AgentTokenDoorOrigins:               "https://pep.example",
			AgentTokenRevocationURL:             "https://vouchryx.example/revoked",
			AgentTokenRevocationIntervalSeconds: raw,
		}
		if _, _, _, err := buildAgentTokens(cfg, nil); err == nil {
			t.Errorf("WARDRYX_AGENT_TOKEN_REVOCATION_INTERVAL_SECONDS=%q was accepted at start, want a refusal", raw)
		}
	}
}

// A poll interval with no list to poll is a setting that does nothing, and a
// setting that does nothing is how an operator believes a control is on.
func TestARevocationIntervalWithNoRevocationURLRefusesTheStart(t *testing.T) {
	cfg := config.Config{
		AgentTokenIssuer:                    "https://vouchryx.example",
		AgentTokenAudiences:                 "https://wardryx.example",
		AgentTokenJWKSFile:                  writeKeyFile(t),
		AgentTokenDoorOrigins:               "https://pep.example",
		AgentTokenRevocationIntervalSeconds: "3",
	}
	if _, _, _, err := buildAgentTokens(cfg, nil); err == nil {
		t.Fatal("an interval with no revocation URL was accepted")
	}
}

func TestARevocationIntervalWithNoIssuerRefusesTheStart(t *testing.T) {
	cfg := config.Config{AgentTokenRevocationIntervalSeconds: "3"}
	if _, _, _, err := buildAgentTokens(cfg, nil); err == nil {
		t.Fatal("an interval with no issuer was accepted, though every other WARDRYX_AGENT_TOKEN_* name is refused without one")
	}
}

// How the interval relates to the list's age limit: a list older than
// delegation.DefaultRevocationMaxAge fails closed, so the slowest allowed poll
// must still land at least twice inside that age, or one lost poll would make
// every token refuse. The default sits far inside it.
func TestTheSlowestRevocationPollStillLandsTwiceInsideTheListsMaxAge(t *testing.T) {
	slowest, err := revocationPollEvery("30")
	if err != nil {
		t.Fatal(err)
	}
	if 2*slowest > delegation.DefaultRevocationMaxAge {
		t.Fatalf("a poll every %v lands once inside the list's %v max age, want at least twice", slowest, delegation.DefaultRevocationMaxAge)
	}
	if _, err := revocationPollEvery("31"); err == nil {
		t.Fatal("the cap moved above what keeps two polls inside the max age")
	}
}

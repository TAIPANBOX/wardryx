// Command wardryx is the policy and action-authorization plane (a Policy
// Decision Point) for the TAIPANBOX agent-governance stack.
//
// Wardryx is a defensive, self-protection component: it decides whether an
// operator's own agent may take an action, and blocks or holds it. It never
// performs an action itself and never attacks or acts against anyone else.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/wardryx/internal/agenttoken"
	"github.com/TAIPANBOX/wardryx/internal/api"
	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/archive"
	"github.com/TAIPANBOX/wardryx/internal/config"
	wotel "github.com/TAIPANBOX/wardryx/internal/otel"
	"github.com/TAIPANBOX/wardryx/internal/passports"
	"github.com/TAIPANBOX/wardryx/internal/pdp"
	"github.com/TAIPANBOX/wardryx/internal/policy"
	"github.com/TAIPANBOX/wardryx/internal/replay"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

// version is overridden at build time via -ldflags.
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wardryx:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return fmt.Errorf("no command given")
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "check":
		return runCheck(args[1:])
	case "approvals":
		return runApprovals(args[1:])
	case "replay":
		return runReplay(args[1:])
	case "preview-key":
		return runPreviewKey(args[1:])
	case "version":
		fmt.Println("wardryx", version)
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: wardryx <command> [flags]

commands:
  serve      run the HTTP policy decision API
  check      offline dry-run: evaluate a directory of agent passports against a policy
  approvals  list pending/decided approvals from Postgres (-db)
  replay     put recorded decisions back to the PDP: what a candidate policy
             would have done to a history that already happened
  preview-key  generate the console's preview key: the private key to -out,
             the recipient for WARDRYX_PREVIEW_RECIPIENT printed
  version    print version

Every serve flag (-addr, -policy, -db, -events, -otlp-endpoint) falls back
to its WARDRYX_* environment variable when the flag itself is unset;
WARDRYX_KEYS, WARDRYX_APPROVAL_SECRET, and WARDRYX_APPROVAL_SINGLE_USE are
environment-only (no flag).`)
}

// --- replay ---

func runReplay(args []string) error {
	cfg := config.FromEnv()
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	eventsPath := fs.String("events", cfg.EventsPath, "NDJSON agent-event file to replay (WARDRYX_EVENTS_PATH)")
	archiveDir := fs.String("archive", cfg.PolicyArchive, "policy archive directory (WARDRYX_POLICY_ARCHIVE)")
	candidatePath := fs.String("policy", "", "candidate policy file or directory to test; empty asks only whether the history can be replayed at all")
	format := fs.String("format", "human", "output format: human|json")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: wardryx replay [flags]

Replays every decision in an events file against the policy version it names,
then against a candidate set, and reports which decisions would change.

It reproduces the recorded answer FIRST on every row and offers a
counterfactual only for the rows that reproduced; the rest are counted and
named. It replays one decision, not the agent: if a candidate turns a refusal
into an allowance, what the agent would have done next is a world nothing
recorded.

A candidate with when_no_grant is reported per agent and tool: what would wait
for a person, how often, and when it last happened. Ask it before enabling a
floor. -format json prints the same run for a program, and its unexamined count
says how much of the history could not be asked.

flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format != "human" && *format != "json" {
		return fmt.Errorf("unknown format %q", *format)
	}
	if *eventsPath == "" {
		fs.Usage()
		return fmt.Errorf("replay needs an events file: -events or WARDRYX_EVENTS_PATH")
	}
	if *archiveDir == "" {
		return fmt.Errorf("replay needs the policy archive: -archive or WARDRYX_POLICY_ARCHIVE. " +
			"Without it the rules each decision names cannot be produced, and every row would report as not-archived")
	}

	events, err := event.ReadFile(*eventsPath)
	if err != nil {
		return fmt.Errorf("read events: %w", err)
	}
	arch, err := archive.New(*archiveDir)
	if err != nil {
		return fmt.Errorf("open policy archive: %w", err)
	}

	var candidate *policy.Set
	candidateName := ""
	if *candidatePath != "" {
		candidate, err = policy.Load(*candidatePath)
		if err != nil {
			return fmt.Errorf("load candidate policy: %w", err)
		}
		candidateName = *candidatePath
	}

	report := replay.Run(events, arch, candidate)
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(replay.AsJSON(report, *eventsPath, candidateName)); err != nil {
			return err
		}
	} else {
		fmt.Print(replay.Format(report, *eventsPath, candidateName))
	}

	// A divergence means the record and this build disagree about the past,
	// which is a finding and not a report. Everything else, including
	// decisions that could not be replayed, is reported in the text and does
	// not fail the command: an operator asking what a policy would change is
	// not asking this process to pass or fail.
	if report.Diverged > 0 {
		return fmt.Errorf("%d decision(s) do not reproduce against the version they name", report.Diverged)
	}
	return nil
}

// --- serve ---

func runServe(args []string) error {
	cfg := config.FromEnv()
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", orDefault(cfg.Addr, ":8090"), "address to listen on (WARDRYX_ADDR)")
	policyPath := fs.String("policy", cfg.Policy, "policy file or directory, YAML or JSON (WARDRYX_POLICY); empty allows every request")
	dbDSN := fs.String("db", cfg.DB, "Postgres DSN (WARDRYX_DB); empty uses an in-memory approval store")
	eventsPath := fs.String("events", cfg.EventsPath, "NDJSON path for agent-event output (WARDRYX_EVENTS_PATH); empty disables events")
	otlpEndpoint := fs.String("otlp-endpoint", cfg.OTLPEndpoint, "OTLP/HTTP endpoint for decision spans (WARDRYX_OTLP_ENDPOINT); empty disables OTLP export")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: wardryx serve [flags]\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	policies, err := policy.Load(*policyPath)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	if *policyPath == "" {
		fmt.Fprintln(os.Stderr, "wardryx: no -policy given; running with zero policies, every request will be allowed")
	} else {
		fmt.Fprintf(os.Stderr, "wardryx: loaded %d policy(ies) from %s, version %s\n", policies.Len(), *policyPath, policies.Version())
	}
	if cfg.ApprovalSecret == "" && strings.TrimSpace(cfg.ApprovalSigner) == "" && policies.RequiresHumanApproval() {
		fmt.Fprintln(os.Stderr, "wardryx: WARDRYX_APPROVAL_SECRET is empty but a policy requires human approval; hold decisions cannot be granted until it is set")
	}
	pendingPerAgent, err := api.ParsePendingPerAgent(cfg.PendingPerAgent)
	if err != nil {
		return err
	}
	previewRecipient, previewTTL, err := buildPreview(cfg)
	if err != nil {
		return err
	}
	holdTTL, err := api.ParseHoldTTL(cfg.HoldTTL)
	if err != nil {
		return err
	}
	grantDelivery, err := api.ParseGrantDelivery(cfg.GrantDelivery)
	if err != nil {
		return err
	}

	var st store.Store
	// Set only with a database: an interface holding a nil *Postgres is not nil.
	var proofRecord agenttoken.ProofRecord
	if *dbDSN != "" {
		pg, err := store.OpenPostgres(context.Background(), *dbDSN)
		if err != nil {
			return fmt.Errorf("open postgres: %w", err)
		}
		defer pg.Close()
		st = pg
		proofRecord = pg
	} else {
		fmt.Fprintln(os.Stderr, "wardryx: no -db given; using an in-memory approval store (state is lost on restart)")
		st = store.NewMemory()
	}
	if warn := singleUseInMemoryWarning(cfg.ApprovalSingleUse, *dbDSN); warn != "" {
		fmt.Fprintln(os.Stderr, warn)
	}

	var events *event.ChainedWriter
	if *eventsPath != "" {
		ew, err := event.NewChainedWriter(*eventsPath)
		if err != nil {
			return fmt.Errorf("open events writer: %w", err)
		}
		defer ew.Close()
		events = ew
		if resumed := ew.ResumedFrom(); resumed != "" {
			fmt.Fprintf(os.Stderr, "wardryx: resumed the event chain in %s from %s\n", *eventsPath, chainPreview(resumed))
		} else {
			fmt.Fprintf(os.Stderr, "wardryx: starting a fresh event chain in %s\n", *eventsPath)
		}
	}

	var otelExporter *wotel.Exporter
	if *otlpEndpoint != "" {
		otelExporter = wotel.New(*otlpEndpoint)
		fmt.Fprintf(os.Stderr, "wardryx: exporting OTLP decision spans to %s\n", *otlpEndpoint)
	}

	keys, keyWarnings := api.ParseKeys(cfg.Keys, cfg.AllowDevkey)
	for _, warn := range keyWarnings {
		fmt.Fprintln(os.Stderr, warn)
	}
	// Which keys speak for no agent, and whether admins are confined to their
	// org, said at start rather than left for a 403 to reveal.
	for _, line := range api.KeyPosture(keys) {
		fmt.Fprintln(os.Stderr, line)
	}
	// W1: a built-in admin key on every interface. Refusing here, before a
	// store, an events writer, or an OTLP exporter is ever opened, would be
	// cleaner, but those are already open by this point and their defers
	// close them correctly on this early return, so the ordering cost is
	// only that a misconfigured process touches a database it will not use.
	refuseMsg, postureWarnings := startupKeyPosture(cfg.Keys, cfg.AllowDevkey, *addr)
	if refuseMsg != "" {
		return fmt.Errorf("refusing to start: %s", refuseMsg)
	}
	for _, w := range postureWarnings {
		fmt.Fprintln(os.Stderr, "wardryx: "+w)
	}
	approvalKeys, keyryxRefresh, err := buildApprovalKeys(cfg)
	if err != nil {
		return fmt.Errorf("approval tokens: %w", err)
	}
	approvers, err := buildApprovers(cfg)
	if err != nil {
		return fmt.Errorf("approver statements: %w", err)
	}
	engine := pdp.New(policies, []byte(cfg.ApprovalSecret))
	basePolicies := policies.Policies()
	srv := api.New(engine, st, events, otelExporter, keys, []byte(cfg.ApprovalSecret), cfg.ApprovalSingleUse, basePolicies).WithApprovalKeys(approvalKeys)
	if approvers != nil {
		srv.WithApprovers(approvers).WithAllowKeyApprovals(cfg.AllowKeyApprovals)
		fmt.Fprintf(os.Stderr, "wardryx: approval statements are verified against the console keys in %s\n", cfg.ApproverJWKSFile)
	}
	if previewRecipient != nil {
		srv.WithPreview(previewRecipient, previewTTL)
		fmt.Fprintf(os.Stderr, "wardryx: held calls keep a preview of their arguments sealed to the console key (%s), for at most %s\n", previewRecipient.Suite(), previewTTL)
	}
	for _, w := range approverStartWarnings(cfg) {
		fmt.Fprintln(os.Stderr, "wardryx: WARNING: "+w)
	}
	// An agent's own token is verified here when WARDRYX_AGENT_TOKEN_ISSUER is set
	// (invariant 13). Its key set is loaded before the server answers anything.
	agentTokens, agentTokenRun, agentTokenWarnings, err := buildAgentTokens(cfg, proofRecord)
	if err != nil {
		return fmt.Errorf("agent tokens: %w", err)
	}
	for _, w := range agentTokenWarnings {
		fmt.Fprintln(os.Stderr, "wardryx: WARNING: "+w)
	}
	if warn := proofRecordWarning(cfg.AgentTokenIssuer, *dbDSN); warn != "" {
		fmt.Fprintln(os.Stderr, "wardryx: WARNING: "+warn)
	}
	if agentTokens != nil {
		srv.WithAgentTokens(agentTokens)
		fmt.Fprintf(os.Stderr, "wardryx: agent tokens are verified: issuer %s, audiences %s\n", cfg.AgentTokenIssuer, cfg.AgentTokenAudiences)
		actx, acancel := context.WithCancel(context.Background())
		defer acancel()
		go agentTokenRun(actx, func(err error) {
			fmt.Fprintf(os.Stderr, "wardryx: agent-token sources not refreshed, keeping what they held: %v\n", err)
		})
	}
	// The quality plane's event file is read for the slo_burn signal when
	// WARDRYX_SIGNAL_EVENTS is set (invariant 45).
	sloReader, err := buildSLOBurn(cfg)
	if err != nil {
		return fmt.Errorf("signal events: %w", err)
	}
	if sloReader != nil {
		srv.WithSLOBurn(sloReader)
		fmt.Fprintf(os.Stderr, "wardryx: the slo_burn signal is read from %s (%s); an event signals for %s after its time\n",
			sloReader.Path(), sloReader.State(), sloReader.MaxAge())
		sloCtx, sloCancel := context.WithCancel(context.Background())
		defer sloCancel()
		go sloReader.Run(sloCtx)
	}
	if keyryxRefresh != nil {
		kctx, kcancel := context.WithCancel(context.Background())
		defer kcancel()
		go keyryxRefresh(kctx, func(err error) {
			fmt.Fprintf(os.Stderr, "wardryx: approval key set from Keyryx not refreshed, keeping the set it has: %v\n", err)
		})
	}
	srv.SetPendingPerAgent(pendingPerAgent)
	srv.SetHoldTTL(holdTTL)
	srv.SetGrantDelivery(grantDelivery)
	srv.SetRecordFailOpen(cfg.RecordFailMode == "open")
	if warn := recordFailModeWarning(cfg.RecordFailMode); warn != "" {
		fmt.Fprintln(os.Stderr, warn)
	}

	// Attached before anything is restored or served, because it keeps the
	// set already in force as a side effect: the file-loaded base decides
	// from the first request, and an archive that recorded only later swaps
	// would leave those decisions unexaminable.
	policyArchive, err := archive.New(cfg.PolicyArchive)
	if err != nil {
		return fmt.Errorf("open policy archive: %w", err)
	}
	if err := srv.SetPolicyArchive(policyArchive); err != nil {
		return fmt.Errorf("archive the loaded policy set: %w", err)
	}
	if cfg.PolicyArchive == "" {
		fmt.Fprintln(os.Stderr, "wardryx: WARDRYX_POLICY_ARCHIVE is unset, so policy sets are not kept; "+
			"decisions recorded by this process name a version nothing can produce later")
	}

	// Restore any policies an earlier process (or another wardryx instance
	// sharing this Postgres) wrote through the admin policy API: Engine so
	// far only has the file-loaded base, layered here with whatever the
	// store already holds -- a no-op for a fresh Memory store, or for
	// Postgres with no prior API writes. Uses the exact same
	// base-plus-store combination rule the PUT/DELETE handlers apply on
	// every later write, so a restart and a live write can never disagree
	// about what the effective policy set is.
	if restored, err := restorePolicies(context.Background(), st, basePolicies, os.Stderr); err != nil {
		return fmt.Errorf("compute initial policy set from store: %w", err)
	} else if restored.Len() != policies.Len() {
		fmt.Fprintf(os.Stderr, "wardryx: restored %d policy(ies) from the store on top of %d file-loaded, version %s\n",
			restored.Len()-policies.Len(), policies.Len(), restored.Version())
		if err := policyArchive.Keep(restored); err != nil {
			return fmt.Errorf("archive the restored policy set: %w", err)
		}
		engine.SetPolicies(restored)
	}

	// The version this process decides under, on the record before the first
	// decision: the file is read here and at no other time, so this line is what
	// shows an edit of it (invariant 49).
	srv.RecordPolicyLoaded()

	// The hold nobody decides. A sweep rather than a check on the request
	// path, because the case is defined by the absence of requests: see
	// api.WatchUnansweredApprovals. Unset means the default; an explicit "0"
	// turns it off, and an unparsable value is treated as off rather than as
	// the default, since this writes events.
	if raw, set := os.LookupEnv("WARDRYX_APPROVAL_UNANSWERED_AFTER"); set {
		srv.SetUnansweredAfter(cfg.ApprovalUnanswered)
		if cfg.ApprovalUnanswered <= 0 {
			fmt.Fprintf(os.Stderr, "wardryx: unanswered-approval reporting OFF (WARDRYX_APPROVAL_UNANSWERED_AFTER=%q)\n", raw)
		}
	}
	if cfg.ApprovalUnanswered > 0 || !envSet("WARDRYX_APPROVAL_UNANSWERED_AFTER") {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go srv.WatchUnansweredApprovals(ctx)
	}

	if previewRecipient != nil {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go srv.WatchPreviews(ctx)
	}

	// A hold nobody decides is closed as expired once it has waited
	// WARDRYX_HOLD_TTL, by a check at start and once a minute (invariant 52).
	fmt.Fprintf(os.Stderr, "wardryx: a hold nobody decides is closed as expired after %s\n", holdTTL)
	{
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go srv.WatchHoldTTL(ctx)
	}

	// A granted tool call is applied at its repeat, or its token has to be presented;
	// either way the tokens nobody can use any more are dropped (invariant 59).
	fmt.Fprintln(os.Stderr, grantDeliveryNotice(grantDelivery, cfg.ApprovalSingleUse))
	{
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go srv.WatchGrants(ctx)
	}

	fmt.Fprintf(os.Stderr, "wardryx: serving on http://%s\n", displayAddr(*addr))
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return httpSrv.ListenAndServe()
}

// startupKeyPosture is the W1 fix's decision: given the raw WARDRYX_KEYS spec,
// whether WARDRYX_ALLOW_DEVKEY is set, and the address serve is about to bind,
// decide whether to refuse to start, warn, or proceed silently.
//
// Factored out of runServe so it can be tested without binding a real port:
// it touches no network, no store, nothing but strings.
//
// Before this, ParseKeys installed the devkey -> default/admin fallback
// unconditionally whenever WARDRYX_KEYS was unset or entirely malformed, on
// whatever address -addr bound (":8090", every interface, by default). A
// bare `wardryx serve` -- the Docker image, `docker run` -- was a policy
// decision point on every interface whose admin password was the word
// "devkey", and stack-k8s GOTCHAS 20 records that pairing turning a `deny`
// into an `allow` from a self-labelled pod.
//
// Four outcomes, in the order this function decides them:
//
//  1. No valid keys and no opt-in: refuse to start. Nobody configured this
//     deployment on purpose, and starting anyway would either authenticate
//     no one (silent, confusing) or, before this fix, everyone as devkey
//     (silent and dangerous). Naming both ways out in the message means an
//     operator who hits this does not have to read the source to find them.
//  2. The devkey fallback IS active (no valid keys, opt-in given) and the
//     bind is not loopback-only: refuse. This exact pairing is the GOTCHAS 20
//     incident, so it is refused outright rather than merely warned about.
//  3. The devkey fallback is active and the bind IS loopback-only: a
//     legitimate local dev run (`make serve`'s own shape). Start, but warn
//     loudly that the insecure credential is active.
//  4. Real keys are configured: start. WARDRYX_ALLOW_DEVKEY has no effect
//     when there are valid entries (mirrors tokenfuse-cloud's own
//     TOKENFUSE_CLOUD_ALLOW_DEVKEY), so it warns that the flag is unused
//     rather than staying silent about it. A non-loopback bind is warned
//     about independently of the key question: k8s binds 0.0.0.0 on purpose,
//     so this never refuses on the bind alone, only logs it (see
//     bindWarning).
func startupKeyPosture(keysSpec string, allowDevkey bool, addr string) (refuse string, warn []string) {
	realKeys, _ := api.ParseKeys(keysSpec, false)
	devkeyActive := allowDevkey && len(realKeys) == 0

	if !allowDevkey && len(realKeys) == 0 {
		return "no valid entries in WARDRYX_KEYS and WARDRYX_ALLOW_DEVKEY is not set: " +
			"wardryx would authenticate nobody. Set WARDRYX_KEYS to a real " +
			`"key:org[:role]" spec, or set WARDRYX_ALLOW_DEVKEY=1 for a local, ` +
			"loopback-only development run", nil
	}

	bw := bindWarning(addr)

	switch {
	case devkeyActive && bw != "":
		return "WARDRYX_ALLOW_DEVKEY is set and no real WARDRYX_KEYS entries are configured, " +
			"and " + bw + ". The built-in devkey admin credential on a non-loopback bind " +
			"is refused outright, not merely warned about: it is the exact misconfiguration " +
			"behind stack-k8s GOTCHAS 20. Set WARDRYX_KEYS to real keys, or bind -addr to " +
			"loopback (127.0.0.1:PORT) for a local devkey run", nil
	case devkeyActive:
		warn = append(warn, "WARDRYX_ALLOW_DEVKEY is set and WARDRYX_KEYS has no valid "+
			"entries: the insecure devkey credential (org=default, role=admin) is ACTIVE. "+
			"This must never be used outside a local, loopback-only development run")
	case allowDevkey:
		warn = append(warn, "WARDRYX_ALLOW_DEVKEY is set but WARDRYX_KEYS already has "+
			"valid entries; the flag has no effect")
	}
	if bw != "" {
		warn = append(warn, bw)
	}
	return "", warn
}

// bindWarning says something when this binds somewhere the whole network can
// reach. It does not refuse on its own: a deployment behind an ingress binds
// 0.0.0.0 on purpose, and a service that refused would be one an operator
// works around by disabling the check. What it must not do is stay silent,
// which is how the built-in devkey admin key going out on every interface
// went unexamined until stack-k8s GOTCHAS 20. Mirrors vouchryx's own
// bindWarning (cmd/vouchryx/main.go).
func bindWarning(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		return "listening on every interface; this service decides allow and deny for " +
			"the whole stack; put it behind something that authenticates or bind it to loopback"
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
		return "listening on a routable address; this service decides allow and deny for " +
			"the whole stack; put it behind something that authenticates"
	}
	return ""
}

// singleUseInMemoryWarning returns the stderr warning to print when
// WARDRYX_APPROVAL_SINGLE_USE is enabled but serve is about to use the
// in-memory approval store (dbDSN empty): Memory.TryRedeem's claimed keys
// live only in this one process, so single-use only holds within it, not
// across multiple wardryx instances sharing the load (e.g. behind a load
// balancer) -- durable, cross-instance single-use needs -db/WARDRYX_DB.
// Returns "" (no warning) when singleUse is false or dbDSN is set.
func singleUseInMemoryWarning(singleUse bool, dbDSN string) string {
	if !singleUse || dbDSN != "" {
		return ""
	}
	return "wardryx: approval tokens are single-use (the default; WARDRYX_APPROVAL_SINGLE_USE=false turns reuse back on) with no -db (in-memory approval store): single-use is only enforced within this one process, not across multiple wardryx instances -- pass -db for single-use that holds across a multi-instance deployment"
}

// grantDeliveryNotice says, once at startup, how a granted tool call reaches its agent
// under the two settings that decide it (invariant 59).
func grantDeliveryNotice(delivery string, singleUse bool) string {
	switch {
	case delivery == "token":
		return "wardryx: WARDRYX_GRANT_DELIVERY=token: a granted tool call passes when its approval_token is presented, and no grant is kept"
	case !singleUse:
		return "wardryx: WARDRYX_APPROVAL_SINGLE_USE=false: no grant is kept for the retry of its call; a granted tool call passes when its approval_token is presented"
	}
	return "wardryx: a granted tool call is kept until its token expires and applied once when the agent repeats the same call (WARDRYX_GRANT_DELIVERY=token keeps none)"
}

// recordFailModeWarning says, once at startup, that the open record fail mode
// is in force: a decision whose record cannot be written is returned anyway,
// and /readyz is the only place that says so. The closed default says nothing.
func recordFailModeWarning(mode string) string {
	if mode != "open" {
		return ""
	}
	return "wardryx: WARDRYX_RECORD_FAILMODE=open: an allow or a hold whose record cannot be written is returned anyway; /readyz answers 503 with the record named as failing until a write succeeds (the closed default refuses such an answer)"
}

func displayAddr(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "localhost" + addr
	}
	return addr
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// chainPreview returns a short, log-safe preview of a SPEC 6.5 chain hash
// ("sha256:" plus its first 12 hex characters): enough to eyeball a resume
// across restarts in server output, never the full digest.
func chainPreview(hash string) string {
	const n = len(event.ChainHashPrefix) + 12
	if len(hash) <= n {
		return hash
	}
	return hash[:n]
}

// --- check ---

// checkResult is one passport's offline dry-run outcome.
type checkResult struct {
	AgentID  string
	Owner    string
	Decision string
	Reason   string
	// ToolCalls says what a floor does to this agent's tool calls, or is empty when
	// no floor matches it. A passport names no call, so Decision never reflects
	// the floor; this is where a dry-run says which tools are granted.
	ToolCalls string
}

// checkAgents loads every passport under passportDir and the policy set at
// policyPath, and evaluates each passport's current attestation posture
// against it via the same pdp.Engine.Decide used by the live API. A
// Passport carries no tool list, cost estimate, step count, or domain list
// (it is static identity metadata, not an in-flight action), so ToolNames,
// EstCostUSD, Steps, and Domains are left at their zero values: only
// deny_if_unattested (and, trivially, whether any policy targets the agent
// at all) is meaningfully exercised by a dry-run over passports alone.
// deny_tool/allow_models/require_human_above_usd/deny_above_usd/max_steps/allow_domains
// rules only ever fire against a real, in-flight DecideRequest from
// /v1/decide.
func checkAgents(passportDir, policyPath string) ([]checkResult, passports.Report, string, error) {
	ids, rep, err := passports.Load(passportDir)
	if err != nil {
		return nil, passports.Report{}, "", fmt.Errorf("load passports: %w", err)
	}
	policies, err := policy.Load(policyPath)
	if err != nil {
		return nil, passports.Report{}, "", fmt.Errorf("load policy: %w", err)
	}
	engine := pdp.New(policies, nil)

	results := make([]checkResult, 0, len(ids))
	for _, p := range ids {
		method := ""
		if p.Attestation != nil {
			method = p.Attestation.Method
		}
		resp := engine.Decide(pdp.DecideRequest{
			AgentID:           p.ID,
			RunID:             "offline-check",
			AttestationMethod: method,
			// No call is in hand, so no model was sent: allow_models is
			// judged on /v1/decide against a real model call, not here.
			ModelAbsent: true,
		})
		results = append(results, checkResult{
			AgentID:   p.ID,
			Owner:     p.Owner,
			Decision:  resp.Decision,
			Reason:    resp.Reason,
			ToolCalls: toolCallsLine(engine.ToolPosture(p.ID, "")),
		})
	}
	return results, rep, policies.Version(), nil
}

// toolCallsLine is one agent's tool posture for the check's table: empty with no
// floor, so a file with no floor prints what it always printed.
func toolCallsLine(p pdp.ToolPosture) string {
	switch {
	case p.Floor == "":
		return ""
	case p.All:
		return "granted: every tool"
	case len(p.Granted) == 0:
		return "held: nothing grants a tool"
	default:
		return "granted: " + strings.Join(p.Granted, ", ") + "; any other tool is held"
	}
}

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	format := fs.String("format", "human", "output format: human|json")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: wardryx check [flags] <passport-dir> <policy>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return fmt.Errorf("check requires exactly two arguments: <passport-dir> <policy>")
	}

	results, rep, version, err := checkAgents(fs.Arg(0), fs.Arg(1))
	if err != nil {
		return err
	}
	if rep.Malformed > 0 {
		fmt.Fprintf(os.Stderr, "wardryx: passports %s: %d file(s) read, %d malformed\n", fs.Arg(0), rep.Files, rep.Malformed)
	}

	switch *format {
	case "human":
		printCheckHuman(os.Stdout, results, version)
	case "json":
		if err := printCheckJSON(os.Stdout, results); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
	return nil
}

func printCheckHuman(w io.Writer, results []checkResult, policyVersion string) {
	fmt.Fprintf(w, "wardryx: %d passport(s) checked against policy version %s\n\n", len(results), policyVersion)
	if len(results) == 0 {
		fmt.Fprintln(w, "No passports found.")
		return
	}
	floor := false
	for _, r := range results {
		floor = floor || r.ToolCalls != ""
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if floor {
		fmt.Fprintln(tw, "AGENT\tOWNER\tDECISION\tTOOL CALLS\tREASON")
		for _, r := range results {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.AgentID, r.Owner, r.Decision, orDash(r.ToolCalls), r.Reason)
		}
		_ = tw.Flush()
		return
	}
	fmt.Fprintln(tw, "AGENT\tOWNER\tDECISION\tREASON")
	for _, r := range results {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.AgentID, r.Owner, r.Decision, r.Reason)
	}
	_ = tw.Flush()
}

type checkResultJSON struct {
	AgentID   string `json:"agent_id"`
	Owner     string `json:"owner"`
	Decision  string `json:"decision"`
	Reason    string `json:"reason"`
	ToolCalls string `json:"tool_calls,omitempty"`
}

func printCheckJSON(w io.Writer, results []checkResult) error {
	out := make([]checkResultJSON, 0, len(results))
	for _, r := range results {
		// checkResult and checkResultJSON share the same field
		// names/types/order (only the JSON tags differ), so a direct
		// conversion is equivalent to copying field by field.
		out = append(out, checkResultJSON(r))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// --- approvals ---

func runApprovals(args []string) error {
	cfg := config.FromEnv()
	fs := flag.NewFlagSet("approvals", flag.ContinueOnError)
	dbDSN := fs.String("db", cfg.DB, "Postgres DSN (required; WARDRYX_DB)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: wardryx approvals -db <dsn>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dbDSN == "" {
		fs.Usage()
		return fmt.Errorf("approvals requires -db (or WARDRYX_DB): a freshly started in-memory store would always be empty")
	}

	ctx := context.Background()
	pg, err := store.OpenPostgres(ctx, *dbDSN)
	if err != nil {
		return fmt.Errorf("open postgres: %w", err)
	}
	defer pg.Close()

	list, err := pg.ListApprovals(ctx)
	if err != nil {
		return fmt.Errorf("list approvals: %w", err)
	}
	if len(list) == 0 {
		fmt.Println("No approvals recorded.")
		return nil
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "APPROVAL_ID\tAGENT\tRUN\tCALL\tSTATUS\tDECIDED_BY\tREQUESTED_AT")
	for _, a := range list {
		status := "pending"
		if !a.Pending() {
			status = a.Decision
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			a.ApprovalID, a.AgentID, a.RunID, approvalCall(a), status, approvalDecidedBy(a), a.RequestedAt.UTC().Format("2006-01-02 15:04:05Z"))
	}
	return tw.Flush()
}

// approvalCall names the tool call a person is approving, as "name target", or
// "-" when the held request carried none. Never the arguments: the approval
// context does not hold them.
func approvalCall(a store.Approval) string {
	tc, _ := a.Context[approval.ContextKeyToolCall].(map[string]any)
	if tc == nil {
		return "-"
	}
	name, _ := tc["name"].(string)
	target, _ := tc["target"].(string)
	switch {
	case name == "":
		return "-"
	case target == "":
		return name
	default:
		return name + " " + target
	}
}

// approvalDecidedBy is who decided an approval, the key, and the label the
// decision was sent with, quoted so that what a terminal prints is the text
// and never an instruction to it. A dash while pending.
func approvalDecidedBy(a store.Approval) string {
	if a.DecidedByLabel == "" {
		return orDash(a.DecidedBy)
	}
	return fmt.Sprintf("%s (%q)", orDash(a.DecidedBy), a.DecidedByLabel)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// envSet reports whether a variable is present at all, which is how the
// unanswered-approval sweep tells "unset, use the default" from an explicit
// "0" meaning off.
func envSet(name string) bool {
	_, ok := os.LookupEnv(name)
	return ok
}

// restorePolicies layers what the store holds on the file's policies, and prints
// a warning for every stored list that names nothing.
func restorePolicies(ctx context.Context, st store.Store, base []policy.Policy, out io.Writer) (*policy.Set, error) {
	set, remarks, err := api.ComputePolicySet(ctx, st, base)
	for _, r := range remarks {
		_, _ = fmt.Fprintf(out, "wardryx: WARNING: %s\n", r)
	}
	return set, err
}

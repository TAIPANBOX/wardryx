package approval

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/TAIPANBOX/wardryx/internal/policy"
)

// ContextKeyHoldRules is the entry of a hold's context that lists every rule that held
// the request, the one its reason reports first (pdp.Engine.HoldRules).
const ContextKeyHoldRules = "hold_rules"

// ContextKeyRequirePreview marks a hold whose grant needs a person who was shown the
// call's arguments (invariant 51).
const ContextKeyRequirePreview = "require_preview"

// Circumstances is what a person approves a held call under, read from the context of
// its hold (CLAUDE.md invariant 59). A grant that wardryx applies by itself is applied
// only while none of it is new or worse, and a call held again in other circumstances is
// a question of its own.
//
// Left out, because they move at every repeat or say nothing about the danger: the step
// count, a signal's source and answer id, its probability inside the same tenth, and the policy
// version, since what a policy change does to this request is in HoldRules and
// RequirePreview.
type Circumstances struct {
	// HoldRules is every rule that holds the request, the reported one first.
	HoldRules      []string
	RequirePreview bool
	// Signals are the answers given about the call, one for each name and value.
	Signals        []signalFact
	Tools, Domains []string
	Model          string
	CostUSD        float64
	OnBehalfOf     []string
	ChainProven    bool
	// Attested is the attestation method, "" for none.
	Attested       string
	IdentitySource string
}

// signalFact is one signal as a person weighs it: the question, the answer, and how
// sure the source was in whole tenths, so a classifier asked twice about one call and
// answering 0.92 and 0.93 has said one thing. 0.89 and 0.91 are two tenths, and two.
type signalFact struct {
	name, value string
	tenths      int
}

// BurnSignalName is wardryx's own report on the agent's error budget, the one signal
// whose answers are known here: BurnSignalNone says nothing is burning, and every one of
// BurnSignalAlarms that something is. Every other signal is a caller's word, and nothing
// says whether it was a warning or the assurance a person said yes on.
const (
	BurnSignalName = "slo_burn"
	BurnSignalNone = "none"
)

// BurnSignalAlarms are the answers of BurnSignalName that say something is wrong.
func BurnSignalAlarms() []string { return []string{"exhausted", "fast_burn", "unmeasured"} }

// CircumstancesOf reads the context of a hold, fresh or back from the store. It is false
// when an entry is missing or cannot be read, or no rule is named: circumstances nobody
// can compare are never the same ones. Signals and require_preview are written only when
// there are any, and reading them as none is the direction that asks a person again.
func CircumstancesOf(ctx map[string]any) (Circumstances, bool) {
	var c Circumstances
	ok := true
	list := func(key string) []string {
		raw, there := ctx[key]
		out, read := stringsFromContext(raw)
		ok = ok && there && read
		return out
	}
	text := func(key string) string {
		s, read := ctx[key].(string)
		ok = ok && read
		return s
	}
	c.HoldRules = list(ContextKeyHoldRules)
	c.Tools = asSet(list("tool_names"))
	c.Domains = asSet(list("domains"))
	c.OnBehalfOf = list("on_behalf_of")
	c.Model = text("model")
	c.Attested = strings.ToLower(strings.TrimSpace(text("attestation_method")))
	if c.Attested == "none" {
		c.Attested = ""
	}
	c.IdentitySource = policy.IdentitySourceOf(text("identity_source"))
	var read bool
	c.ChainProven, read = ctx["chain_proven"].(bool)
	ok = ok && read
	c.CostUSD, read = ctx["est_cost_usd"].(float64)
	ok = ok && read
	if raw, there := ctx[ContextKeyRequirePreview]; there {
		c.RequirePreview, read = raw.(bool)
		ok = ok && read
	}
	c.Signals, read = signalFacts(ctx["signals"])
	if !ok || !read || len(c.HoldRules) == 0 {
		return Circumstances{}, false
	}
	return c, true
}

// signalFacts reads the signals of a hold, sorted, with the highest probability kept for
// one name and value.
func signalFacts(raw any) ([]signalFact, bool) {
	if raw == nil {
		return nil, true
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	seen := map[[2]string]int{}
	for _, item := range list {
		m, _ := item.(map[string]any)
		name, okName := m["name"].(string)
		value, okValue := m["value"].(string)
		p, okP := m["probability"].(float64)
		if !okName || !okValue || !okP {
			return nil, false
		}
		k := [2]string{strings.ToLower(strings.TrimSpace(name)), strings.ToLower(strings.TrimSpace(value))}
		tenths, there := seen[k]
		if t := int(p * 10); !there || t > tenths {
			seen[k] = t
		}
	}
	out := make([]signalFact, 0, len(seen))
	for k, tenths := range seen {
		out = append(out, signalFact{name: k[0], value: k[1], tenths: tenths})
	}
	slices.SortFunc(out, func(a, b signalFact) int {
		return slices.Compare([]string{a.name, a.value}, []string{b.name, b.value})
	})
	return out, true
}

// Cover reports whether a grant given under c may be applied to a request held under
// now: held for the reason a person was shown and by no rule that did not hold it then,
// with the same signals, no destination, principal or model nobody was
// told of, an identity no weaker, and a cost no higher. Better circumstances are covered.
func (c Circumstances) Cover(now Circumstances) bool {
	if now.HoldRules[0] != c.HoldRules[0] || !within(now.HoldRules, c.HoldRules) {
		return false
	}
	if now.RequirePreview && !c.RequirePreview {
		return false
	}
	if !signalsCover(c.Signals, now.Signals) {
		return false
	}
	if !slices.Equal(now.Tools, c.Tools) || !within(now.Domains, c.Domains) || now.Model != c.Model || now.CostUSD > c.CostUSD {
		return false
	}
	if !slices.Equal(now.OnBehalfOf, c.OnBehalfOf) || c.ChainProven && !now.ChainProven {
		return false
	}
	if c.Attested != "" && now.Attested != c.Attested {
		return false
	}
	return identityRank(now.IdentitySource) >= identityRank(c.IdentitySource)
}

// signalsCover reports whether the answers given now are the ones a person weighed. Any
// that is new, gone, turned or given in another tenth asks again: a clean verdict that is
// missing or less sure is worse, and wardryx cannot tell one from a warning. The one
// exception is its own burn signal, whose alarm may end and whose all-clear may appear.
func signalsCover(was, now []signalFact) bool {
	for _, s := range now {
		if !slices.Contains(was, s) && (s.name != BurnSignalName || s.value != BurnSignalNone) {
			return false
		}
	}
	for _, s := range was {
		if !slices.Contains(now, s) && (s.name != BurnSignalName || !slices.Contains(BurnSignalAlarms(), s.value)) {
			return false
		}
	}
	return true
}

// identityRank orders how an agent was known, the weakest first.
func identityRank(source string) int {
	return slices.Index([]string{policy.IdentitySourceNone, policy.IdentitySourceClientKey, policy.IdentitySourceAgentToken}, source)
}

func within(some, all []string) bool {
	for _, s := range some {
		if !slices.Contains(all, s) {
			return false
		}
	}
	return true
}

// asSet is list sorted and with no entry twice.
func asSet(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

// PendingKey names the question a pending hold puts to a person: a sha-256 over a fixed
// tag, then the org, the call's digest and the circumstances, every part with its length
// and every list with its count. The agent and the run are columns beside it. The org is
// folded in because a call held in one org is not the same hold as the same call held in
// another: an org's admin sees and decides its own approvals only (invariant 37), so a
// row shared across two would leave one of them a hold nobody it can reach may answer.
//
// The cost is not in it: an estimate moves with every repeat. A repeat that costs more
// joins the row, and a grant of the row does not cover it.
func PendingKey(org, toolCallDigest string, c Circumstances) string {
	h := sha256.New()
	h.Write([]byte("wardryx.pending-call.v2"))
	var n [8]byte
	number := func(v int) {
		binary.BigEndian.PutUint64(n[:], uint64(v))
		h.Write(n[:])
	}
	text := func(s string) {
		number(len(s))
		h.Write([]byte(s))
	}
	flag := func(b bool) {
		if b {
			number(1)
		} else {
			number(0)
		}
	}
	for _, s := range []string{org, toolCallDigest, c.Model, c.Attested, c.IdentitySource} {
		text(s)
	}
	flag(c.ChainProven)
	flag(c.RequirePreview)
	for _, list := range [][]string{c.HoldRules, c.Tools, c.Domains, c.OnBehalfOf} {
		number(len(list))
		for _, s := range list {
			text(s)
		}
	}
	number(len(c.Signals))
	for _, s := range c.Signals {
		text(s.name)
		text(s.value)
		number(s.tenths)
	}
	return hex.EncodeToString(h.Sum(nil))
}

package approval

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/TAIPANBOX/wardryx/internal/store"
)

// GrantKey names the call a granted approval may be delivered at the retry of
// (CLAUDE.md invariant 59): a sha-256 over a fixed tag, then the org, the agent, the
// run, the call's digest and the chain of principals the agent acts for, each with its
// length and the chain with its count. It only finds a stored token. What the token
// opens is checked by the engine against the token's own signed claims.
//
// The chain is in it although a token does not bind one. An enforcement point may give
// every call of an agent the same run, so without the chain an approval granted while
// the agent acted for one person would be taken by the same call made for another.
func GrantKey(org, agentID, runID string, onBehalfOf []string, toolCallDigest string) string {
	h := sha256.New()
	h.Write([]byte("wardryx/grant-key/v1"))
	var n [8]byte
	write := func(f string) {
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	for _, f := range []string{org, agentID, runID, toolCallDigest} {
		write(f)
	}
	binary.BigEndian.PutUint64(n[:], uint64(len(onBehalfOf)))
	h.Write(n[:])
	for _, p := range onBehalfOf {
		write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GrantKeyOf is the key an approval's grant is kept under, and false when it may not be
// kept: only a hold that carries a tool call with a well-formed digest, and says that
// the call's arguments were not truncated, is delivered at the retry. A request with no
// call (a model call, an egress question) has nothing to tell its repeat from another
// request of the same agent, and the digest of a truncated call does not cover its
// arguments, so either would let one approval open something nobody read. A hold whose
// circumstances cannot be read, one written before they were listed included, could
// never be compared with its repeat. Anything
// missing or malformed reads as not eligible, and the token is handed over as before.
func GrantKeyOf(a store.Approval) (string, bool) {
	call, ok := a.Context[ContextKeyToolCall].(map[string]any)
	if !ok {
		return "", false
	}
	if truncated, ok := call[ContextKeyTruncated].(bool); !ok || truncated {
		return "", false
	}
	digest, ok := call[ContextKeyDigest].(string)
	if !ok || !validToolCallDigest(digest) {
		return "", false
	}
	c, ok := CircumstancesOf(a.Context)
	if !ok {
		return "", false
	}
	org, _ := a.Context["org"].(string)
	return GrantKey(org, a.AgentID, a.RunID, c.OnBehalfOf, digest), true
}

// stringsFromContext reads a list of strings as it is before or after a round trip
// through JSON. Absent is the empty list; anything else is not a list of strings.
func stringsFromContext(raw any) ([]string, bool) {
	switch v := raw.(type) {
	case nil:
		return nil, true
	case []string:
		return v, true
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			s, ok := x.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

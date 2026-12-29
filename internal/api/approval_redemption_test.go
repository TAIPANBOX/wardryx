package api

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/pdp"
)

// These tests hold features/approval-redemption.feature: one approval is used
// once, however its token is written.

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func v3Harness(t *testing.T) (*sigHarness, *apiSigner) {
	t.Helper()
	h := costHarness(t, true)
	s := newAPISigner(t, "k1")
	h.srv.WithApprovalKeys(keyryxKeys(s))
	return h, s
}

// otherForm is the same token with the second valid ECDSA signature over the
// same bytes: s replaced by n-s.
func otherForm(t *testing.T, tok string) string {
	t.Helper()
	p := strings.Split(tok, ".")
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature: %d bytes, %v", len(sig), err)
	}
	n := elliptic.P256().Params().N
	new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:])).FillBytes(sig[32:])
	return p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// spellings is tok written every other way a lenient reader takes for the same
// token: both signature forms, every last character, and line breaks and
// spaces in each segment.
func spellings(t *testing.T, tok string) []string {
	t.Helper()
	var out []string
	for _, form := range []string{tok, otherForm(t, tok)} {
		out = append(out, form)
		for _, c := range b64urlAlphabet {
			out = append(out, form[:len(form)-1]+string(c))
		}
		p := strings.Split(form, ".")
		for i := range p {
			for _, ins := range []string{"\n", "\r", "\r\n", " ", "="} {
				for _, at := range []int{0, 5, len(p[i])} {
					q := append([]string(nil), p...)
					q[i] = q[i][:at] + ins + q[i][at:]
					out = append(out, strings.Join(q, "."))
				}
			}
		}
	}
	return out
}

func allows(t *testing.T, h *sigHarness, toks []string) int {
	t.Helper()
	n := 0
	for _, tok := range toks {
		if h.present(t, costAsk(), tok).Decision == pdp.Allow {
			n++
		}
	}
	return n
}

func TestEverySpellingOfAnApprovalTokenRedeemsOnce(t *testing.T) {
	for _, first := range []string{"as issued", "other signature form"} {
		t.Run(first+" first", func(t *testing.T) {
			h, _ := v3Harness(t)
			tok := h.grant(t, h.hold(t, costAsk()))
			head := tok
			if first != "as issued" {
				head = otherForm(t, tok)
			}
			if got := allows(t, h, append([]string{head}, spellings(t, tok)...)); got != 1 {
				t.Fatalf("one approval allowed %d calls, want exactly 1", got)
			}
		})
	}
}

func TestTwoApprovalsOfTheSameActionEachRedeemOnce(t *testing.T) {
	h, _ := v3Harness(t)
	// Two tokens in hand for one action: with the grant kept for the retry, the
	// second ask would be the first approval's use (invariant 59).
	h.srv.SetGrantDelivery(deliveryToken)
	first := h.grant(t, h.hold(t, costAsk()))
	second := h.grant(t, h.hold(t, costAsk()))
	if got := allows(t, h, []string{first, second, first, second}); got != 2 {
		t.Fatalf("two approvals of one action allowed %d calls, want 2", got)
	}
}

func TestARedeemedApprovalStaysSpentAfterARestart(t *testing.T) {
	h, s := v3Harness(t)
	tok := h.grant(t, h.hold(t, costAsk()))
	if got := h.present(t, costAsk(), tok); got.Decision != pdp.Allow {
		t.Fatalf("first presentation: %s (%s)", got.Decision, got.Reason)
	}
	// A new process on the same store: nothing carries over but the store.
	again, _ := v3Harness(t)
	again.srv.store = h.srv.store
	again.srv.WithApprovalKeys(keyryxKeys(s))
	if got := allows(t, again, spellings(t, tok)); got != 0 {
		t.Fatalf("after a restart the spent approval allowed %d more calls", got)
	}
}

// Before this change a redemption was recorded under a hash of the token
// string. Such a record still closes the token, in either signature form.
func TestATokenRedeemedBeforeTheUpgradeStaysSpent(t *testing.T) {
	for _, c := range []string{"the string that was redeemed", "its other signature form"} {
		t.Run(c, func(t *testing.T) {
			h, _ := v3Harness(t)
			tok := h.grant(t, h.hold(t, costAsk()))
			if _, err := h.srv.store.TryRedeem(context.Background(), approval.RedemptionKey(tok)); err != nil {
				t.Fatal(err)
			}
			present := tok
			if c != "the string that was redeemed" {
				present = otherForm(t, tok)
			}
			if got := h.present(t, costAsk(), present); got.Decision == pdp.Allow {
				t.Fatalf("a token redeemed before the upgrade was allowed again")
			}
		})
	}
}

func TestConcurrentPresentationsOfOneApprovalAllowExactlyOnce(t *testing.T) {
	for round := 0; round < 20; round++ {
		h, _ := v3Harness(t)
		tok := h.grant(t, h.hold(t, costAsk()))
		forms := []string{tok, otherForm(t, tok)}
		var wg sync.WaitGroup
		var mu sync.Mutex
		allowed := 0
		start := make(chan struct{})
		for i := 0; i < 16; i++ {
			ask := costAsk()
			ask.ApprovalToken = forms[i%2]
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				w := doRequest(t, h.srv.Handler(), http.MethodPost, "/v1/decide", adminKey, ask)
				if decodeBody[decideResponseDTO](t, w).Decision == pdp.Allow {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		if allowed != 1 {
			t.Fatalf("round %d: %d concurrent presentations allowed, want exactly 1", round, allowed)
		}
	}
}

package approval

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/TAIPANBOX/wardryx/internal/store"
)

// claimLog records the slots claimed, and fails every claim when err is set.
type claimLog struct {
	store.Store
	claimed []string
	err     error
}

func (c *claimLog) TryRedeem(ctx context.Context, key string) (bool, error) {
	if c.err != nil {
		return false, c.err
	}
	c.claimed = append(c.claimed, key)
	return c.Store.TryRedeem(ctx, key)
}

func otherForm(t *testing.T, tok string) string {
	t.Helper()
	p := strings.Split(tok, ".")
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil {
		t.Fatal(err)
	}
	return p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(otherS(sig))
}

// Two presentations of one token in its two forms must meet on the same slot
// first, or each could claim what the other needs next and neither would win.
func TestBothSignatureFormsClaimTheSameSlotsInOneOrder(t *testing.T) {
	s := newTestSigner(t, "k1")
	st := store.NewMemory()
	k := v3Keys(s)
	id := holdFor(t, st, 10, testDigest())
	tok := grantWith(t, k, st, id, DefaultTTL)
	twin := otherForm(t, tok)

	var slots [2][]string
	for i, form := range []string{tok, twin} {
		log := &claimLog{Store: store.NewMemory()}
		if ok, err := k.Redeem(context.Background(), log, form); err != nil || !ok {
			t.Fatalf("form %d: Redeem = %v, %v", i, ok, err)
		}
		slots[i] = log.claimed
	}
	if !slices.Equal(slots[0], slots[1]) {
		t.Fatalf("the two forms claim in different orders:\n%v\n%v", slots[0], slots[1])
	}
	want := []string{RedemptionKey(tok), RedemptionKey(twin)}
	slices.Sort(want)
	want = append(want, "v3:"+id)
	if !slices.Equal(slots[0], want) {
		t.Fatalf("claimed %v, want %v", slots[0], want)
	}
}

func TestRedeemRefusesAndReports(t *testing.T) {
	s := newTestSigner(t, "k1")
	st := store.NewMemory()
	k := v3Keys(s)
	tok := grantWith(t, k, st, holdFor(t, st, 10, testDigest()), DefaultTTL)
	ctx := context.Background()

	down := errors.New("store down")
	if ok, err := k.Redeem(ctx, &claimLog{Store: st, err: down}, tok); ok || !errors.Is(err, down) {
		t.Errorf("store down: Redeem = %v, %v", ok, err)
	}

	log := &claimLog{Store: st}
	p := strings.Split(tok, ".")
	for name, bad := range map[string]string{
		"altered claims":        p[0] + "." + p[1] + "A." + p[2],
		"line break in the sig": tok[:len(tok)-4] + "\n" + tok[len(tok)-4:],
	} {
		if ok, err := k.Redeem(ctx, log, bad); ok || err == nil {
			t.Errorf("%s: Redeem = %v, %v, want an error", name, ok, err)
		}
	}
	if len(log.claimed) != 0 {
		t.Errorf("a token that does not verify claimed %v", log.claimed)
	}
}

// A v2 token has one spelling and keeps the slot it always had.
func TestAV2TokenIsClaimedByItsStringAlone(t *testing.T) {
	secret := []byte("redeem-test-secret")
	tok, _, err := MintApprovalToken(secret, testAgent, "run-1", testTools, 10, DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	k := Keys{Secret: secret, V2: V2Rule{Accepted: true}}
	log := &claimLog{Store: store.NewMemory()}
	for i, want := range []bool{true, false} {
		if ok, err := k.Redeem(context.Background(), log, tok); err != nil || ok != want {
			t.Fatalf("call %d: Redeem = %v, %v, want %v", i, ok, err, want)
		}
	}
	if !slices.Equal(log.claimed, []string{RedemptionKey(tok), RedemptionKey(tok)}) {
		t.Errorf("claimed %v", log.claimed)
	}
}

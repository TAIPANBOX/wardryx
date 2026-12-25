package approval

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/TAIPANBOX/wardryx/internal/store"
)

func verifyV3(k Keys, tok string) error {
	return k.VerifyBoundToCall(tok, testAgent, "run-1", testTools, 10, testDigest())
}

// Each segment of a v3 token is canonical unpadded base64url or the token is
// refused: no line break, no space, no padding, no unused bit set.
func TestAV3TokenInAnyOtherSpellingIsRefused(t *testing.T) {
	s := newTestSigner(t, "k1")
	st := store.NewMemory()
	k := v3Keys(s)
	tok := grantWith(t, k, st, holdFor(t, st, 10, testDigest()), DefaultTTL)
	if err := verifyV3(k, tok); err != nil {
		t.Fatalf("as issued: %v", err)
	}
	p := strings.Split(tok, ".")
	for i := range p {
		for _, ins := range []string{"\n", "\r", " ", "="} {
			for _, at := range []int{0, 7, len(p[i])} {
				q := append([]string(nil), p...)
				q[i] = q[i][:at] + ins + q[i][at:]
				if verifyV3(k, strings.Join(q, ".")) == nil {
					t.Errorf("segment %d with %q at %d was accepted", i, ins, at)
				}
			}
		}
	}
	// The 64-byte signature ends on a character with four unused bits.
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := tok[len(tok)-1]
	for i := 0; i < len(abc); i++ {
		if abc[i] == last {
			continue
		}
		if err := verifyV3(k, tok[:len(tok)-1]+string(abc[i])); !errors.Is(err, ErrTokenSignature) {
			t.Errorf("last character %q: %v, want %v", abc[i], err, ErrTokenSignature)
		}
	}
}

// highSSigner answers every signature in its high-S form.
type highSSigner struct{ *testSigner }

func (h highSSigner) Sign(ctx context.Context, input []byte) (string, []byte, error) {
	kid, sig, err := h.testSigner.Sign(ctx, input)
	if err != nil {
		return kid, sig, err
	}
	n := elliptic.P256().Params().N
	v := new(big.Int).SetBytes(sig[32:])
	if v.Cmp(new(big.Int).Rsh(n, 1)) <= 0 {
		v.Sub(n, v).FillBytes(sig[32:])
	}
	return kid, sig, nil
}

func TestAGrantedTokenCarriesTheLowSSignature(t *testing.T) {
	s := newTestSigner(t, "k1")
	st := store.NewMemory()
	k := Keys{Signer: highSSigner{s}, JWKS: s.set()}
	tok := grantWith(t, k, st, holdFor(t, st, 10, testDigest()), DefaultTTL)
	sig, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[2])
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	if new(big.Int).SetBytes(sig[32:]).Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		t.Fatal("the granted token carries s above n/2")
	}
	if err := verifyV3(k, tok); err != nil {
		t.Fatalf("the normalised signature does not verify: %v", err)
	}
	// The other form still verifies in this release.
	p := strings.Split(tok, ".")
	new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:])).FillBytes(sig[32:])
	if err := verifyV3(k, p[0]+"."+p[1]+"."+base64.RawURLEncoding.EncodeToString(sig)); err != nil {
		t.Fatalf("the other signature form is refused: %v", err)
	}
}

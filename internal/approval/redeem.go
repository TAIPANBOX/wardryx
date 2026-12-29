package approval

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/TAIPANBOX/wardryx/internal/store"
)

// v3RedemptionPrefix marks the redemption slot of a v3 token. A v2 slot is 64
// hex characters (RedemptionKey) and never holds a colon, so the two key spaces
// cannot meet.
const v3RedemptionPrefix = "v3:"

// Redeem claims the one use of a token that has just verified, and reports
// whether this call was the one that got it.
//
// A v2 token is claimed by its own string, as it always was: it has one
// spelling.
//
// A v3 token is claimed by the approval it was granted for, the aid of its
// signed claims, so one grant is one use however the token is written. The aid
// is 128 random bits minted here (newApprovalID), so it needs no issuer beside
// it, and the kid is left out: it names a signing key, which rotates. The token
// is verified again before the aid is read, so no unsigned value ever names a
// slot.
//
// Redemptions recorded before the aid was the key are under the string's own
// hash. Those slots are claimed too, for both signature forms of the token, in a
// fixed order and before the aid, so a token used before the upgrade stays used,
// and an earlier instance on the same database sees the use of the string it was
// given. Two presentations of one signature, or of its two forms, meet on the
// first of those hashes and the one that claims it goes on; two signatures made
// apart for one approval meet on the aid, claimed last.
// A claim followed by a store failure stays claimed: the closed side, and a
// person grants again.
func (k Keys) Redeem(ctx context.Context, st store.Store, token string) (bool, error) {
	if strings.Count(token, ".") != 2 {
		return st.TryRedeem(ctx, RedemptionKey(token))
	}
	c, err := k.parseV3(token)
	if err != nil {
		return false, fmt.Errorf("approval: redeem: %w", err)
	}
	cut := strings.LastIndexByte(token, '.')
	sig, err := decodeSegment(token[cut+1:])
	if err != nil {
		return false, fmt.Errorf("approval: redeem: %w", err)
	}
	twin := token[:cut+1] + base64.RawURLEncoding.EncodeToString(otherS(sig))
	byString := []string{RedemptionKey(token), RedemptionKey(twin)}
	slices.Sort(byString)
	for _, key := range append(byString, v3RedemptionPrefix+c.AID) {
		claimed, err := st.TryRedeem(ctx, key)
		if err != nil || !claimed {
			return false, err
		}
	}
	return true, nil
}

// Cancel claims the one use of a token as Redeem does, for a cancellation: by names who
// cancelled, and the claim itself says so, so a use that could not be written anywhere
// else is still told from a call that was opened.
func (k Keys) Cancel(ctx context.Context, st store.Store, token, by string) (bool, error) {
	return k.Redeem(ctx, cancelling{Store: st, by: by}, token)
}

// cancelling is a store whose claims are a cancellation's.
type cancelling struct {
	store.Store
	by string
}

func (c cancelling) TryRedeem(ctx context.Context, key string) (bool, error) {
	return c.TryRedeemAs(ctx, key, c.by)
}

// otherS returns the second ES256 signature over the same input: r || s with s
// replaced by n-s. sig must be rawSigLength bytes with s below n, which a
// verified signature is.
func otherS(sig []byte) []byte {
	out := append([]byte(nil), sig...)
	s := new(big.Int).SetBytes(sig[32:])
	new(big.Int).Sub(elliptic.P256().Params().N, s).FillBytes(out[32:])
	return out
}

// lowS returns sig with s in the lower half of the group order.
func lowS(sig []byte) []byte {
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	if s.Cmp(new(big.Int).Rsh(n, 1)) <= 0 || s.Cmp(n) >= 0 {
		return sig
	}
	return otherS(sig)
}

//go:build integration

package store_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TAIPANBOX/wardryx/internal/approval"
	"github.com/TAIPANBOX/wardryx/internal/store"
)

type pgSigner struct{ key *ecdsa.PrivateKey }

func (s pgSigner) Current(context.Context) (string, error) { return "k1", nil }

func (s pgSigner) Sign(_ context.Context, input []byte) (string, []byte, error) {
	d := sha256.Sum256(input)
	r, sg, err := ecdsa.Sign(rand.Reader, s.key, d[:])
	if err != nil {
		return "", nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sg.FillBytes(sig[32:])
	return "k1", sig, nil
}

func (s pgSigner) Key(kid string) (*ecdsa.PublicKey, bool) { return &s.key.PublicKey, kid == "k1" }

// One approval is one use across every wardryx on a database, whichever of the
// two signature forms each is shown, and still after a reconnect.
func TestPgOneApprovalRedeemsOnceAcrossConnections(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	open := func() *store.Postgres {
		p, err := store.OpenPostgres(ctx, dsn)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	conns := []*store.Postgres{open(), open()}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := approval.Keys{Signer: pgSigner{priv}, JWKS: pgSigner{priv}}

	for round := 0; round < 10; round++ {
		a, err := approval.Request(ctx, conns[0], "agent://acme.example/ops/bot1", "run-pg", []string{"t"}, map[string]any{"est_cost_usd": 10.0})
		if err != nil {
			t.Fatal(err)
		}
		_, tok, err := approval.DecideWith(ctx, conns[0], keys, a.ApprovalID, "grant", "key:test", "", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		p := strings.Split(tok, ".")
		sig, err := base64.RawURLEncoding.DecodeString(p[2])
		if err != nil {
			t.Fatal(err)
		}
		new(big.Int).Sub(elliptic.P256().Params().N, new(big.Int).SetBytes(sig[32:])).FillBytes(sig[32:])
		forms := []string{tok, p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(sig)}

		var wg sync.WaitGroup
		var mu sync.Mutex
		won := 0
		start := make(chan struct{})
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, err := keys.Redeem(ctx, conns[i%2], forms[(i/2)%2])
				if err != nil {
					t.Errorf("Redeem: %v", err)
				}
				if ok {
					mu.Lock()
					won++
					mu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		if won != 1 {
			t.Fatalf("round %d: %d redemptions, want exactly 1", round, won)
		}
		for _, f := range forms {
			if ok, err := keys.Redeem(ctx, open(), f); err != nil || ok {
				t.Fatalf("round %d: after a reconnect Redeem = %v, %v; want false, nil", round, ok, err)
			}
		}
	}
}

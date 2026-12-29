package store

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// keptGrant is a Grant and what became of it. A settled or purged one has no token.
type keptGrant struct {
	Grant
	state     string
	settledAt time.Time
	settledBy string
}

// status reads the state of k at now. A use claimed by the token itself, presented
// by hand, settles nothing here, so the claim is asked for.
func (m *Memory) status(k keptGrant, now time.Time) GrantStatus {
	st := GrantStatus{ApprovalID: k.ApprovalID, State: k.state, ExpiresAt: k.ExpiresAt, SettledAt: k.settledAt, SettledBy: k.settledBy}
	if st.State != "" {
		return st
	}
	_, used := m.redeemed[k.RedemptionKey]
	by, cancelled := m.cancelledBy[k.RedemptionKey]
	switch {
	case cancelled:
		st.State, st.SettledBy = GrantCancelled, by
	case used:
		st.State = GrantRedeemed
	case !k.ExpiresAt.After(now):
		st.State = GrantExpired
	default:
		st.State = GrantWaiting
	}
	return st
}

// WaitingGrants returns the unexpired grants under key that still hold a token.
func (m *Memory) WaitingGrants(_ context.Context, key string) ([]Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var out []Grant
	for _, k := range m.grants {
		if k.Key == key && k.Token != "" && k.ExpiresAt.After(now) {
			out = append(out, k.Grant)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ExpiresAt.Equal(out[j].ExpiresAt) {
			return out[i].ExpiresAt.Before(out[j].ExpiresAt)
		}
		return out[i].ApprovalID < out[j].ApprovalID
	})
	return out, nil
}

// SettleGrant records state once and drops the token.
func (m *Memory) SettleGrant(_ context.Context, id, state, by string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.grants[id]
	if !ok || k.state != "" {
		return nil
	}
	k.Token, k.state, k.settledBy, k.settledAt = "", state, by, at
	m.grants[id] = k
	return nil
}

func (m *Memory) GetGrant(_ context.Context, id string) (GrantStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.grants[id]
	if !ok {
		return GrantStatus{}, fmt.Errorf("%w: grant %s", ErrNotFound, id)
	}
	return m.status(k, m.now()), nil
}

func (m *Memory) ListGrants(_ context.Context, ids []string) ([]GrantStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	out := make([]GrantStatus, 0, len(ids))
	for _, id := range ids {
		if k, ok := m.grants[id]; ok {
			out = append(out, m.status(k, now))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ApprovalID < out[j].ApprovalID })
	return out, nil
}

// PurgeGrants drops the tokens nobody can use any more, and the rows a day past them.
func (m *Memory) PurgeGrants(_ context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var n int64
	for id, k := range m.grants {
		if !k.ExpiresAt.Add(GrantKeptFor).After(now) {
			if k.Token != "" {
				n++
			}
			delete(m.grants, id)
			continue
		}
		if k.Token != "" && m.status(k, now).State != GrantWaiting {
			k.Token = ""
			m.grants[id] = k
			n++
		}
	}
	return n, nil
}

func (m *Memory) TryRedeemAs(_ context.Context, key, by string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.claim(key) {
		return false, nil
	}
	m.cancelledBy[key] = by
	return true, nil
}

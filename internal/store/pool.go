package store

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// pingAfterIdle is the driver's own default: a connection unused for longer than
// this is pinged before it is handed out.
const pingAfterIdle = time.Second

// deathsSeen is where a connection keeps the count it was last compared with.
const deathsSeen = "wardryx.deaths_seen"

// poolHealth decides when a pooled connection is pinged before it is reused.
//
// The driver's default alone is not enough. A connection used less than a second
// ago is handed out unasked, so after a database restart every connection the
// pool still held would refuse one more call: a claim that was sent on a dead
// connection may have been recorded, and is never sent twice (invariant 44).
//
// So one death casts doubt on the rest: a connection that has not been asked since
// the latest death is pinged first, and dropped if it does not answer. The ping
// goes out before the statement, so nothing is repeated, and a pool in which
// nothing has died pays no extra round trip.
//
// It counts deaths and does not compare times: the driver reads its clock before it
// asks here, and a goroutine descheduled in between makes an old use look new.
type poolHealth struct {
	deaths atomic.Uint64
}

func (h *poolHealth) noteDeath() { h.deaths.Add(1) }

func (h *poolHealth) shouldPing(_ context.Context, p stdlib.ShouldPingParams) bool {
	deaths, data := h.deaths.Load(), p.Conn.PgConn().CustomData()
	seen, asked := data[deathsSeen].(uint64)
	data[deathsSeen] = deaths
	return p.IdleDuration > pingAfterIdle || !asked || seen != deaths
}

// TraceQueryStart is the half of pgx.QueryTracer this has no use for.
func (h *poolHealth) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

// TraceQueryEnd sees the end of every statement. A connection the driver closed
// under one has died, or was abandoned at a deadline, which cannot be told apart
// here and costs each of the others one ping.
func (h *poolHealth) TraceQueryEnd(_ context.Context, conn *pgx.Conn, _ pgx.TraceQueryEndData) {
	if conn.IsClosed() {
		h.noteDeath()
	}
}

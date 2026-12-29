//go:build integration

package store

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// breaker stands between the pool and Postgres. cut ends every connection there
// is and keeps accepting new ones, which is a database that restarted: it is back,
// and what the pool still holds is dead. mute delivers the
// next request and loses its reply, which is a write whose outcome the caller never
// learns; what follows it is answered.
type breaker struct {
	l     net.Listener
	mu    sync.Mutex
	conns []net.Conn
	mute  atomic.Bool
}

func throughBreaker(t *testing.T) (*Postgres, *breaker) {
	t.Helper()
	u, err := url.Parse(os.Getenv("DATABASE_URL"))
	if err != nil || u.Host == "" {
		t.Fatal("DATABASE_URL is not a postgres URL, so this measured nothing")
	}
	target := u.Host
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &breaker{l: l}
	go func() {
		for {
			down, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				_ = down.Close()
				continue
			}
			b.mu.Lock()
			b.conns = append(b.conns, down, up)
			b.mu.Unlock()
			go b.pipe(up, down, false)
			go b.pipe(down, up, true)
		}
	}()
	u.Host = l.Addr().String()
	p, err := OpenPostgres(context.Background(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close(); _ = l.Close(); b.cut() })
	return p, b
}

func (b *breaker) pipe(dst, src net.Conn, reply bool) {
	defer func() { _ = dst.Close(); _ = src.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if reply && n > 0 && b.mute.CompareAndSwap(true, false) {
			return
		}
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (b *breaker) cut() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		_ = c.Close()
	}
	b.conns = nil
}

// idle leaves n connections in the pool, each used a moment ago, as a burst does.
func idle(t *testing.T, p *Postgres, n int) {
	t.Helper()
	var held []*sql.Conn
	for range n {
		c, err := p.db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	for range 2 { // a connection's first reuse is always pinged; the second is not
		for _, c := range held {
			if _, err := c.ExecContext(context.Background(), "SELECT 1"); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range held {
			_ = c.Close()
		}
		held = held[:0]
		for range n {
			c, err := p.db.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, c)
		}
	}
	for _, c := range held {
		_ = c.Close()
	}
	if got := p.db.Stats().Idle; got != n {
		t.Fatalf("the pool holds %d idle connections, want %d", got, n)
	}
}

// After the database is back, one call may find out that a connection died. The
// connections that died with it are not handed to the calls after that one.
func TestPgOneDeadConnectionIsEnoughToDistrustTheRest(t *testing.T) {
	for _, found := range []struct {
		by   string
		call func(*Postgres, context.Context) error
	}{
		{"a claim", func(p *Postgres, ctx context.Context) error {
			_, err := p.TryRecordProof(ctx, "found-"+fmt.Sprint(time.Now().UnixNano()), time.Now().Add(time.Hour))
			return err
		}},
		{"a readiness ping", func(p *Postgres, ctx context.Context) error { return p.Ping(ctx) }},
	} {
		t.Run(found.by, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			p, b := throughBreaker(t)
			idle(t, p, 8)
			b.cut()
			if err := found.call(p, ctx); err != nil && !IsUnavailable(err) {
				t.Fatalf("the call that found the dead connection: %v, want an outage or an answer", err)
			}
			// All at once, so every connection the pool still holds is asked for.
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Go(func() {
					key := fmt.Sprintf("after-%d-%d", i, time.Now().UnixNano())
					fresh, err := p.TryRecordProof(ctx, key, time.Now().Add(time.Hour))
					if err != nil || !fresh {
						t.Errorf("claim %d with the database back: fresh %v, err %v, want a recorded claim", i+1, fresh, err)
					}
				})
			}
			wg.Wait()
		})
	}
}

// A claim whose reply was lost may have been recorded. It is reported as an outage
// and is not sent again: a second send would read its own row as somebody's replay.
func TestPgAClaimWithALostReplyIsNotRepeated(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, b := throughBreaker(t)
	key, until := fmt.Sprintf("lost-%d", time.Now().UnixNano()), time.Now().Add(time.Hour)
	// The statement is prepared on the connection first, so the reply that is lost
	// is the insert's own.
	for i := range 3 {
		if _, err := p.TryRecordProof(ctx, fmt.Sprintf("%s-%d", key, i), until); err != nil {
			t.Fatal(err)
		}
	}
	b.mute.Store(true)
	fresh, err := p.TryRecordProof(ctx, key, until)
	if b.mute.Load() {
		t.Fatal("no reply was lost, so this measured nothing")
	}
	if fresh || !IsUnavailable(err) {
		t.Fatalf("a claim whose reply was lost: fresh %v, err %v, want an outage", fresh, err)
	}
	if fresh, err = p.TryRecordProof(ctx, key, until); err != nil || fresh {
		t.Fatalf("the same claim afterwards: fresh %v, err %v, want it found recorded", fresh, err)
	}
}

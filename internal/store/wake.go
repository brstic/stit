package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Waker carries short signals between the replicas that share a store. A
// signal says "look again" and nothing else; one that is lost costs time, not
// correctness.
type Waker interface {
	// Announce tells every other replica.
	Announce(ctx context.Context, from, key string) error
	// Listen calls wake for every signal of others until ctx ends, and up when
	// the connection it listens on comes or goes.
	Listen(ctx context.Context, self string, wake func(key string), up func(bool))
}

const wakeChannel = "stit_wake"

// Announce implements Waker.
func (p *Postgres) Announce(ctx context.Context, from, key string) error {
	done, err := p.slot(ctx)
	if err != nil {
		return err
	}
	defer done()
	_, err = p.pool.Exec(ctx, `SELECT pg_notify($1, $2)`, wakeChannel, from+" "+key)
	return err
}

// Listen implements Waker. Its connection is its own, outside the pool. It
// does not work through a pooler that shares sessions (PgBouncer in
// transaction mode); up then never reports true.
func (p *Postgres) Listen(ctx context.Context, self string, wake func(key string), up func(bool)) {
	for ctx.Err() == nil {
		p.listen(ctx, self, wake, up)
		up(false)
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// probe is the key a listener sends to itself: a pooler accepts LISTEN and
// never delivers anything.
const probe = "?"

func (p *Postgres) listen(ctx context.Context, self string, wake func(key string), up func(bool)) {
	cfg := p.pool.Config().ConnConfig.Copy()
	cfg.RuntimeParams["application_name"] = "stit-signals"
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		conn.Close(c)
	}()
	if _, err := conn.Exec(ctx, "LISTEN "+wakeChannel); err != nil {
		return
	}
	for {
		// The probe also finds a connection that died without a word.
		if _, err := conn.Exec(ctx, `SELECT pg_notify($1, $2)`, wakeChannel, self+" "+probe); err != nil {
			return
		}
		alive := false
		until, cancel := context.WithTimeout(ctx, 5*time.Second)
		for {
			n, err := conn.WaitForNotification(until)
			if err != nil {
				break
			}
			from, key, _ := strings.Cut(n.Payload, " ")
			if key != probe {
				if from != self {
					wake(key)
				}
			} else if from == self && !alive {
				alive = true
				up(true)
			}
		}
		cancel()
		// Running into the timeout leaves the connection usable.
		if ctx.Err() != nil || !alive || conn.IsClosed() {
			return
		}
	}
}

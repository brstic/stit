package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"

	"github.com/jackc/pgx/v5"
)

// TempDatabase creates an empty, migrated database next to the one baseURL
// names and returns a store on it with a function that drops it. Tests that
// need fixed tenant names use it so that runs cannot see each other. The
// connecting role must be allowed to create databases.
func TempDatabase(ctx context.Context, baseURL string) (*Postgres, func(), error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, nil, err
	}
	var suffix [6]byte
	rand.Read(suffix[:])
	name := "stit_tmp_" + hex.EncodeToString(suffix[:])
	admin, err := pgx.Connect(ctx, baseURL)
	if err != nil {
		return nil, nil, err
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		return nil, nil, err
	}
	u.Path = "/" + name
	drop := func() {
		c, err := pgx.Connect(context.Background(), baseURL)
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	}
	p, err := OpenPostgres(ctx, u.String())
	if err != nil {
		drop()
		return nil, nil, err
	}
	if err := p.Migrate(ctx); err != nil {
		p.Close()
		drop()
		return nil, nil, err
	}
	return p, func() { p.Close(); drop() }, nil
}

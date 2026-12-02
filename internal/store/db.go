// Package store owns the SQLite database: connection setup, embedded
// migrations, and the sqlc-generated query layer (*_gen.go files).
//
// Regenerate queries with `make gen` after editing queries/*.sql or
// migrations/*.sql.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // pure-Go SQLite driver, registers "sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// DB bundles the connection pool with the generated queries.
type DB struct {
	*Queries
	SQL *sql.DB
}

// Open opens (creating if needed) the SQLite database at path with the
// pragmas Storeboard relies on. It does not run migrations; call Migrate.
func Open(path string) (*DB, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create data dir: %w", err)
		}
	}

	q := url.Values{}
	for _, p := range []string{
		"journal_mode(WAL)",
		"synchronous(NORMAL)",
		"foreign_keys(ON)",
		"busy_timeout(5000)",
	} {
		q.Add("_pragma", p)
	}
	// BEGIN IMMEDIATE avoids SQLITE_BUSY upgrade deadlocks between writers.
	q.Set("_txlock", "immediate")

	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	return &DB{Queries: New(db), SQL: db}, nil
}

// Migrate applies all pending migrations.
func (d *DB) Migrate(ctx context.Context) ([]*goose.MigrationResult, error) {
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return nil, err
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, d.SQL, sub)
	if err != nil {
		return nil, err
	}
	return p.Up(ctx)
}

// InTx runs fn inside a transaction, committing on success.
func (d *DB) InTx(ctx context.Context, fn func(q *Queries) error) error {
	tx, err := d.SQL.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if err := fn(d.Queries.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit()
}

// Close closes the pool.
func (d *DB) Close() error { return d.SQL.Close() }

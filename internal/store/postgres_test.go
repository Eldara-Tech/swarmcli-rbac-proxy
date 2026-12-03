// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

//go:build integration

package store

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"
)

func newTestPostgresStore(t *testing.T) *PostgresStore {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	s, err := NewPostgresStore(ctx, dbURL)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	// Clean tables before each test for isolation.
	if _, err := s.pool.Exec(ctx, "DELETE FROM users"); err != nil {
		t.Fatalf("truncate users: %v", err)
	}
	if _, err := s.pool.Exec(ctx, "DELETE FROM audit_log"); err != nil {
		t.Fatalf("truncate audit_log: %v", err)
	}
	if _, err := s.pool.Exec(ctx, "DELETE FROM role_bindings"); err != nil {
		t.Fatalf("truncate role_bindings: %v", err)
	}
	if _, err := s.pool.Exec(ctx, "DELETE FROM roles"); err != nil {
		t.Fatalf("truncate roles: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestPostgresStore_Contract(t *testing.T) {
	testUserStoreContract(t, func() UserStore { return newTestPostgresStore(t) })
}

func TestPostgresStore_AuditContract(t *testing.T) {
	testAuditStoreContract(t, func() AuditStore { return newTestPostgresStore(t) })
}

func TestPostgresStore_RBACContract(t *testing.T) {
	testRBACStoreContract(t, func() rbacTestStore { return newTestPostgresStore(t) })
}

func TestPostgresStore_BackupContract(t *testing.T) {
	testBackupStoreContract(t, func() BackupStore { return newTestPostgresStore(t) })
}

// TestPostgresStore_NilIssuedAtExpires simulates an in-place upgrade
// row: non-null onboard_token, NULL token_issued_at. Consume must fail
// closed with ErrTokenExpired once a positive TTL is configured.
func TestPostgresStore_NilIssuedAtExpires(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	if err := s.CreateUser(ctx, &User{Username: "legacy"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx,
		`UPDATE users SET onboard_token = $1, token_issued_at = NULL, updated_at = $2 WHERE username = $3`,
		"tok-nil-issued", time.Now().UTC(), "legacy",
	); err != nil {
		t.Fatal(err)
	}

	s.SetTokenTTL(time.Hour)
	if _, err := s.ConsumeOnboardToken(ctx, "tok-nil-issued"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired for NULL issued_at, got %v", err)
	}
	if err := s.SetOnboardToken(ctx, "legacy", "tok-nil-issued"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeOnboardToken(ctx, "tok-nil-issued"); err != nil {
		t.Fatalf("expected re-issued token to consume, got %v", err)
	}
}

func TestPostgresStore_SchemaCreated(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()

	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (
			SELECT FROM information_schema.tables
			WHERE table_name = 'users'
		)`).Scan(&exists)
	if err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("expected users table to exist")
	}
}

// TestNewPostgresStoreWithRetry_Success covers the happy path of the
// connection-wait wrapper against the real database (the fail/timeout paths run
// without a DB in postgres_retry_test.go).
func TestNewPostgresStoreWithRetry_Success(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	s, err := NewPostgresStoreWithRetry(context.Background(), dbURL, 30*time.Second)
	if err != nil {
		t.Fatalf("NewPostgresStoreWithRetry: %v", err)
	}
	s.Close()
}

func pgTestURL(t *testing.T) string {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	return dbURL
}

func pgSchemaVersionIn(t *testing.T, s *PostgresStore) int {
	t.Helper()
	var v int
	if err := s.pool.QueryRow(context.Background(), `SELECT MAX(version) FROM schema_version`).Scan(&v); err != nil {
		t.Fatalf("read schema_version: %v", err)
	}
	return v
}

// TestPostgresStore_RowOnlyRoleOpensWithoutDDL is #187: once the schema is at
// pgSchemaVersion, opening the store runs no DDL, so a role that may only read
// and write rows can run the proxy and the CLI.
func TestPostgresStore_RowOnlyRoleOpensWithoutDDL(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	dropRole := `DO $$ BEGIN IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rbac_rowonly') THEN
		DROP OWNED BY rbac_rowonly; DROP ROLE rbac_rowonly; END IF; END $$`
	for _, q := range []string{
		dropRole,
		`CREATE ROLE rbac_rowonly LOGIN PASSWORD 'rowonly'`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO rbac_rowonly`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() { _, _ = s.pool.Exec(ctx, dropRole) })

	u, err := url.Parse(pgTestURL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("rbac_rowonly", "rowonly")
	ro, err := NewPostgresStore(ctx, u.String())
	if err != nil {
		t.Fatalf("open as a row-only role: %v", err)
	}
	defer ro.Close()

	// The premise: this role cannot run the schema's DDL.
	if _, err := ro.pool.Exec(ctx, pgSchemaDDL[0]); err == nil {
		t.Fatal("row-only role ran CREATE TABLE; the test proves nothing")
	}
	if err := ro.CreateUser(ctx, &User{Username: "rowonly-user"}); err != nil {
		t.Fatalf("CreateUser as a row-only role: %v", err)
	}
	if _, err := ro.GetUserByUsername(ctx, "rowonly-user"); err != nil {
		t.Fatalf("GetUserByUsername as a row-only role: %v", err)
	}
}

// TestPostgresStore_UpgradesUnversionedDatabase opens a database written before
// schema_version existed, missing a column an early release lacked: the DDL runs
// and the version is recorded.
func TestPostgresStore_UpgradesUnversionedDatabase(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	// schema_version first: should this test stop half-way, the next open still
	// sees an unversioned database and restores the column.
	for _, q := range []string{
		`DROP TABLE schema_version`,
		`ALTER TABLE users DROP COLUMN token_issued_at`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	up, err := NewPostgresStore(ctx, pgTestURL(t))
	if err != nil {
		t.Fatalf("open unversioned database: %v", err)
	}
	defer up.Close()
	var n int
	if err := up.pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'users' AND column_name = 'token_issued_at'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("token_issued_at was not restored")
	}
	if v := pgSchemaVersionIn(t, up); v != pgSchemaVersion {
		t.Fatalf("schema_version = %d, want %d", v, pgSchemaVersion)
	}
}

// TestPostgresStore_ConcurrentFirstOpen opens an empty database from several
// processes at once, as the proxy, a bootstrap check and a CLI call can.
// Without the advisory lock, concurrent CREATE TABLE IF NOT EXISTS collide.
func TestPostgresStore_ConcurrentFirstOpen(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `DROP TABLE schema_version, role_bindings, roles, audit_log, users`); err != nil {
		t.Fatal(err)
	}

	dbURL := pgTestURL(t)
	const n = 8
	errs := make(chan error, n)
	for range n {
		go func() {
			st, err := NewPostgresStore(ctx, dbURL)
			if err == nil {
				st.Close()
			}
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Errorf("concurrent first open: %v", err)
		}
	}
	var rows int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM schema_version`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("schema_version has %d rows, want 1", rows)
	}
}

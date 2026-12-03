// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

//go:build integration

package store

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
	if err := s.pool.QueryRow(context.Background(), `SELECT MAX(version) FROM rbac_proxy_schema_version`).Scan(&v); err != nil {
		t.Fatalf("read rbac_proxy_schema_version: %v", err)
	}
	return v
}

// rowOnlyURL creates a role with the grants docs/configuration.md names for
// running between upgrades, and returns s's database URL logged in as it.
func rowOnlyURL(t *testing.T, s *PostgresStore) string {
	t.Helper()
	ctx := context.Background()
	dropRole := `DO $$ BEGIN IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'rbac_rowonly') THEN
		DROP OWNED BY rbac_rowonly; DROP ROLE rbac_rowonly; END IF; END $$`
	for _, q := range []string{
		dropRole,
		`CREATE ROLE rbac_rowonly LOGIN PASSWORD 'rowonly'`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON users, audit_log, roles, role_bindings TO rbac_rowonly`,
		`GRANT SELECT ON rbac_proxy_schema_version TO rbac_rowonly`,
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
	return u.String()
}

// TestPostgresStore_RowOnlyRoleOpensWithoutDDL is #187: once the schema is at
// pgSchemaVersion, opening the store runs no DDL, so a role that may only read
// and write rows can run the proxy and the CLI.
func TestPostgresStore_RowOnlyRoleOpensWithoutDDL(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	ro, err := NewPostgresStore(ctx, rowOnlyURL(t, s))
	if err != nil {
		t.Fatalf("open as a row-only role: %v", err)
	}
	defer ro.Close()

	// The premise: this role cannot run the schema's DDL. An ALTER, because
	// before PostgreSQL 15 anyone may CREATE in the public schema.
	if _, err := ro.pool.Exec(ctx, pgMigrations[0]); err == nil {
		t.Fatal("row-only role ran ALTER TABLE; the test proves nothing")
	}
	if err := ro.CreateUser(ctx, &User{Username: "rowonly-user"}); err != nil {
		t.Fatalf("CreateUser as a row-only role: %v", err)
	}
	if _, err := ro.GetUserByUsername(ctx, "rowonly-user"); err != nil {
		t.Fatalf("GetUserByUsername as a row-only role: %v", err)
	}
}

// waitFor polls countQuery until it returns a positive count, so a test can
// act once another session has reached a known point.
func waitFor(t *testing.T, s *PostgresStore, what, countQuery string, args ...any) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var n int
		if err := s.pool.QueryRow(context.Background(), countQuery, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// holdSchemaLock takes the schema upgrade lock on a connection of its own, as
// another process upgrading would. Closing the connection releases it.
func holdSchemaLock(t *testing.T, s *PostgresStore) *pgx.Conn {
	t.Helper()
	ctx := context.Background()
	pc, err := s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lock := pc.Hijack()
	t.Cleanup(func() { _ = lock.Close(ctx) })
	if _, err := lock.Exec(ctx, `SELECT pg_advisory_lock(`+pgSchemaLockKey+`)`); err != nil {
		t.Fatal(err)
	}
	return lock
}

// TestPostgresStore_CurrentOpenTakesNoLock: opening a database already at
// pgSchemaVersion must not wait for the schema lock, which a newer binary's
// upgrade may be holding.
func TestPostgresStore_CurrentOpenTakesNoLock(t *testing.T) {
	s := newTestPostgresStore(t)
	holdSchemaLock(t, s)

	openCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cur, err := NewPostgresStore(openCtx, pgTestURL(t))
	if err != nil {
		t.Fatalf("open while another session holds the schema lock: %v", err)
	}
	cur.Close()
}

// TestPostgresStore_UpgradeNeverQueuesOnTheServer: an upgrade start that
// finds the schema lock taken must not queue for it on the server. A queued
// pg_advisory_lock outlives a process that gives up and exits before pgx's
// cancel request goes out (the proxy does exactly that at its retry deadline);
// the server then grants it the lock once free, and it holds the lock for a
// session nobody uses. Seen through colima's port forwarding, which hides the
// client's close from the server, as the next upgrade waiting for good.
func TestPostgresStore_UpgradeNeverQueuesOnTheServer(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	holder := holdSchemaLock(t, s).PgConn().PID()
	if _, err := s.pool.Exec(ctx, `DROP TABLE rbac_proxy_schema_version`); err != nil {
		t.Fatal(err)
	}

	openCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dbURL := pgTestURL(t)
	opened := make(chan error, 1)
	go func() {
		st, err := NewPostgresStore(openCtx, dbURL)
		if err == nil {
			st.Close()
		}
		opened <- err
	}()
	waitFor(t, s, "the open to try for the schema lock",
		`SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%swarm-rbac-proxy.schema%' AND pid NOT IN (pg_backend_pid(), $1)`, holder)
	for range 10 {
		var queued int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`).Scan(&queued); err != nil {
			t.Fatal(err)
		}
		if queued > 0 {
			t.Fatal("the open is queued on the server for the schema lock")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := <-opened; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("open while the schema lock is held = %v, want the context deadline", err)
	}
}

// TestPostgresStore_WaiterRereadsVersionUnderLock: an open that found the
// database behind, then waited for the schema lock while another process
// upgraded it, must not run the DDL again. Shown with a row-only role, which
// fails if it tries.
func TestPostgresStore_WaiterRereadsVersionUnderLock(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	roURL := rowOnlyURL(t, s)

	lock := holdSchemaLock(t, s)
	if _, err := lock.Exec(ctx, `DROP TABLE rbac_proxy_schema_version`); err != nil {
		t.Fatal(err)
	}

	opened := make(chan error, 1)
	go func() {
		ro, err := NewPostgresStore(ctx, roURL)
		if err == nil {
			ro.Close()
		}
		opened <- err
	}()
	waitFor(t, s, "the open to poll the schema lock",
		`SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_try_advisory_lock(%'`)

	// Another process finishes the upgrade while the open waits.
	for _, q := range []string{
		pgSchemaVersionTable,
		`INSERT INTO rbac_proxy_schema_version (version) VALUES (` + strconv.Itoa(pgSchemaVersion) + `)`,
		`GRANT SELECT ON rbac_proxy_schema_version TO rbac_rowonly`,
	} {
		if _, err := lock.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := lock.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-opened; err != nil {
		t.Fatalf("open after another process upgraded: %v", err)
	}
}

// TestPostgresStore_UpgradeDoesNotDeadlockWithRestore: a Restore-shaped
// transaction locks audit_log, then users, while an upgrade start runs the
// DDL. Held in one transaction, the DDL's lock on users and its wait for
// audit_log formed a cycle (deadlock detected, 40P01).
func TestPostgresStore_UpgradeDoesNotDeadlockWithRestore(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `DROP TABLE rbac_proxy_schema_version`); err != nil {
		t.Fatal(err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM audit_log`); err != nil {
		t.Fatal(err)
	}

	dbURL := pgTestURL(t)
	opened := make(chan error, 1)
	go func() {
		up, err := NewPostgresStore(ctx, dbURL)
		if err == nil {
			up.Close()
		}
		opened <- err
	}()
	waitFor(t, s, "the upgrade to wait for audit_log",
		`SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype = 'relation'`)

	if _, err := tx.Exec(ctx, `DELETE FROM users`); err != nil {
		t.Fatalf("restore side: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("restore side: %v", err)
	}
	if err := <-opened; err != nil {
		t.Fatalf("upgrade side: %v", err)
	}
}

// TestPostgresStore_UpgradesUnversionedDatabase opens a database written before
// versioning, missing a column an early release lacked: the DDL runs
// and the version is recorded.
func TestPostgresStore_UpgradesUnversionedDatabase(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	// The version table first: should this test stop half-way, the next open still
	// sees an unversioned database and restores the column.
	for _, q := range []string{
		`DROP TABLE rbac_proxy_schema_version`,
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
		t.Fatalf("rbac_proxy_schema_version = %d, want %d", v, pgSchemaVersion)
	}
}

// TestPostgresStore_ConcurrentFirstOpen opens an empty database from several
// processes at once, as the proxy, a bootstrap check and a CLI call can.
// Without the advisory lock, concurrent CREATE TABLE IF NOT EXISTS collide.
func TestPostgresStore_ConcurrentFirstOpen(t *testing.T) {
	s := newTestPostgresStore(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `DROP TABLE rbac_proxy_schema_version, role_bindings, roles, audit_log, users`); err != nil {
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
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM rbac_proxy_schema_version`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("rbac_proxy_schema_version has %d rows, want 1", rows)
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	proxylog "swarm-rbac-proxy/internal/log"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func lPostgres() *proxylog.ProxyLogger { return proxylog.L().With("component", "store.postgres") }

const schema = `CREATE TABLE IF NOT EXISTS users (
    id                UUID PRIMARY KEY,
    username          TEXT NOT NULL UNIQUE,
    role              TEXT NOT NULL DEFAULT 'user',
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    onboard_token     TEXT,
    token_issued_at   TIMESTAMPTZ,
    token_consumed_at TIMESTAMPTZ
);`

const pgAuditSchema = `CREATE TABLE IF NOT EXISTS audit_log (
    id        UUID PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    resource  TEXT NOT NULL DEFAULT '',
    status    TEXT NOT NULL DEFAULT 'success',
    detail    TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT ''
);`

const pgAuditIndex = `CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp);`

// pgRBACSchema is one statement per entry: ensurePgSchema relies on each one
// committing on its own, and a multi-statement string runs as one transaction.
var pgRBACSchema = []string{
	`CREATE TABLE IF NOT EXISTS roles (
    id         UUID PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    rules      JSONB NOT NULL DEFAULT '[]',
    builtin    BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);`,
	`CREATE TABLE IF NOT EXISTS role_bindings (
    id         UUID PRIMARY KEY,
    username   TEXT NOT NULL,
    role_name  TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(username, role_name)
);`,
	`CREATE INDEX IF NOT EXISTS idx_role_bindings_username ON role_bindings(username);`,
}

var pgMigrations = []string{
	`ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user'`,
	`ALTER TABLE users ADD COLUMN IF NOT EXISTS onboard_token TEXT`,
	`ALTER TABLE users ADD COLUMN IF NOT EXISTS token_consumed_at TIMESTAMPTZ`,
	`ALTER TABLE users ADD COLUMN IF NOT EXISTS token_issued_at TIMESTAMPTZ`,
}

// pgSchemaVersion is the schema that pgSchemaDDL builds. A database recorded
// at it (or later) is opened without any DDL, so after a version's first start
// the proxy can run as a role that may only read and write rows (#187). Bump it
// with every change to the DDL; TestPgSchemaVersionTracksDDL checks for that.
// Keep changes additive: an older binary opens a newer database without DDL.
const pgSchemaVersion = 1

const pgSchemaVersionTable = `CREATE TABLE IF NOT EXISTS rbac_proxy_schema_version (
    version    INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);`

// pgSchemaDDL builds the schema in order, one statement per entry. Every
// statement is idempotent, so a database at any earlier version, including one
// from before versioning, runs all of it.
var pgSchemaDDL = append(append(append([]string{schema}, pgMigrations...), pgAuditSchema, pgAuditIndex), pgRBACSchema...)

// pgSchemaLockKey identifies the advisory lock that serialises schema
// upgrades across processes.
const pgSchemaLockKey = `hashtext('swarm-rbac-proxy.schema')`

// PostgresStore implements UserStore backed by PostgreSQL.
type PostgresStore struct {
	pool     *pgxpool.Pool
	ttlMu    sync.RWMutex
	tokenTTL time.Duration // 0 means disabled
}

// SetTokenTTL sets the onboarding-token TTL. Zero or negative disables
// expiry. Safe to call concurrently.
func (s *PostgresStore) SetTokenTTL(d time.Duration) {
	s.ttlMu.Lock()
	defer s.ttlMu.Unlock()
	s.tokenTTL = d
}

func (s *PostgresStore) getTokenTTL() time.Duration {
	s.ttlMu.RLock()
	defer s.ttlMu.RUnlock()
	return s.tokenTTL
}

// NewPostgresStore connects to PostgreSQL and ensures the schema exists.
func NewPostgresStore(ctx context.Context, connString string) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, connString)
	if err != nil {
		lPostgres().Errorw("connect failed", "error", err)
		return nil, err
	}
	if err := ensurePgSchema(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	lPostgres().Infow("store initialized")
	return &PostgresStore{pool: pool}, nil
}

// ensurePgSchema brings the database to pgSchemaVersion. At that version it
// only reads the version, taking no lock, so an up-to-date open never waits
// behind another process's upgrade. Otherwise it takes the pgSchemaLockKey
// lock, so that processes opening the same database at once (the proxy, a
// `swcproxy` call, a bootstrap check) upgrade it once, and runs the DDL one
// statement at a time. Each statement commits on its own, so no table lock
// spans two of them and none can deadlock against a multi-table transaction
// such as Restore. The version is recorded last; a run that stops part-way is
// finished by the next one.
func ensurePgSchema(ctx context.Context, pool *pgxpool.Pool) error {
	v, err := pgStoredSchemaVersion(ctx, pool)
	if err != nil || v >= pgSchemaVersion {
		return err
	}

	pc, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	// The lock belongs to the session, so the connection is closed rather than
	// returned to the pool, where the lock would outlive this call.
	c := pc.Hijack()
	defer func() { _ = c.Close(ctx) }()
	// Polled, because a blocking pg_advisory_lock goes on waiting on the server
	// when this process gives up and exits before pgx's cancel request goes
	// out, then takes the lock and holds it for a session nobody uses.
	for {
		var locked bool
		if err := c.QueryRow(ctx, `SELECT pg_try_advisory_lock(`+pgSchemaLockKey+`)`).Scan(&locked); err != nil {
			return err
		}
		if locked {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	if v, err = pgStoredSchemaVersion(ctx, c); err != nil || v >= pgSchemaVersion {
		return err // upgraded by another process while this one waited
	}
	for _, s := range append([]string{pgSchemaVersionTable}, pgSchemaDDL...) {
		if _, err := c.Exec(ctx, s); err != nil {
			lPostgres().Errorw("schema migration failed", "error", err, "sql", s)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "42501" { // insufficient_privilege
				return fmt.Errorf("migrate schema to version %d, which needs a role that can create and alter the tables, normally their owner: %w", pgSchemaVersion, err)
			}
			return fmt.Errorf("migrate schema to version %d: %w", pgSchemaVersion, err)
		}
	}
	if _, err := c.Exec(ctx, `INSERT INTO rbac_proxy_schema_version (version) VALUES ($1) ON CONFLICT DO NOTHING`, pgSchemaVersion); err != nil {
		return err
	}
	lPostgres().Infow("schema migrated", "from", v, "to", pgSchemaVersion)
	return nil
}

// pgStoredSchemaVersion reads the recorded schema version: 0 when there is
// none yet, on a fresh database or one written before versioning.
func pgStoredSchemaVersion(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (int, error) {
	var v int
	err := q.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM rbac_proxy_schema_version`).Scan(&v)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" { // undefined_table
		return 0, nil
	}
	if err != nil {
		lPostgres().Errorw("reading schema version failed", "error", err)
	}
	return v, err
}

// NewPostgresStoreWithRetry calls NewPostgresStore, retrying with exponential
// backoff (500ms → capped at 5s) until it succeeds or `timeout` elapses. It
// exists so the long-lived proxy survives a not-yet-ready database on a Swarm
// stack deploy (proxy and postgres start together) instead of crash-looping.
// timeout <= 0 means fail-fast — a single attempt, used by the CLI / migrate
// paths where an interactive operator prefers a crisp error.
func NewPostgresStoreWithRetry(ctx context.Context, connString string, timeout time.Duration) (*PostgresStore, error) {
	if timeout <= 0 {
		return NewPostgresStore(ctx, connString)
	}
	// A malformed DSN never becomes reachable — fail fast instead of retrying a
	// deterministic parse error for the whole timeout window.
	if _, err := pgxpool.ParseConfig(connString); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	const maxBackoff = 5 * time.Second
	backoff := 500 * time.Millisecond
	for attempt := 1; ; attempt++ {
		// Bound each attempt by the shared deadline: pgxpool connects lazily
		// inside NewPostgresStore (the first Exec), so against a black-holed host
		// a single attempt would otherwise block on the OS TCP timeout and
		// overrun `timeout` by minutes.
		attemptCtx, cancel := context.WithDeadline(ctx, deadline)
		s, err := NewPostgresStore(attemptCtx, connString)
		cancel()
		if err == nil {
			return s, nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, err
		}
		wait := backoff
		if wait > remaining {
			wait = remaining
		}
		lPostgres().Warnw("waiting for postgres", "attempt", attempt, "retry_in", wait, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		if backoff < maxBackoff {
			if backoff *= 2; backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// Close releases the connection pool.
func (s *PostgresStore) Close() {
	s.pool.Close()
}

func (s *PostgresStore) CreateUser(ctx context.Context, u *User) error {
	if u.Username == "" {
		return ErrUsernameRequired
	}

	id, err := newUUID()
	if err != nil {
		return err
	}

	if u.Role == "" {
		u.Role = "user"
	}
	now := time.Now().UTC()
	_, err = s.pool.Exec(ctx,
		`INSERT INTO users (id, username, role, enabled, created_at, updated_at)
		 VALUES ($1, $2, $3, true, $4, $5)`,
		id, u.Username, u.Role, now, now,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrUsernameExists
		}
		return err
	}

	u.ID = id
	u.Enabled = true
	u.CreatedAt = now
	u.UpdatedAt = now
	return nil
}

func (s *PostgresStore) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, username, role, enabled, created_at, updated_at FROM users WHERE username = $1`,
		username,
	)
	var u User
	if err := row.Scan(&u.ID, &u.Username, &u.Role, &u.Enabled, &u.CreatedAt, &u.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (s *PostgresStore) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, username, role, enabled, created_at, updated_at FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Enabled, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return users, nil
}

func (s *PostgresStore) DeleteUser(ctx context.Context, username string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM users WHERE username = $1`, username)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *PostgresStore) SetUserEnabled(ctx context.Context, username string, enabled bool) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE users SET enabled = $1, updated_at = $2 WHERE username = $3`,
		enabled, time.Now().UTC(), username,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *PostgresStore) SetUserRole(ctx context.Context, username string, role string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE users SET role = $1, updated_at = $2 WHERE username = $3`,
		role, time.Now().UTC(), username,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *PostgresStore) SetOnboardToken(ctx context.Context, username string, token string) error {
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx,
		`UPDATE users SET onboard_token = $1, token_issued_at = $2, token_consumed_at = NULL, updated_at = $2 WHERE username = $3`,
		token, now, username,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (s *PostgresStore) ConsumeOnboardToken(ctx context.Context, token string) (*User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	row := tx.QueryRow(ctx,
		`SELECT id, username, role, enabled, created_at, updated_at, token_issued_at, token_consumed_at
		 FROM users WHERE onboard_token = $1 FOR UPDATE`, token,
	)
	var u User
	var issuedAt, consumedAt *time.Time
	if err := row.Scan(&u.ID, &u.Username, &u.Role, &u.Enabled, &u.CreatedAt, &u.UpdatedAt, &issuedAt, &consumedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}
	if consumedAt != nil {
		return nil, ErrTokenConsumed
	}
	// Missing issued_at is treated as expired; only rows written before
	// this release carry NULL, and they must be re-issued via
	// `swcproxy user regenerate-token`.
	if ttl := s.getTokenTTL(); ttl > 0 {
		if issuedAt == nil || time.Since(*issuedAt) > ttl {
			return nil, ErrTokenExpired
		}
	}

	now := time.Now().UTC()
	if _, err := tx.Exec(ctx,
		`UPDATE users SET token_consumed_at = $1, updated_at = $1 WHERE id = $2`,
		now, u.ID,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	u.UpdatedAt = now
	u.TokenConsumedAt = &now
	u.TokenIssuedAt = issuedAt
	return &u, nil
}

func (s *PostgresStore) RecordAudit(ctx context.Context, e *AuditEntry) error {
	id, err := newUUID()
	if err != nil {
		return err
	}
	e.ID = id
	e.Timestamp = time.Now().UTC()
	_, err = s.pool.Exec(ctx,
		`INSERT INTO audit_log (id, timestamp, actor, action, resource, status, detail, source_ip)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		e.ID, e.Timestamp, e.Actor, string(e.Action),
		e.Resource, e.Status, e.Detail, e.SourceIP,
	)
	return err
}

func (s *PostgresStore) HasAuditEntry(ctx context.Context, action AuditAction, resource string) (bool, error) {
	var found bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM audit_log WHERE action = $1 AND resource = $2)`,
		string(action), resource).Scan(&found)
	return found, err
}

func (s *PostgresStore) ListAuditEntries(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, timestamp, actor, action, resource, status, detail, source_ip
		 FROM audit_log ORDER BY timestamp DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	entries := make([]AuditEntry, 0)
	for rows.Next() {
		var e AuditEntry
		var action string
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Actor, &action, &e.Resource, &e.Status, &e.Detail, &e.SourceIP); err != nil {
			return nil, err
		}
		e.Action = AuditAction(action)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *PostgresStore) CreateRole(ctx context.Context, r *Role) error {
	if r.Name == "" {
		return ErrRoleNameRequired
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	rulesJSON, err := json.Marshal(r.Rules)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err = s.pool.Exec(ctx,
		`INSERT INTO roles (id, name, rules, builtin, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $5)`,
		id, r.Name, string(rulesJSON), r.Builtin, now,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrRoleExists
		}
		return err
	}
	r.ID = id
	r.CreatedAt = now
	r.UpdatedAt = now
	return nil
}

func pgScanRole(scan func(...any) error) (*Role, error) {
	var r Role
	var rulesJSON []byte
	if err := scan(&r.ID, &r.Name, &rulesJSON, &r.Builtin, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rulesJSON, &r.Rules); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *PostgresStore) GetRole(ctx context.Context, name string) (*Role, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, name, rules, builtin, created_at, updated_at FROM roles WHERE name = $1`, name)
	r, err := pgScanRole(row.Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrRoleNotFound
		}
		return nil, err
	}
	return r, nil
}

func (s *PostgresStore) ListRoles(ctx context.Context) ([]Role, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, name, rules, builtin, created_at, updated_at FROM roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	roles := make([]Role, 0)
	for rows.Next() {
		r, err := pgScanRole(rows.Scan)
		if err != nil {
			return nil, err
		}
		roles = append(roles, *r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return roles, nil
}

func (s *PostgresStore) UpdateRole(ctx context.Context, r *Role) error {
	rulesJSON, err := json.Marshal(r.Rules)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx,
		`UPDATE roles SET rules = $1, updated_at = $2 WHERE name = $3`,
		string(rulesJSON), now, r.Name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrRoleNotFound
	}
	r.UpdatedAt = now
	return nil
}

func (s *PostgresStore) DeleteRole(ctx context.Context, name string) error {
	existing, err := s.GetRole(ctx, name)
	if err != nil {
		return err
	}
	if existing.Builtin {
		return ErrRoleBuiltin
	}
	var count int
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM role_bindings WHERE role_name = $1`, name).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return ErrRoleInUse
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM roles WHERE name = $1`, name)
	return err
}

func (s *PostgresStore) CreateBinding(ctx context.Context, b *RoleBinding) error {
	if _, err := s.GetRole(ctx, b.RoleName); err != nil {
		return err // ErrRoleNotFound if absent
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err = s.pool.Exec(ctx,
		`INSERT INTO role_bindings (id, username, role_name, created_at) VALUES ($1, $2, $3, $4)`,
		id, b.Username, b.RoleName, now)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrBindingExists
		}
		return err
	}
	b.ID = id
	b.CreatedAt = now
	return nil
}

func (s *PostgresStore) listBindingsWhere(ctx context.Context, where string, args ...any) ([]RoleBinding, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, username, role_name, created_at FROM role_bindings `+where+` ORDER BY created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	bindings := make([]RoleBinding, 0)
	for rows.Next() {
		var b RoleBinding
		if err := rows.Scan(&b.ID, &b.Username, &b.RoleName, &b.CreatedAt); err != nil {
			return nil, err
		}
		bindings = append(bindings, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return bindings, nil
}

func (s *PostgresStore) ListBindings(ctx context.Context) ([]RoleBinding, error) {
	return s.listBindingsWhere(ctx, "")
}

func (s *PostgresStore) ListBindingsForUser(ctx context.Context, username string) ([]RoleBinding, error) {
	return s.listBindingsWhere(ctx, "WHERE username = $1", username)
}

func (s *PostgresStore) DeleteBinding(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM role_bindings WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrBindingNotFound
	}
	return nil
}

func (s *PostgresStore) Export(ctx context.Context) (BackupData, error) {
	users, err := s.exportUsers(ctx)
	if err != nil {
		return BackupData{}, err
	}
	audit, err := s.exportAuditEntries(ctx)
	if err != nil {
		return BackupData{}, err
	}
	roles, err := s.ListRoles(ctx)
	if err != nil {
		return BackupData{}, err
	}
	bindings, err := s.ListBindings(ctx)
	if err != nil {
		return BackupData{}, err
	}
	return BackupData{Users: users, Audit: audit, Roles: roles, Bindings: bindings}, nil
}

func (s *PostgresStore) exportUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, username, role, enabled, created_at, updated_at,
		        onboard_token, token_issued_at, token_consumed_at
		 FROM users ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		var u User
		var token *string
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Enabled, &u.CreatedAt, &u.UpdatedAt,
			&token, &u.TokenIssuedAt, &u.TokenConsumedAt); err != nil {
			return nil, err
		}
		if token != nil {
			u.OnboardToken = *token
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return users, nil
}

func (s *PostgresStore) exportAuditEntries(ctx context.Context) ([]AuditEntry, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, timestamp, actor, action, resource, status, detail, source_ip
		 FROM audit_log ORDER BY timestamp, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	entries := make([]AuditEntry, 0)
	for rows.Next() {
		var e AuditEntry
		var action string
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Actor, &action, &e.Resource, &e.Status, &e.Detail, &e.SourceIP); err != nil {
			return nil, err
		}
		e.Action = AuditAction(action)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *PostgresStore) Restore(ctx context.Context, data BackupData, replace bool) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if replace {
		// Bindings reference roles/users by name; clear dependents first.
		for _, q := range []string{
			`DELETE FROM role_bindings`,
			`DELETE FROM roles`,
			`DELETE FROM audit_log`,
			`DELETE FROM users`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
	}

	for i := range data.Users {
		u := &data.Users[i]
		if _, err := tx.Exec(ctx,
			`INSERT INTO users (id, username, role, enabled, created_at, updated_at,
			                    onboard_token, token_issued_at, token_consumed_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			u.ID, u.Username, u.Role, u.Enabled, u.CreatedAt, u.UpdatedAt,
			pgNullStr(u.OnboardToken), u.TokenIssuedAt, u.TokenConsumedAt,
		); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrUsernameExists
			}
			return err
		}
	}
	for i := range data.Audit {
		e := &data.Audit[i]
		if _, err := tx.Exec(ctx,
			`INSERT INTO audit_log (id, timestamp, actor, action, resource, status, detail, source_ip)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			e.ID, e.Timestamp, e.Actor, string(e.Action),
			e.Resource, e.Status, e.Detail, e.SourceIP,
		); err != nil {
			return err
		}
	}
	for i := range data.Roles {
		r := &data.Roles[i]
		rulesJSON, err := json.Marshal(r.Rules)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO roles (id, name, rules, builtin, created_at, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6)`,
			r.ID, r.Name, string(rulesJSON), r.Builtin, r.CreatedAt, r.UpdatedAt,
		); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrRoleExists
			}
			return err
		}
	}
	for i := range data.Bindings {
		b := &data.Bindings[i]
		if _, err := tx.Exec(ctx,
			`INSERT INTO role_bindings (id, username, role_name, created_at) VALUES ($1, $2, $3, $4)`,
			b.ID, b.Username, b.RoleName, b.CreatedAt,
		); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrBindingExists
			}
			return err
		}
	}
	return tx.Commit(ctx)
}

// pgNullStr maps an empty string to a SQL NULL.
func pgNullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Ensure interface compliance.
var _ UserStore = (*PostgresStore)(nil)
var _ AuditStore = (*PostgresStore)(nil)
var _ RBACStore = (*PostgresStore)(nil)
var _ BackupStore = (*PostgresStore)(nil)

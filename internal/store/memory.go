// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package store

import (
	"context"
	"sort"
	"sync"
	"time"

	proxylog "swarm-rbac-proxy/internal/log"
)

func lMemory() *proxylog.ProxyLogger { return proxylog.L().With("component", "store.memory") }

// MemoryStore is an in-memory UserStore, AuditStore, and RBACStore for
// development and testing.
type MemoryStore struct {
	mu       sync.RWMutex
	users    map[string]User
	audit    []AuditEntry
	roles    map[string]Role        // keyed by name
	bindings map[string]RoleBinding // keyed by id
	tokenTTL time.Duration          // 0 means disabled
}

// NewMemoryStore creates a new in-memory store.
func NewMemoryStore() *MemoryStore {
	lMemory().Infow("store initialized")
	return &MemoryStore{
		users:    make(map[string]User),
		roles:    make(map[string]Role),
		bindings: make(map[string]RoleBinding),
	}
}

// SetTokenTTL sets the onboarding-token TTL. A zero or negative duration
// disables expiry. Safe to call concurrently; applies to subsequent
// ConsumeOnboardToken calls.
func (s *MemoryStore) SetTokenTTL(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenTTL = d
}

func (s *MemoryStore) CreateUser(_ context.Context, u *User) error {
	if u.Username == "" {
		return ErrUsernameRequired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.users {
		if existing.Username == u.Username {
			return ErrUsernameExists
		}
	}

	id, err := newUUID()
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	u.ID = id
	if u.Role == "" {
		u.Role = "user"
	}
	u.Enabled = true
	u.CreatedAt = now
	u.UpdatedAt = now

	s.users[id] = *u
	return nil
}

func (s *MemoryStore) DeleteUser(_ context.Context, username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, u := range s.users {
		if u.Username == username {
			delete(s.users, id)
			return nil
		}
	}
	return ErrUserNotFound
}

func (s *MemoryStore) SetUserEnabled(_ context.Context, username string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, u := range s.users {
		if u.Username == username {
			u.Enabled = enabled
			u.UpdatedAt = time.Now().UTC()
			s.users[id] = u
			return nil
		}
	}
	return ErrUserNotFound
}

func (s *MemoryStore) SetUserRole(_ context.Context, username string, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, u := range s.users {
		if u.Username == username {
			u.Role = role
			u.UpdatedAt = time.Now().UTC()
			s.users[id] = u
			return nil
		}
	}
	return ErrUserNotFound
}

func (s *MemoryStore) SetOnboardToken(_ context.Context, username string, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, u := range s.users {
		if u.Username == username {
			now := time.Now().UTC()
			u.OnboardToken = token
			u.TokenConsumedAt = nil
			issued := now
			u.TokenIssuedAt = &issued
			u.UpdatedAt = now
			s.users[id] = u
			return nil
		}
	}
	return ErrUserNotFound
}

func (s *MemoryStore) ConsumeOnboardToken(_ context.Context, token string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, u := range s.users {
		if u.OnboardToken == token {
			if u.TokenConsumedAt != nil {
				return nil, ErrTokenConsumed
			}
			// TTL check: a missing TokenIssuedAt is treated as expired —
			// only rows written before this release carry nil, and they
			// must be re-issued via `swcproxy user regenerate-token`.
			if s.tokenTTL > 0 {
				if u.TokenIssuedAt == nil || time.Since(*u.TokenIssuedAt) > s.tokenTTL {
					return nil, ErrTokenExpired
				}
			}
			now := time.Now().UTC()
			u.TokenConsumedAt = &now
			u.UpdatedAt = now
			s.users[id] = u
			cp := u
			return &cp, nil
		}
	}
	return nil, ErrTokenNotFound
}

func (s *MemoryStore) GetUserByUsername(_ context.Context, username string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.users {
		if u.Username == username {
			cp := u
			return &cp, nil
		}
	}
	return nil, ErrUserNotFound
}

func (s *MemoryStore) ListUsers(_ context.Context) ([]User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]User, 0, len(s.users))
	for _, u := range s.users {
		result = append(result, u)
	}
	return result, nil
}

func (s *MemoryStore) RecordAudit(_ context.Context, e *AuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, err := newUUID()
	if err != nil {
		return err
	}
	e.ID = id
	e.Timestamp = time.Now().UTC()
	s.audit = append(s.audit, *e)
	return nil
}

func (s *MemoryStore) ListAuditEntries(_ context.Context, limit int) ([]AuditEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	n := len(s.audit)
	if limit > 0 && limit < n {
		n = limit
	}
	result := make([]AuditEntry, n)
	for i := range n {
		result[i] = s.audit[len(s.audit)-1-i]
	}
	return result, nil
}

func (s *MemoryStore) HasAuditEntry(_ context.Context, action AuditAction, resource string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.audit {
		if e.Action == action && e.Resource == resource {
			return true, nil
		}
	}
	return false, nil
}

func (s *MemoryStore) CreateRole(_ context.Context, r *Role) error {
	if r.Name == "" {
		return ErrRoleNameRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.roles[r.Name]; ok {
		return ErrRoleExists
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	r.ID = id
	r.CreatedAt = now
	r.UpdatedAt = now
	s.roles[r.Name] = *r
	return nil
}

func (s *MemoryStore) GetRole(_ context.Context, name string) (*Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.roles[name]
	if !ok {
		return nil, ErrRoleNotFound
	}
	cp := r
	cp.Rules = append([]PermissionRule(nil), r.Rules...)
	return &cp, nil
}

func (s *MemoryStore) ListRoles(_ context.Context) ([]Role, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]Role, 0, len(s.roles))
	for _, r := range s.roles {
		cp := r
		cp.Rules = append([]PermissionRule(nil), r.Rules...)
		result = append(result, cp)
	}
	return result, nil
}

func (s *MemoryStore) UpdateRole(_ context.Context, r *Role) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.roles[r.Name]
	if !ok {
		return ErrRoleNotFound
	}
	existing.Rules = append([]PermissionRule(nil), r.Rules...)
	existing.UpdatedAt = time.Now().UTC()
	s.roles[r.Name] = existing
	r.ID = existing.ID
	r.Builtin = existing.Builtin
	r.CreatedAt = existing.CreatedAt
	r.UpdatedAt = existing.UpdatedAt
	return nil
}

func (s *MemoryStore) DeleteRole(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.roles[name]
	if !ok {
		return ErrRoleNotFound
	}
	if r.Builtin {
		return ErrRoleBuiltin
	}
	for _, b := range s.bindings {
		if b.RoleName == name {
			return ErrRoleInUse
		}
	}
	delete(s.roles, name)
	return nil
}

func (s *MemoryStore) CreateBinding(_ context.Context, b *RoleBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.roles[b.RoleName]; !ok {
		return ErrRoleNotFound
	}
	for _, existing := range s.bindings {
		if existing.Username == b.Username && existing.RoleName == b.RoleName {
			return ErrBindingExists
		}
	}
	id, err := newUUID()
	if err != nil {
		return err
	}
	b.ID = id
	b.CreatedAt = time.Now().UTC()
	s.bindings[id] = *b
	return nil
}

func (s *MemoryStore) ListBindings(_ context.Context) ([]RoleBinding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]RoleBinding, 0, len(s.bindings))
	for _, b := range s.bindings {
		result = append(result, b)
	}
	return result, nil
}

func (s *MemoryStore) ListBindingsForUser(_ context.Context, username string) ([]RoleBinding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]RoleBinding, 0)
	for _, b := range s.bindings {
		if b.Username == username {
			result = append(result, b)
		}
	}
	return result, nil
}

func (s *MemoryStore) DeleteBinding(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bindings[id]; !ok {
		return ErrBindingNotFound
	}
	delete(s.bindings, id)
	return nil
}

func (s *MemoryStore) Export(_ context.Context) (BackupData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	users := make([]User, 0, len(s.users))
	for _, u := range s.users {
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].CreatedAt.Equal(users[j].CreatedAt) {
			return users[i].ID < users[j].ID
		}
		return users[i].CreatedAt.Before(users[j].CreatedAt)
	})

	audit := make([]AuditEntry, len(s.audit))
	copy(audit, s.audit)
	sort.Slice(audit, func(i, j int) bool {
		if audit[i].Timestamp.Equal(audit[j].Timestamp) {
			return audit[i].ID < audit[j].ID
		}
		return audit[i].Timestamp.Before(audit[j].Timestamp)
	})

	roles := make([]Role, 0, len(s.roles))
	for _, r := range s.roles {
		roles = append(roles, r)
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })

	bindings := make([]RoleBinding, 0, len(s.bindings))
	for _, b := range s.bindings {
		bindings = append(bindings, b)
	}
	sort.Slice(bindings, func(i, j int) bool {
		if bindings[i].CreatedAt.Equal(bindings[j].CreatedAt) {
			return bindings[i].ID < bindings[j].ID
		}
		return bindings[i].CreatedAt.Before(bindings[j].CreatedAt)
	})

	return BackupData{Users: users, Audit: audit, Roles: roles, Bindings: bindings}, nil
}

// Restore builds the target state in locals and swaps it in under a single
// lock, so a uniqueness violation leaves the store untouched (matching the
// transactional SQL backends).
func (s *MemoryStore) Restore(_ context.Context, data BackupData, replace bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	users := make(map[string]User)
	roles := make(map[string]Role)
	bindings := make(map[string]RoleBinding)
	var audit []AuditEntry
	if !replace {
		for id, u := range s.users {
			users[id] = u
		}
		for n, r := range s.roles {
			roles[n] = r
		}
		for id, b := range s.bindings {
			bindings[id] = b
		}
		audit = append(audit, s.audit...)
	}

	usernames := make(map[string]bool, len(users))
	for _, u := range users {
		usernames[u.Username] = true
	}
	for i := range data.Users {
		u := data.Users[i]
		if usernames[u.Username] {
			return ErrUsernameExists
		}
		usernames[u.Username] = true
		users[u.ID] = u
	}

	audit = append(audit, data.Audit...)

	for i := range data.Roles {
		r := data.Roles[i]
		if _, ok := roles[r.Name]; ok {
			return ErrRoleExists
		}
		roles[r.Name] = r
	}

	bindingKeys := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		bindingKeys[b.Username+"\x00"+b.RoleName] = true
	}
	for i := range data.Bindings {
		b := data.Bindings[i]
		key := b.Username + "\x00" + b.RoleName
		if bindingKeys[key] {
			return ErrBindingExists
		}
		bindingKeys[key] = true
		bindings[b.ID] = b
	}

	s.users = users
	s.audit = audit
	s.roles = roles
	s.bindings = bindings
	return nil
}

// Ensure interface compliance.
var _ UserStore = (*MemoryStore)(nil)
var _ AuditStore = (*MemoryStore)(nil)
var _ RBACStore = (*MemoryStore)(nil)
var _ BackupStore = (*MemoryStore)(nil)

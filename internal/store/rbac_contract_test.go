// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// rbacTestStore is the union of interfaces the RBAC contract exercises. The
// lockout helpers need both UserStore and RBACStore, and MigrateAIGrant keeps
// its marker in the AuditStore; all production stores (memory, sqlite,
// postgres) satisfy all three.
type rbacTestStore interface {
	UserStore
	RBACStore
	AuditStore
}

// testRBACStoreContract exercises the full RBACStore contract plus the shared
// helpers (effective-permission resolution, seeding, migration, lockout). All
// store backends must pass.
func testRBACStoreContract(t *testing.T, newStore func() rbacTestStore) {
	t.Helper()
	ctx := context.Background()

	viewerRule := PermissionRule{Resources: []string{ResourceServices}, Verbs: []string{VerbGet, VerbList}}

	t.Run("CreateGetList", func(t *testing.T) {
		s := newStore()
		r := &Role{Name: "viewer", Rules: []PermissionRule{viewerRule}}
		if err := s.CreateRole(ctx, r); err != nil {
			t.Fatalf("CreateRole: %v", err)
		}
		if r.ID == "" || r.CreatedAt.IsZero() || r.UpdatedAt.IsZero() {
			t.Fatal("expected ID/CreatedAt/UpdatedAt to be set")
		}
		got, err := s.GetRole(ctx, "viewer")
		if err != nil {
			t.Fatalf("GetRole: %v", err)
		}
		if len(got.Rules) != 1 || got.Rules[0].Resources[0] != ResourceServices {
			t.Fatalf("rules not round-tripped: %+v", got.Rules)
		}
		roles, err := s.ListRoles(ctx)
		if err != nil {
			t.Fatalf("ListRoles: %v", err)
		}
		if len(roles) != 1 {
			t.Fatalf("got %d roles, want 1", len(roles))
		}
	})

	t.Run("CreateDuplicate", func(t *testing.T) {
		s := newStore()
		if err := s.CreateRole(ctx, &Role{Name: "dup"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateRole(ctx, &Role{Name: "dup"}); !errors.Is(err, ErrRoleExists) {
			t.Fatalf("got %v, want ErrRoleExists", err)
		}
	})

	t.Run("CreateEmptyName", func(t *testing.T) {
		s := newStore()
		if err := s.CreateRole(ctx, &Role{Name: ""}); !errors.Is(err, ErrRoleNameRequired) {
			t.Fatalf("got %v, want ErrRoleNameRequired", err)
		}
	})

	t.Run("GetNotFound", func(t *testing.T) {
		s := newStore()
		if _, err := s.GetRole(ctx, "nope"); !errors.Is(err, ErrRoleNotFound) {
			t.Fatalf("got %v, want ErrRoleNotFound", err)
		}
	})

	t.Run("UpdateRole", func(t *testing.T) {
		s := newStore()
		if err := s.CreateRole(ctx, &Role{Name: "r", Rules: []PermissionRule{viewerRule}}); err != nil {
			t.Fatal(err)
		}
		newRules := []PermissionRule{{Resources: []string{ResourceServices}, Verbs: []string{VerbGet, VerbList, VerbCreate}}}
		if err := s.UpdateRole(ctx, &Role{Name: "r", Rules: newRules}); err != nil {
			t.Fatalf("UpdateRole: %v", err)
		}
		got, _ := s.GetRole(ctx, "r")
		if len(got.Rules[0].Verbs) != 3 {
			t.Fatalf("update not persisted: %+v", got.Rules)
		}
	})

	t.Run("UpdateNotFound", func(t *testing.T) {
		s := newStore()
		if err := s.UpdateRole(ctx, &Role{Name: "ghost"}); !errors.Is(err, ErrRoleNotFound) {
			t.Fatalf("got %v, want ErrRoleNotFound", err)
		}
	})

	t.Run("DeleteBuiltin", func(t *testing.T) {
		s := newStore()
		if err := s.CreateRole(ctx, &Role{Name: "admin", Builtin: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteRole(ctx, "admin"); !errors.Is(err, ErrRoleBuiltin) {
			t.Fatalf("got %v, want ErrRoleBuiltin", err)
		}
	})

	t.Run("DeleteInUse", func(t *testing.T) {
		s := newStore()
		if err := s.CreateRole(ctx, &Role{Name: "used"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateBinding(ctx, &RoleBinding{Username: "alice", RoleName: "used"}); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteRole(ctx, "used"); !errors.Is(err, ErrRoleInUse) {
			t.Fatalf("got %v, want ErrRoleInUse", err)
		}
	})

	t.Run("DeleteRoleSuccess", func(t *testing.T) {
		s := newStore()
		if err := s.CreateRole(ctx, &Role{Name: "tmp"}); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteRole(ctx, "tmp"); err != nil {
			t.Fatalf("DeleteRole: %v", err)
		}
		if _, err := s.GetRole(ctx, "tmp"); !errors.Is(err, ErrRoleNotFound) {
			t.Fatalf("got %v, want ErrRoleNotFound after delete", err)
		}
	})

	t.Run("CreateBindingRoleNotFound", func(t *testing.T) {
		s := newStore()
		if err := s.CreateBinding(ctx, &RoleBinding{Username: "x", RoleName: "absent"}); !errors.Is(err, ErrRoleNotFound) {
			t.Fatalf("got %v, want ErrRoleNotFound", err)
		}
	})

	t.Run("CreateBindingDuplicate", func(t *testing.T) {
		s := newStore()
		if err := s.CreateRole(ctx, &Role{Name: "r"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateBinding(ctx, &RoleBinding{Username: "u", RoleName: "r"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateBinding(ctx, &RoleBinding{Username: "u", RoleName: "r"}); !errors.Is(err, ErrBindingExists) {
			t.Fatalf("got %v, want ErrBindingExists", err)
		}
	})

	t.Run("ListBindingsForUser", func(t *testing.T) {
		s := newStore()
		_ = s.CreateRole(ctx, &Role{Name: "r1"})
		_ = s.CreateRole(ctx, &Role{Name: "r2"})
		_ = s.CreateBinding(ctx, &RoleBinding{Username: "alice", RoleName: "r1"})
		_ = s.CreateBinding(ctx, &RoleBinding{Username: "alice", RoleName: "r2"})
		_ = s.CreateBinding(ctx, &RoleBinding{Username: "bob", RoleName: "r1"})
		alice, err := s.ListBindingsForUser(ctx, "alice")
		if err != nil {
			t.Fatal(err)
		}
		if len(alice) != 2 {
			t.Fatalf("got %d bindings for alice, want 2", len(alice))
		}
		all, _ := s.ListBindings(ctx)
		if len(all) != 3 {
			t.Fatalf("got %d total bindings, want 3", len(all))
		}
	})

	t.Run("DeleteBinding", func(t *testing.T) {
		s := newStore()
		_ = s.CreateRole(ctx, &Role{Name: "r"})
		b := &RoleBinding{Username: "u", RoleName: "r"}
		_ = s.CreateBinding(ctx, b)
		if err := s.DeleteBinding(ctx, b.ID); err != nil {
			t.Fatalf("DeleteBinding: %v", err)
		}
		if err := s.DeleteBinding(ctx, b.ID); !errors.Is(err, ErrBindingNotFound) {
			t.Fatalf("got %v, want ErrBindingNotFound", err)
		}
	})

	t.Run("EffectivePermissionsUnion", func(t *testing.T) {
		s := newStore()
		_ = s.CreateRole(ctx, &Role{Name: "a", Rules: []PermissionRule{
			{Resources: []string{ResourceServices}, Verbs: []string{VerbGet}},
		}})
		_ = s.CreateRole(ctx, &Role{Name: "b", Rules: []PermissionRule{
			{Resources: []string{ResourceVolumes}, Verbs: []string{VerbList}},
		}})
		_ = s.CreateBinding(ctx, &RoleBinding{Username: "u", RoleName: "a"})
		_ = s.CreateBinding(ctx, &RoleBinding{Username: "u", RoleName: "b"})
		eff, err := GetEffectivePermissions(ctx, s, "u")
		if err != nil {
			t.Fatal(err)
		}
		if !eff.Allows([]string{ResourceServices}, VerbGet) {
			t.Error("expected services:get allowed")
		}
		if !eff.Allows([]string{ResourceVolumes}, VerbList) {
			t.Error("expected volumes:list allowed")
		}
		if eff.Allows([]string{ResourceSecrets}, VerbGet) {
			t.Error("did not expect secrets:get allowed")
		}
	})

	t.Run("Seed_Idempotent_PreservesEdits", func(t *testing.T) {
		s := newStore()
		if err := SeedDefaultRoles(ctx, s); err != nil {
			t.Fatalf("SeedDefaultRoles: %v", err)
		}
		roles, _ := s.ListRoles(ctx)
		if len(roles) != len(DefaultRoles()) {
			t.Fatalf("got %d seeded roles, want %d", len(roles), len(DefaultRoles()))
		}
		// Edit the viewer role, then re-seed: the edit must survive.
		edited := []PermissionRule{{Resources: []string{ResourceSecrets}, Verbs: []string{VerbGet}}}
		if err := s.UpdateRole(ctx, &Role{Name: RoleViewer, Rules: edited}); err != nil {
			t.Fatal(err)
		}
		if err := SeedDefaultRoles(ctx, s); err != nil {
			t.Fatal(err)
		}
		got, _ := s.GetRole(ctx, RoleViewer)
		if len(got.Rules) != 1 || got.Rules[0].Resources[0] != ResourceSecrets {
			t.Fatalf("re-seed clobbered admin edit: %+v", got.Rules)
		}
	})

	t.Run("Seed_AddsResponderToExistingStore", func(t *testing.T) {
		s := newStore()
		// A store seeded before responder existed, with one built-in customised.
		roles := DefaultRoles()
		for i := range roles {
			if roles[i].Name == RoleResponder {
				continue
			}
			if err := s.CreateRole(ctx, &roles[i]); err != nil {
				t.Fatal(err)
			}
		}
		edited := []PermissionRule{{Resources: []string{ResourceSecrets}, Verbs: []string{VerbGet}}}
		if err := s.UpdateRole(ctx, &Role{Name: RoleOperator, Rules: edited}); err != nil {
			t.Fatal(err)
		}
		if err := SeedDefaultRoles(ctx, s); err != nil {
			t.Fatalf("SeedDefaultRoles: %v", err)
		}
		got, err := s.GetRole(ctx, RoleResponder)
		if err != nil {
			t.Fatalf("responder not seeded: %v", err)
		}
		if !got.Builtin || !reflect.DeepEqual(got.Rules, defaultRole(t, RoleResponder).Rules) {
			t.Errorf("responder = %+v, want the builtin default", got)
		}
		if op, _ := s.GetRole(ctx, RoleOperator); !reflect.DeepEqual(op.Rules, edited) {
			t.Errorf("operator edit clobbered: %+v", op.Rules)
		}
	})

	// preAI seeds the built-in roles as a release before ResourceAI did: the
	// defaults without the ai rule. Like seeding, it skips a name already taken.
	preAI := func(t *testing.T, s rbacTestStore) {
		t.Helper()
		for _, r := range DefaultRoles() {
			var rules []PermissionRule
			for _, rule := range r.Rules {
				if !reflect.DeepEqual(rule, aiDiagnoseRule()) {
					rules = append(rules, rule)
				}
			}
			r.Rules = rules
			if err := s.CreateRole(ctx, &r); err != nil && !errors.Is(err, ErrRoleExists) {
				t.Fatal(err)
			}
		}
	}
	migrate := func(t *testing.T, s rbacTestStore) {
		t.Helper()
		if err := MigrateAIGrant(ctx, s, s); err != nil {
			t.Fatalf("MigrateAIGrant: %v", err)
		}
	}
	rulesOf := func(t *testing.T, s rbacTestStore, name string) []PermissionRule {
		t.Helper()
		r, err := s.GetRole(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return r.Rules
	}
	markers := func(t *testing.T, s rbacTestStore) []AuditEntry {
		t.Helper()
		entries, err := s.ListAuditEntries(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		var out []AuditEntry
		for _, e := range entries {
			if e.Action == AuditRoleMigrated {
				out = append(out, e)
			}
		}
		return out
	}

	t.Run("MigrateAIGrant_FreshStoreChangesNothing", func(t *testing.T) {
		s := newStore()
		if err := SeedDefaultRoles(ctx, s); err != nil {
			t.Fatal(err)
		}
		migrate(t, s)
		for _, r := range DefaultRoles() {
			if got := rulesOf(t, s, r.Name); !reflect.DeepEqual(got, r.Rules) {
				t.Errorf("%s = %+v, want the default %+v", r.Name, got, r.Rules)
			}
		}
		m := markers(t, s)
		if len(m) != 1 || m[0].Resource != aiGrantMigration || m[0].Actor != "system" ||
			m[0].Detail != "no built-in role needed ai: get, create" {
			t.Errorf("markers = %+v, want one recording no change", m)
		}
	})

	t.Run("MigrateAIGrant_GrantsRolesSeededBeforeIt", func(t *testing.T) {
		s := newStore()
		preAI(t, s)
		// One built-in customised by an admin; the grant is appended to it too.
		edited := []PermissionRule{{Resources: []string{ResourceSecrets}, Verbs: []string{VerbGet}}}
		if err := s.UpdateRole(ctx, &Role{Name: RoleOperator, Rules: edited}); err != nil {
			t.Fatal(err)
		}
		migrate(t, s)

		for _, name := range []string{RoleViewer, RoleResponder} {
			if got := rulesOf(t, s, name); !reflect.DeepEqual(got, defaultRole(t, name).Rules) {
				t.Errorf("%s = %+v, want the default", name, got)
			}
		}
		if got, want := rulesOf(t, s, RoleOperator), append(edited, aiDiagnoseRule()); !reflect.DeepEqual(got, want) {
			t.Errorf("operator = %+v, want its edit plus the ai rule %+v", got, want)
		}
		if got := rulesOf(t, s, RoleAdmin); !reflect.DeepEqual(got, defaultRole(t, RoleAdmin).Rules) {
			t.Errorf("admin = %+v, want untouched", got)
		}
		m := markers(t, s)
		if len(m) != 1 || m[0].Detail != "granted ai: get, create to viewer, responder, operator" {
			t.Errorf("markers = %+v, want one naming the three roles", m)
		}
	})

	t.Run("MigrateAIGrant_LeavesCustomAndCoveringRoles", func(t *testing.T) {
		s := newStore()
		// A custom role holding a built-in name keeps its own rules, and a
		// built-in whose rules already allow ai create is not given a second rule.
		custom := []PermissionRule{{Resources: []string{ResourceServices}, Verbs: []string{VerbGet}}}
		if err := s.CreateRole(ctx, &Role{Name: RoleViewer, Rules: custom}); err != nil {
			t.Fatal(err)
		}
		preAI(t, s)
		covering := []PermissionRule{{Resources: []string{ResourceAll}, Verbs: []string{VerbCreate}}}
		if err := s.UpdateRole(ctx, &Role{Name: RoleResponder, Rules: covering}); err != nil {
			t.Fatal(err)
		}
		migrate(t, s)

		if got := rulesOf(t, s, RoleViewer); !reflect.DeepEqual(got, custom) {
			t.Errorf("custom viewer = %+v, want %+v", got, custom)
		}
		if got := rulesOf(t, s, RoleResponder); !reflect.DeepEqual(got, covering) {
			t.Errorf("responder = %+v, want %+v", got, covering)
		}
		if m := markers(t, s); len(m) != 1 || m[0].Detail != "granted ai: get, create to operator" {
			t.Errorf("markers = %+v, want one naming operator", m)
		}
	})

	t.Run("MigrateAIGrant_RunsOnceAndKeepsARemoval", func(t *testing.T) {
		s := newStore()
		preAI(t, s)
		migrate(t, s)
		migrate(t, s)
		if got := rulesOf(t, s, RoleViewer); !reflect.DeepEqual(got, defaultRole(t, RoleViewer).Rules) {
			t.Errorf("viewer after two runs = %+v, want the default once", got)
		}
		if m := markers(t, s); len(m) != 1 {
			t.Errorf("got %d markers after two runs, want 1", len(m))
		}

		// An admin takes the grant back; later starts must not restore it.
		withoutAI := []PermissionRule{defaultRole(t, RoleViewer).Rules[0]}
		if err := s.UpdateRole(ctx, &Role{Name: RoleViewer, Rules: withoutAI}); err != nil {
			t.Fatal(err)
		}
		migrate(t, s)
		if got := rulesOf(t, s, RoleViewer); !reflect.DeepEqual(got, withoutAI) {
			t.Errorf("viewer = %+v, want the admin's removal kept", got)
		}
	})

	t.Run("ShadowedBuiltins_NamesACustomRoleHoldingABuiltinName", func(t *testing.T) {
		s := newStore()
		// An admin made their own "responder" before the built-in existed.
		custom := &Role{Name: RoleResponder, Rules: []PermissionRule{{Resources: []string{ResourceExec}, Verbs: []string{VerbCreate}}}}
		if err := s.CreateRole(ctx, custom); err != nil {
			t.Fatal(err)
		}
		if err := SeedDefaultRoles(ctx, s); err != nil {
			t.Fatalf("SeedDefaultRoles: %v", err)
		}
		got, err := ShadowedBuiltins(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, []string{RoleResponder}) {
			t.Errorf("ShadowedBuiltins = %v, want [responder]", got)
		}

		clean := newStore()
		_ = SeedDefaultRoles(ctx, clean)
		if got, _ := ShadowedBuiltins(ctx, clean); len(got) != 0 {
			t.Errorf("a freshly seeded store shadows %v", got)
		}
	})

	t.Run("MigrateLegacyRoles_RebindsByUserRole", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		want := map[string]string{}
		for _, tc := range []struct{ user, role, binding string }{
			{"adm", RoleAdmin, RoleAdmin},
			{"op", RoleOperator, RoleOperator},
			{"resp", RoleResponder, RoleResponder},
			{"view", RoleViewer, RoleViewer},
			{"legacy", "user", RoleOperator},
		} {
			if _, err := CreateUserWithBinding(ctx, s, s, tc.user, tc.role); err != nil {
				t.Fatal(err)
			}
			// Remove every binding, as DELETE /api/v1/bindings/{id} can.
			bs, _ := s.ListBindingsForUser(ctx, tc.user)
			for _, b := range bs {
				if err := s.DeleteBinding(ctx, b.ID); err != nil {
					t.Fatal(err)
				}
			}
			want[tc.user] = tc.binding
		}
		if err := MigrateLegacyRoles(ctx, s, s); err != nil {
			t.Fatalf("MigrateLegacyRoles: %v", err)
		}
		for user, role := range want {
			if bs, _ := s.ListBindingsForUser(ctx, user); len(bs) != 1 || bs[0].RoleName != role {
				t.Errorf("%s re-bound to %+v, want [%s]", user, bs, role)
			}
		}
	})

	t.Run("MigrateLegacyRoles", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		if err := s.CreateUser(ctx, &User{Username: "adm", Role: "admin"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateUser(ctx, &User{Username: "usr", Role: "user"}); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLegacyRoles(ctx, s, s); err != nil {
			t.Fatalf("MigrateLegacyRoles: %v", err)
		}
		admBindings, _ := s.ListBindingsForUser(ctx, "adm")
		if len(admBindings) != 1 || admBindings[0].RoleName != RoleAdmin {
			t.Fatalf("admin user not bound to admin role: %+v", admBindings)
		}
		usrBindings, _ := s.ListBindingsForUser(ctx, "usr")
		if len(usrBindings) != 1 || usrBindings[0].RoleName != RoleOperator {
			t.Fatalf("user not bound to operator role: %+v", usrBindings)
		}
		// Idempotent: running again adds no bindings.
		if err := MigrateLegacyRoles(ctx, s, s); err != nil {
			t.Fatal(err)
		}
		again, _ := s.ListBindingsForUser(ctx, "adm")
		if len(again) != 1 {
			t.Fatalf("migration not idempotent: %d bindings", len(again))
		}
	})

	t.Run("Lockout_DeleteLastAdminBinding", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		_ = s.CreateUser(ctx, &User{Username: "root", Role: "admin"})
		_ = MigrateLegacyRoles(ctx, s, s)
		bindings, _ := s.ListBindingsForUser(ctx, "root")
		if err := DeleteBindingChecked(ctx, s, s, bindings[0].ID); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("got %v, want ErrLastAdmin", err)
		}
		// With a second admin, deleting the first is allowed.
		_ = s.CreateUser(ctx, &User{Username: "root2", Role: "admin"})
		_ = MigrateLegacyRoles(ctx, s, s)
		if err := DeleteBindingChecked(ctx, s, s, bindings[0].ID); err != nil {
			t.Fatalf("expected delete to succeed with a second admin, got %v", err)
		}
	})

	t.Run("Lockout_UpdateStripsLastAdmin", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		_ = s.CreateUser(ctx, &User{Username: "root", Role: "admin"})
		_ = MigrateLegacyRoles(ctx, s, s)
		// Stripping admin's wildcard rule would leave no admin.
		downgrade := &Role{Name: RoleAdmin, Rules: []PermissionRule{viewerRule}}
		if err := UpdateRoleChecked(ctx, s, s, downgrade); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("got %v, want ErrLastAdmin", err)
		}
	})

	t.Run("CreateUserWithBinding_SyncsRole", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		if _, err := CreateUserWithBinding(ctx, s, s, "alice", RoleAdmin); err != nil {
			t.Fatalf("CreateUserWithBinding: %v", err)
		}
		bindings, _ := s.ListBindingsForUser(ctx, "alice")
		if len(bindings) != 1 || bindings[0].RoleName != RoleAdmin {
			t.Fatalf("bindings = %+v, want [admin]", bindings)
		}
		isAdmin, err := UserIsAdmin(ctx, s, "alice")
		if err != nil || !isAdmin {
			t.Fatalf("UserIsAdmin = %v, %v; want true", isAdmin, err)
		}
		// A non-admin (legacy "user") binds to operator.
		if _, err := CreateUserWithBinding(ctx, s, s, "bob", "user"); err != nil {
			t.Fatal(err)
		}
		bb, _ := s.ListBindingsForUser(ctx, "bob")
		if len(bb) != 1 || bb[0].RoleName != RoleOperator {
			t.Fatalf("bob bindings = %+v, want [operator]", bb)
		}
	})

	t.Run("DeleteUserChecked_CascadesAndGuardsLastAdmin", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		_, _ = CreateUserWithBinding(ctx, s, s, "root", RoleAdmin)
		// Deleting the only admin is refused.
		if err := DeleteUserChecked(ctx, s, s, "root"); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("got %v, want ErrLastAdmin", err)
		}
		// A non-admin deletes cleanly and its binding is cascaded.
		_, _ = CreateUserWithBinding(ctx, s, s, "carol", RoleOperator)
		if err := DeleteUserChecked(ctx, s, s, "carol"); err != nil {
			t.Fatalf("delete carol: %v", err)
		}
		if bs, _ := s.ListBindingsForUser(ctx, "carol"); len(bs) != 0 {
			t.Fatalf("carol bindings after delete = %+v, want none", bs)
		}
	})

	t.Run("SetUserEnabledChecked_GuardsLastAdmin", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		_, _ = CreateUserWithBinding(ctx, s, s, "root", RoleAdmin)
		if err := SetUserEnabledChecked(ctx, s, s, "root", false); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("got %v, want ErrLastAdmin", err)
		}
		// Second admin present: disabling the first is allowed.
		_, _ = CreateUserWithBinding(ctx, s, s, "root2", RoleAdmin)
		if err := SetUserEnabledChecked(ctx, s, s, "root", false); err != nil {
			t.Fatalf("disable with second admin: %v", err)
		}
	})

	t.Run("SetUserRoleChecked_SyncsAndGuardsLastAdmin", func(t *testing.T) {
		s := newStore()
		_ = SeedDefaultRoles(ctx, s)
		_, _ = CreateUserWithBinding(ctx, s, s, "root", RoleAdmin)
		// Demoting the only admin is refused.
		if err := SetUserRoleChecked(ctx, s, s, "root", RoleOperator); !errors.Is(err, ErrLastAdmin) {
			t.Fatalf("got %v, want ErrLastAdmin", err)
		}
		// Promote an operator to admin: User.Role and the binding both update.
		_, _ = CreateUserWithBinding(ctx, s, s, "dave", RoleOperator)
		if err := SetUserRoleChecked(ctx, s, s, "dave", RoleAdmin); err != nil {
			t.Fatalf("promote dave: %v", err)
		}
		u, _ := s.GetUserByUsername(ctx, "dave")
		if u.Role != RoleAdmin {
			t.Errorf("User.Role = %q, want admin", u.Role)
		}
		bs, _ := s.ListBindingsForUser(ctx, "dave")
		if len(bs) != 1 || bs[0].RoleName != RoleAdmin {
			t.Errorf("dave bindings = %+v, want [admin]", bs)
		}
		// Unknown role is rejected.
		if err := SetUserRoleChecked(ctx, s, s, "dave", "wizard"); !errors.Is(err, ErrRoleNotFound) {
			t.Fatalf("got %v, want ErrRoleNotFound", err)
		}
	})
}

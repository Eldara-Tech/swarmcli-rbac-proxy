// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"swarm-rbac-proxy/internal/store"
)

// newRBACEnv returns a middleware backed by a memory store seeded with the
// built-in roles and a bound user per role (v=viewer, r=responder, o=operator,
// a=admin).
// The guard has no Docker socket, so stack-label detection for create works via
// the request body, while update/delete targets resolve as unlabeled.
func newRBACEnv(t *testing.T) *RBACMiddleware {
	t.Helper()
	guard := NewResourceGuard("", "", nil) // no protected stack, no socket
	return NewRBACMiddleware(seededRBACStore(t), nil, guard)
}

// seededRBACStore is newRBACEnv's store: the built-in roles and one bound user
// per role.
func seededRBACStore(t *testing.T) *store.MemoryStore {
	t.Helper()
	ctx := context.Background()
	s := store.NewMemoryStore()
	if err := store.SeedDefaultRoles(ctx, s); err != nil {
		t.Fatal(err)
	}
	for name, role := range map[string]string{"v": store.RoleViewer, "r": store.RoleResponder, "o": store.RoleOperator, "a": store.RoleAdmin} {
		if err := s.CreateUser(ctx, &store.User{Username: name}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateBinding(ctx, &store.RoleBinding{Username: name, RoleName: role}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// call runs a request as the given user through the middleware and returns the
// resulting status code (200 = allowed through to next, 403 = denied).
func call(mw *RBACMiddleware, user, method, path, body string) int {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := mw.Wrap(next)
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r = r.WithContext(context.WithValue(r.Context(), ContextKeyUser, &store.User{Username: user}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr.Code
}

const (
	deny  = http.StatusForbidden
	allow = http.StatusOK
)

func TestRBACMatrix(t *testing.T) {
	mw := newRBACEnv(t)
	labeled := `{"Labels":{"com.docker.stack.namespace":"app"}}`

	cases := []struct {
		name               string
		method, path, body string
		v, r, o, a         int // expected status for viewer, responder, operator, admin
	}{
		// Reads.
		{"services list", "GET", "/services", "", allow, allow, allow, allow},
		{"nodes list", "GET", "/nodes", "", allow, allow, allow, allow},
		{"networks get", "GET", "/networks/n1", "", allow, allow, allow, allow},
		{"stack logs", "GET", "/services/s1/logs", "", allow, allow, allow, allow},
		{"secrets list", "GET", "/secrets", "", deny, deny, deny, allow},
		{"configs list", "GET", "/configs", "", deny, deny, allow, allow},
		{"volumes list (agent)", "GET", "/v1/volumes", "", deny, deny, allow, allow},
		{"swarm inspect", "GET", "/swarm", "", deny, deny, deny, allow},
		{"system info", "GET", "/info", "", allow, allow, allow, allow},
		{"ping", "GET", "/_ping", "", allow, allow, allow, allow},
		{"licence verdict (agent)", "GET", "/v1/license", "", allow, allow, allow, allow},

		// AI Diagnose: every role may ask and read where it points; only admin
		// may set it up or test an endpoint.
		{"ai chat", "POST", "/v1/ai/chat", "{}", allow, allow, allow, allow},
		{"ai status", "GET", "/v1/ai/status", "", allow, allow, allow, allow},
		{"ai test", "POST", "/v1/ai/test", "{}", deny, deny, deny, allow},
		{"ai unknown path", "POST", "/v1/ai/setup", "{}", deny, deny, deny, allow},

		// Standalone (unlabeled) mutations.
		{"standalone service create", "POST", "/services/create", "{}", deny, deny, allow, allow},
		{"standalone secret create", "POST", "/secrets/create", "{}", deny, deny, deny, allow},
		{"standalone network create", "POST", "/networks/create", "{}", deny, deny, deny, allow},
		{"standalone config create", "POST", "/configs/create", "{}", deny, deny, deny, allow},
		// responder may update but not create, so its update is compared with the
		// live spec; this env has no socket to read it, so it fails closed.
		// serviceupdate_test.go covers what it may change.
		{"service update", "POST", "/services/s1/update", "{}", deny, http.StatusServiceUnavailable, allow, allow},
		{"service delete (no teardown for operator)", "DELETE", "/services/s1", "", deny, deny, deny, allow},

		// Stack-labeled mutations → governed by stacks (operator may deploy).
		{"stack service create", "POST", "/services/create", labeled, deny, deny, allow, allow},
		{"stack secret create", "POST", "/secrets/create", labeled, deny, deny, allow, allow},
		{"stack network create", "POST", "/networks/create", labeled, deny, deny, allow, allow},
		{"stack config create", "POST", "/configs/create", labeled, deny, deny, allow, allow},

		// Interactive access — incl. the exec lifecycle that follows the
		// create call, so an operator can actually start the exec it created.
		{"docker exec create", "POST", "/containers/c1/exec", "", deny, deny, allow, allow},
		{"docker exec start", "POST", "/exec/e1/start", "", deny, deny, allow, allow},
		{"agent exec", "POST", "/v1/exec", "", deny, deny, allow, allow},
		{"agent forward", "GET", "/v1/forward", "", deny, deny, allow, allow},

		// /events streams resource lifecycle metadata → admin-only.
		{"events", "GET", "/events", "", deny, deny, deny, allow},

		// Agent volume mutations (operator is read-only on volumes).
		{"agent volume create", "POST", "/v1/volumes", "{}", deny, deny, deny, allow},
		{"agent volume delete", "DELETE", "/v1/volumes/vol", "", deny, deny, deny, allow},

		// Unmapped → admin-only.
		{"raw container run", "POST", "/containers/create", "{}", deny, deny, deny, allow},
		{"container start", "POST", "/containers/c1/start", "", deny, deny, deny, allow},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for user, want := range map[string]int{"v": tc.v, "r": tc.r, "o": tc.o, "a": tc.a} {
				if got := call(mw, user, tc.method, tc.path, tc.body); got != want {
					t.Errorf("user=%s %s %s: got %d, want %d", user, tc.method, tc.path, got, want)
				}
			}
		})
	}
}

func TestRBACInternalListenerBypass(t *testing.T) {
	mw := newRBACEnv(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := mw.Wrap(next)
	// No user, but stamped as internal → must bypass RBAC.
	r := httptest.NewRequest("POST", "/secrets/create", nil)
	r = r.WithContext(context.WithValue(r.Context(), ContextKeyInternal, true))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("internal listener should bypass RBAC, got %d", rr.Code)
	}
}

func TestRBACNoUserDenied(t *testing.T) {
	mw := newRBACEnv(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := mw.Wrap(next)
	// External request with no identity → fail closed.
	r := httptest.NewRequest("GET", "/services", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("no-identity request should be denied, got %d", rr.Code)
	}
}

func TestRBACDisabledWhenStoreNil(t *testing.T) {
	mw := NewRBACMiddleware(nil, nil, nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h := mw.Wrap(next)
	r := httptest.NewRequest("POST", "/secrets/create", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusTeapot {
		t.Fatalf("nil store should disable RBAC (passthrough), got %d", rr.Code)
	}
}

// TestRBACAuditsSuccessfulAICalls: a diagnosis or an endpoint test that the
// upstream answered with 2xx is recorded with the caller as actor and nothing
// of what was sent or answered; a failed or denied one, and a status read, are
// not recorded as a success.
func TestRBACAuditsSuccessfulAICalls(t *testing.T) {
	const sent, answered = "log line with a password", "the model's answer"
	cases := []struct {
		name, user, method, path string
		upstream                 int
		want                     store.AuditAction // "" = no ai.* entry
		wantResource             string
	}{
		{"diagnosis succeeded", "v", "POST", "/v1/ai/chat", http.StatusOK, store.AuditAIDiagnosed, "ai:chat"},
		{"test succeeded", "a", "POST", "/v1/ai/test", http.StatusOK, store.AuditAITested, "ai:test"},
		{"diagnosis failed upstream", "v", "POST", "/v1/ai/chat", http.StatusBadGateway, "", ""},
		{"relay not configured", "o", "POST", "/v1/ai/chat", http.StatusServiceUnavailable, "", ""},
		{"test failed upstream", "a", "POST", "/v1/ai/test", http.StatusBadGateway, "", ""},
		{"test denied to viewer", "v", "POST", "/v1/ai/test", http.StatusOK, "", ""},
		{"status read", "v", "GET", "/v1/ai/status", http.StatusOK, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := seededRBACStore(t)
			mw := NewRBACMiddleware(s, s, NewResourceGuard("", "", nil))
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.upstream)
				_, _ = w.Write([]byte(answered))
			})
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(sent))
			r = r.WithContext(context.WithValue(r.Context(), ContextKeyUser, &store.User{Username: tc.user}))
			mw.Wrap(next).ServeHTTP(httptest.NewRecorder(), r)

			entries, err := s.ListAuditEntries(context.Background(), 100)
			if err != nil {
				t.Fatal(err)
			}
			var ai []store.AuditEntry
			for _, e := range entries {
				if strings.HasPrefix(string(e.Action), "ai.") {
					ai = append(ai, e)
				}
				if strings.Contains(e.Detail+e.Resource, sent) || strings.Contains(e.Detail+e.Resource, answered) {
					t.Errorf("entry %+v carries body content", e)
				}
			}
			if tc.want == "" {
				if len(ai) != 0 {
					t.Errorf("recorded %+v, want no ai.* entry", ai)
				}
				return
			}
			if len(ai) != 1 {
				t.Fatalf("recorded %+v, want one %s", ai, tc.want)
			}
			e := ai[0]
			if e.Action != tc.want || e.Actor != tc.user || e.Resource != tc.wantResource || e.Status != "success" || e.Detail != "" {
				t.Errorf("entry = %+v, want %s by %s on %s, success, no detail", e, tc.want, tc.user, tc.wantResource)
			}
		})
	}
}

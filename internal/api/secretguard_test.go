// SPDX-License-Identifier: AGPL-3.0-only
// Copyright © 2026 Eldara Tech

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"swarm-rbac-proxy/internal/store"
)

type secretFixture struct {
	name   string
	labels map[string]string
}

// secretMock answers the guard's back-queries: /services/{id} with the stack
// label in serviceStack, /secrets/{ref} from secrets (by ID or by name, as the
// daemon resolves either), and a 500 for every secret when failSecrets is set.
func secretMock(serviceStack map[string]string, secrets map[string]secretFixture, failSecrets bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/services/"):
			id := strings.TrimPrefix(r.URL.Path, "/services/")
			fmt.Fprintf(w, `{"Spec":{"Labels":{"com.docker.stack.namespace":%q}}}`, serviceStack[id])
		case strings.HasPrefix(r.URL.Path, "/secrets/"):
			if failSecrets {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			ref := strings.TrimPrefix(r.URL.Path, "/secrets/")
			for id, s := range secrets {
				if ref == id || ref == s.name {
					out, _ := json.Marshal(map[string]any{"ID": id, "Spec": map[string]any{"Name": s.name, "Labels": s.labels}})
					_, _ = w.Write(out)
					return
				}
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// The infra stack's secrets as the guard sees them: one named with the stack
// prefix and no label, one labelled with the namespace under another name, the
// AI relay's (deliberately unlabelled for the stack, so only its own label
// marks it), and a user's own.
var guardSecrets = map[string]secretFixture{
	"sec-cakey": {name: "swarmcli-infra_ca-key"},
	"sec-label": {name: "renamed", labels: map[string]string{stackNamespaceLabel: "swarmcli-infra"}},
	"sec-ai":    {name: "relay-settings", labels: map[string]string{aiSecretLabel: "true"}},
	"sec-app":   {name: "app_db-password", labels: map[string]string{stackNamespaceLabel: "app"}},
	"sec-near":  {name: "swarmcli-infra2_token", labels: map[string]string{stackNamespaceLabel: "swarmcli-infra2"}},
}

func serviceBodyWithSecrets(refs ...[2]string) string {
	var secrets []string
	for _, ref := range refs {
		secrets = append(secrets, fmt.Sprintf(`{"SecretID":%q,"SecretName":%q,"File":{"Name":"s","UID":"0","GID":"0","Mode":292}}`, ref[0], ref[1]))
	}
	return `{"Name":"svc","Labels":{"com.docker.stack.namespace":"app"},"TaskTemplate":{"ContainerSpec":{"Image":"alpine","Secrets":[` +
		strings.Join(secrets, ",") + `]}}}`
}

func TestGuard_ServiceSecretMounts(t *testing.T) {
	services := map[string]string{"user-svc": "app", "relay-svc": "swarmcli-infra"}
	tests := []struct {
		name       string
		path       string
		role       string
		body       string
		failSecret bool
		wantStatus int
		wantDetail string // the guard.blocked audit detail, "" when nothing is recorded
	}{
		{"create, operator, stack-prefixed name", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-cakey", "swarmcli-infra_ca-key"}), false, http.StatusForbidden, "protected stack secret mount"},
		{"create, operator, stack namespace label", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-label", "renamed"}), false, http.StatusForbidden, "protected stack secret mount"},
		{"create, operator, AI relay label", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-ai", "relay-settings"}), false, http.StatusForbidden, "protected stack secret mount"},
		{"create, operator, forged name resolved by ID", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-cakey", "app_db-password"}), false, http.StatusForbidden, "protected stack secret mount"},
		{"create, operator, protected one among its own", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-app", "app_db-password"}, [2]string{"sec-ai", "relay-settings"}), false, http.StatusForbidden, "protected stack secret mount"},
		{"create, operator, no ID resolved by name", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"", "swarmcli-infra_ca-key"}), false, http.StatusForbidden, "protected stack secret mount"},
		{"create, operator, its own secret", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-app", "app_db-password"}), false, http.StatusOK, ""},
		{"create, operator, a stack whose name only starts the same", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-near", "swarmcli-infra2_token"}), false, http.StatusOK, ""},
		{"create, operator, unknown secret left to the daemon", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-missing", "missing"}), false, http.StatusOK, ""},
		{"create, operator, no secrets", "/v1.47/services/create", "operator",
			`{"Name":"svc","TaskTemplate":{"ContainerSpec":{"Image":"alpine"}}}`, false, http.StatusOK, ""},
		{"create, admin, protected secret", "/v1.47/services/create", "admin",
			serviceBodyWithSecrets([2]string{"sec-cakey", "swarmcli-infra_ca-key"}), false, http.StatusOK, ""},
		{"create, operator, back-query fails closed", "/v1.47/services/create", "operator",
			serviceBodyWithSecrets([2]string{"sec-app", "app_db-password"}), true, http.StatusServiceUnavailable, ""},
		{"update, operator, keeps a protected secret", "/v1.47/services/user-svc/update", "operator",
			serviceBodyWithSecrets([2]string{"sec-ai", "relay-settings"}), false, http.StatusForbidden, "protected stack secret mount (update)"},
		{"update, operator, its own secret", "/v1.47/services/user-svc/update", "operator",
			serviceBodyWithSecrets([2]string{"sec-app", "app_db-password"}), false, http.StatusOK, ""},
		{"update, operator, back-query fails closed", "/v1.47/services/user-svc/update", "operator",
			serviceBodyWithSecrets([2]string{"sec-app", "app_db-password"}), true, http.StatusServiceUnavailable, ""},
		{"update, admin, user service with a protected secret", "/v1.47/services/user-svc/update", "admin",
			serviceBodyWithSecrets([2]string{"sec-cakey", "swarmcli-infra_ca-key"}), false, http.StatusOK, ""},
		// The relay's secret rotation: an admin updates the protected relay
		// service onto a new AI secret. It must keep working.
		{"update, admin, rotates the relay's AI secret", "/v1.47/services/relay-svc/update", "admin",
			serviceBodyWithSecrets([2]string{"sec-ai", "relay-settings"}), false, http.StatusOK, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sock := startTestSocket(t, secretMock(services, guardSecrets, tt.failSecret))
			audit := store.NewMemoryStore()
			guard := NewResourceGuard("swarmcli-infra", sock, audit)
			inner, called := passHandler()

			r := httptest.NewRequest("POST", tt.path, strings.NewReader(tt.body))
			r = withUser(r, &store.User{Role: tt.role})
			w := httptest.NewRecorder()
			guard.Wrap(inner).ServeHTTP(w, r)

			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tt.wantStatus, w.Body.String())
			}
			if *called != (tt.wantStatus == http.StatusOK) {
				t.Errorf("inner called = %v, want %v", *called, tt.wantStatus == http.StatusOK)
			}
			entries, _ := audit.ListAuditEntries(context.Background(), 10)
			if tt.wantDetail == "" {
				if len(entries) != 0 {
					t.Errorf("audit = %+v, want no entry", entries)
				}
				return
			}
			if len(entries) != 1 || entries[0].Action != store.AuditGuardBlocked || entries[0].Detail != tt.wantDetail {
				t.Errorf("audit = %+v, want one %s entry with detail %q", entries, store.AuditGuardBlocked, tt.wantDetail)
			}
		})
	}
}

func TestGuard_ServiceSecretMount_BodyStillReadable(t *testing.T) {
	sock := startTestSocket(t, secretMock(nil, guardSecrets, false))
	guard := NewResourceGuard("swarmcli-infra", sock, nil)
	body := serviceBodyWithSecrets([2]string{"sec-app", "app_db-password"})
	var got string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := make([]byte, len(body)+16)
		n, _ := r.Body.Read(data)
		got = string(data[:n])
		w.WriteHeader(http.StatusOK)
	})
	r := withUser(httptest.NewRequest("POST", "/v1.47/services/create", strings.NewReader(body)), &store.User{Role: "operator"})
	w := httptest.NewRecorder()
	guard.Wrap(inner).ServeHTTP(w, r)
	if w.Code != http.StatusOK || got != body {
		t.Errorf("status = %d, inner body = %q; want 200 and the original body", w.Code, got)
	}
}

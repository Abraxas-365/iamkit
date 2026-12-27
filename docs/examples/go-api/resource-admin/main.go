// Command resource-admin lets the administrators of one API resource manage
// who holds that resource's roles, from the application itself. The caller
// needs the application's own permission (invoices:members:write); the service
// then calls IAMKit with a machine user's key that never leaves the backend.
// See docs/guides/authorization/resource-administrators.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Abraxas-365/iamkit/sdk/apiclient"
	"github.com/Abraxas-365/iamkit/sdk/apierror"
	"github.com/Abraxas-365/iamkit/sdk/authclient"
)

// manageMembers is a permission of the application's own resource, not an
// iam:* one.
const manageMembers = "invoices:members:write"

type introspector interface {
	Introspect(ctx context.Context, token, issuer, audience, environment, application, resource string) (*authclient.Claims, error)
}

// roleStore is the part of apiclient.Environment this service uses.
type roleStore interface {
	Role(ctx context.Context, id string) (apiclient.Role, error)
	Roles(ctx context.Context) ([]apiclient.Role, error)
	AssignRole(ctx context.Context, input apiclient.RoleAssignment) error
	UnassignRole(ctx context.Context, input apiclient.RoleAssignment) error
}

type service struct {
	tokens introspector
	roles  roleStore

	issuer, audience, environment, application, resource string
}

// canonicalID accepts only lowercase UUIDs, so comparing two IDs as strings
// is safe.
var canonicalID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (s *service) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /roles", s.admin(s.list))
	mux.HandleFunc("PUT /members/{user}/roles/{role}", s.admin(s.change(false)))
	mux.HandleFunc("DELETE /members/{user}/roles/{role}", s.admin(s.change(true)))
	return mux
}

// admin admits a signed-in person holding manageMembers. Introspection makes
// a revoked administrator stop at once.
func (s *service) admin(next func(http.ResponseWriter, *http.Request, *authclient.Claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		claims, err := s.tokens.Introspect(r.Context(), parts[1], s.issuer, s.audience, s.environment, s.application, s.resource)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if claims.Purpose != "application" || claims.OrganizationID == "" || claims.Impersonated() || !claims.HasPermission(manageMembers) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r, claims)
	}
}

// assignable reports whether the caller may give or take the role: it must
// belong to this resource, and the caller must hold everything it grants.
// IAMKit does not check this for the machine key.
func (s *service) assignable(role apiclient.Role, caller *authclient.Claims) bool {
	if role.ResourceID != s.resource {
		return false
	}
	for _, permission := range role.Permissions {
		if !caller.HasPermission(permission) {
			return false
		}
	}
	return true
}

func (s *service) list(w http.ResponseWriter, r *http.Request, caller *authclient.Claims) {
	all, err := s.roles.Roles(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	type item struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	items := []item{}
	for _, role := range all {
		if s.assignable(role, caller) {
			items = append(items, item{role.ID, role.Name})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
}

func (s *service) change(remove bool) func(http.ResponseWriter, *http.Request, *authclient.Claims) {
	return func(w http.ResponseWriter, r *http.Request, caller *authclient.Claims) {
		user, id := r.PathValue("user"), r.PathValue("role")
		if !canonicalID.MatchString(user) || !canonicalID.MatchString(id) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		// An administrator cannot lock themselves out or widen their own access.
		if user == caller.Subject {
			http.Error(w, "you cannot change your own roles", http.StatusForbidden)
			return
		}
		role, err := s.roles.Role(r.Context(), id)
		if err != nil {
			fail(w, err)
			return
		}
		if !s.assignable(role, caller) {
			http.Error(w, "you cannot manage this role", http.StatusForbidden)
			return
		}
		// The organization comes from the verified token, never from the request.
		input := apiclient.RoleAssignment{OrganizationID: caller.OrganizationID, UserID: user, RoleID: id}
		action, apply := "assign", s.roles.AssignRole
		if remove {
			action, apply = "unassign", s.roles.UnassignRole
		}
		if err := apply(r.Context(), input); err != nil {
			fail(w, err)
			return
		}
		// IAMKit's event log names the machine user: record the person here.
		slog.Info("role changed", "action", action, "by", caller.Subject, "organization", caller.OrganizationID, "user", user, "role", id)
		w.WriteHeader(http.StatusNoContent)
	}
}

// fail passes on what the caller can act on. Anything else, such as a refused
// machine key, is this service's problem and stays in its log.
func fail(w http.ResponseWriter, err error) {
	var api *apierror.Error
	if errors.As(err, &api) && (api.HTTPStatus == http.StatusNotFound || api.HTTPStatus == http.StatusConflict) {
		http.Error(w, api.Message, api.HTTPStatus)
		return
	}
	slog.Error("IAMKit call failed", "error", err)
	http.Error(w, "access management is unavailable", http.StatusBadGateway)
}

func required(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("%s is required", name)
	}
	return v
}

func main() {
	base, client := required("IAMKIT_URL"), &http.Client{Timeout: 5 * time.Second}
	s := &service{
		tokens:      authclient.New(base, authclient.WithHTTPClient(client)),
		issuer:      required("JWT_ISSUER"),
		audience:    required("AUDIENCE"),
		environment: required("ENVIRONMENT_ID"),
		application: required("APPLICATION_ID"),
		resource:    required("RESOURCE_ID"),
	}
	s.roles = apiclient.New(base, required("IAMKIT_ROLES_KEY"), apiclient.WithHTTPClient(client)).Environment(s.environment)
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = "127.0.0.1:8091"
	}
	server := &http.Server{Addr: addr, Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second}
	fmt.Println("Resource administration listening on http://" + addr)
	log.Fatal(server.ListenAndServe())
}

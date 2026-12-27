package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Abraxas-365/iamkit/sdk/apiclient"
	"github.com/Abraxas-365/iamkit/sdk/apierror"
	"github.com/Abraxas-365/iamkit/sdk/authclient"
)

const (
	admin  = "11111111-1111-4111-8111-11111111111a"
	bob    = "22222222-2222-4222-8222-222222222222"
	viewer = "33333333-3333-4333-8333-333333333333"
	wider  = "44444444-4444-4444-8444-444444444444"
	other  = "55555555-5555-4555-8555-555555555555"
	gone   = "66666666-6666-4666-8666-666666666666"
)

type stubTokens struct {
	claims authclient.Claims
	err    error
}

func (s stubTokens) Introspect(context.Context, string, string, string, string, string, string) (*authclient.Claims, error) {
	return &s.claims, s.err
}

type stubRoles struct {
	err                  error
	assigned, unassigned []apiclient.RoleAssignment
}

var catalog = []apiclient.Role{
	{ID: viewer, Name: "Viewer", ResourceID: "invoices", Permissions: []string{"invoices:read"}},
	{ID: wider, Name: "Exporter", ResourceID: "invoices", Permissions: []string{"invoices:read", "invoices:export"}},
	{ID: other, Name: "Organization owner", ResourceID: "iam"},
}

func (s *stubRoles) Roles(context.Context) ([]apiclient.Role, error) { return catalog, nil }

func (s *stubRoles) Role(_ context.Context, id string) (apiclient.Role, error) {
	for _, role := range catalog {
		if role.ID == id {
			return role, nil
		}
	}
	return apiclient.Role{}, &apierror.Error{Message: "role not found", HTTPStatus: 404}
}

func (s *stubRoles) AssignRole(_ context.Context, in apiclient.RoleAssignment) error {
	s.assigned = append(s.assigned, in)
	return s.err
}

func (s *stubRoles) UnassignRole(_ context.Context, in apiclient.RoleAssignment) error {
	s.unassigned = append(s.unassigned, in)
	return s.err
}

func claims(edit func(*authclient.Claims)) authclient.Claims {
	c := authclient.Claims{OrganizationID: "acme", Purpose: "application", Permissions: []string{manageMembers, "invoices:read"}}
	c.Subject = admin
	if edit != nil {
		edit(&c)
	}
	return c
}

func TestWhoMayChangeWhichRole(t *testing.T) {
	for _, tc := range []struct {
		name, method, user, role string
		edit                     func(*authclient.Claims)
		tokenErr, storeErr       error
		status                   int
		writes                   bool
	}{
		{name: "assign", user: bob, role: viewer, status: 204, writes: true},
		{name: "unassign", method: "DELETE", user: bob, role: viewer, status: 204, writes: true},
		{name: "invalid token", user: bob, role: viewer, tokenErr: errors.New("inactive"), status: 401},
		{name: "without the permission", user: bob, role: viewer, edit: func(c *authclient.Claims) { c.Permissions = []string{"invoices:read"} }, status: 403},
		{name: "machine token", user: bob, role: viewer, edit: func(c *authclient.Claims) { c.Purpose = "machine" }, status: 403},
		{name: "impersonated", user: bob, role: viewer, edit: func(c *authclient.Claims) { c.ActorID = "operator" }, status: 403},
		{name: "role of another resource", user: bob, role: other, status: 403},
		{name: "role wider than the caller", user: bob, role: wider, status: 403},
		{name: "own roles", user: admin, role: viewer, status: 403},
		{name: "own roles in another spelling", user: strings.ToUpper(admin), role: viewer, status: 404},
		{name: "unknown role", user: bob, role: gone, status: 404},
		{name: "not a member", user: bob, role: viewer, storeErr: &apierror.Error{Message: "not a member", HTTPStatus: 409}, status: 409, writes: true},
		{name: "machine key refused", user: bob, role: viewer, storeErr: &apierror.Error{Message: "missing iam:roles:write", HTTPStatus: 403}, status: 502, writes: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &stubRoles{err: tc.storeErr}
			s := &service{tokens: stubTokens{claims(tc.edit), tc.tokenErr}, roles: store, resource: "invoices"}
			method := tc.method
			if method == "" {
				method = "PUT"
			}
			r := httptest.NewRequest(method, "/members/"+tc.user+"/roles/"+tc.role, nil)
			r.Header.Set("Authorization", "Bearer test")
			w := httptest.NewRecorder()
			s.handler().ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body, tc.status)
			}
			if strings.Contains(w.Body.String(), "iam:") {
				t.Fatalf("the answer leaks an internal error: %s", w.Body)
			}
			writes := append(store.assigned, store.unassigned...)
			if (len(writes) > 0) != tc.writes {
				t.Fatalf("writes = %v, want any: %v", writes, tc.writes)
			}
			if tc.writes && writes[0] != (apiclient.RoleAssignment{OrganizationID: "acme", UserID: tc.user, RoleID: tc.role}) {
				t.Fatalf("wrong assignment: %+v", writes[0])
			}
			if tc.writes && (len(store.unassigned) > 0) != (method == "DELETE") {
				t.Fatalf("%s called the wrong operation", method)
			}
		})
	}
}

func TestListShowsOnlyAssignableRoles(t *testing.T) {
	s := &service{tokens: stubTokens{claims: claims(nil)}, roles: &stubRoles{}, resource: "invoices"}
	r := httptest.NewRequest("GET", "/roles", nil)
	r.Header.Set("Authorization", "Bearer test")
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	if want := `{"items":[{"id":"` + viewer + `","name":"Viewer"}]}`; w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
		t.Fatalf("got %d %s, want %s", w.Code, w.Body, want)
	}
}

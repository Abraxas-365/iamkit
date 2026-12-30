package provisioning

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Abraxas-365/iamkit/internal/iam/user"
)

const enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

var mapping = user.AttributeMapping{
	"title":      "title",
	"given":      "name.givenName",
	"department": enterprise + ":department",
	"city":       `addresses[type eq "work"].locality`,
	"skills":     "urn:acme:2.0:User:skills",
}

func decoded(t *testing.T, raw string) any {
	t.Helper()
	var out any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(raw, err)
	}
	return out
}

func same(t *testing.T, got map[string]json.RawMessage, want string) {
	t.Helper()
	raw, _ := json.Marshal(got)
	if !reflect.DeepEqual(decoded(t, string(raw)), decoded(t, want)) {
		t.Errorf("got %s, want %s", raw, want)
	}
}

func TestAttributeValues(t *testing.T) {
	resource := decoded(t, `{"Title":"Engineer","name":{"givenName":"Ada"},"addresses":[{"type":"home","locality":"Lima"},{"type":"work","locality":"Cusco"}],
		"`+enterprise+`":{"department":"R&D"},"urn:acme:2.0:User":{"skills":[{"value":"go"},"sql"]}}`).(map[string]any)
	same(t, AttributeValues(mapping, resource), `{"title":"Engineer","given":"Ada","department":"R&D","city":"Cusco","skills":["go","sql"]}`)
	same(t, AttributeValues(mapping, map[string]any{}), `{"title":null,"given":null,"department":null,"city":null,"skills":null}`)
}

func TestPatchValues(t *testing.T) {
	current := map[string]json.RawMessage{"skills": json.RawMessage(`["go","sql"]`), "title": json.RawMessage(`"Engineer"`)}
	for name, tc := range map[string]struct{ op, path, value, want string }{
		"path":                     {"replace", "title", `"CTO"`, `{"title":"CTO"}`},
		"core schema and case":     {"Replace", "urn:ietf:params:scim:schemas:core:2.0:User:Title", `"CTO"`, `{"title":"CTO"}`},
		"extension path":           {"add", enterprise + ":department", `"Ops"`, `{"department":"Ops"}`},
		"extension object":         {"replace", enterprise, `{"department":"Ops"}`, `{"department":"Ops"}`},
		"extension, other member":  {"replace", enterprise, `{"costCenter":"1"}`, `{}`},
		"no path":                  {"replace", "", `{"title":"CTO","` + enterprise + `:department":"Ops","active":true}`, `{"title":"CTO","department":"Ops"}`},
		"no path, nested":          {"add", "", `{"name":{"givenName":"Ada"},"` + enterprise + `":{"department":"Ops"}}`, `{"given":"Ada","department":"Ops"}`},
		"parent without the child": {"replace", "name", `{"familyName":"Lovelace"}`, `{}`},
		"remove":                   {"remove", "title", `null`, `{"title":null}`},
		"remove parent":            {"remove", "name", `null`, `{"given":null}`},
		"filtered":                 {"replace", `addresses[type eq "work"].locality`, `"Cusco"`, `{"city":"Cusco"}`},
		"filtered object":          {"replace", `addresses[type eq "work"]`, `{"locality":"Cusco"}`, `{"city":"Cusco"}`},
		"another element":          {"replace", `addresses[type eq "home"].locality`, `"Lima"`, `{}`},
		"list without the element": {"replace", "addresses", `[{"type":"home","locality":"Lima"}]`, `{"city":null}`},
		"adding another element":   {"add", "addresses", `[{"type":"home","locality":"Lima"}]`, `{}`},
		"add to a list":            {"add", "urn:acme:2.0:User:skills", `["sql","rust"]`, `{"skills":["go","sql","rust"]}`},
		"replace a list":           {"replace", "urn:acme:2.0:User:skills", `["rust"]`, `{"skills":["rust"]}`},
		"remove from a list":       {"remove", `urn:acme:2.0:User:skills[value eq "go"]`, `null`, `{"skills":["sql"]}`},
		"something else":           {"replace", "nickName", `"x"`, `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			values := map[string]json.RawMessage{}
			op := tc.op
			if op == "Replace" {
				op = "replace"
			}
			PatchValues(mapping, values, current, op, tc.path, decoded(t, tc.value))
			same(t, values, tc.want)
		})
	}
}

func TestPlace(t *testing.T) {
	resource := decoded(t, `{"schemas":["core"],"name":{"formatted":"Ada L"},"title":"kept"}`).(map[string]any)
	for name, value := range map[string]any{"title": "ignored", "given": "Ada", "department": "R&D", "city": "Cusco"} {
		p, ok := ParseAttributePath(mapping[name])
		if !ok {
			t.Fatal(name)
		}
		p.Place(resource, value)
	}
	want := decoded(t, `{"schemas":["core","`+enterprise+`"],"title":"kept","name":{"formatted":"Ada L","givenName":"Ada"},
		"`+enterprise+`":{"department":"R&D"},"addresses":[{"type":"work","locality":"Cusco"}]}`)
	if !reflect.DeepEqual(resource, want) {
		t.Errorf("got %v, want %v", resource, want)
	}
}

func TestValidateProfileMapping(t *testing.T) {
	if err := ValidateProfileMapping(mapping); err != nil {
		t.Error(err)
	}
	for _, source := range []string{"password", CoreUserSchema + ":Password", "a b", "a.b.c", `emails[type sw "w"].value`, "urn:", "urn:x:", "", "[type eq \"work\"]"} {
		if ValidateProfileMapping(user.AttributeMapping{"a": source}) == nil {
			t.Errorf("%q was accepted", source)
		}
	}
}

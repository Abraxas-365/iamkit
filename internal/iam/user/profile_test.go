package user

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestProperties(t *testing.T) {
	props, err := Properties(json.RawMessage(`{"type":"object","properties":{
		"department":{"type":"string","x-iamkit-self":"read","x-iamkit-claim":"department"},
		"nickname":{"type":"string","x-iamkit-self":"write"},
		"cost_center":{"type":"string"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(props) != 3 || props[0].Name != "cost_center" || props[1].Claim != "department" || props[1].Self != SelfRead || props[2].Self != SelfWrite {
		t.Fatalf("%+v", props)
	}
	for _, bad := range []string{
		`[]`, `{"type":"string"}`,
		`{"type":"object","properties":{"a":{"x-iamkit-self":"all"}}}`,
		`{"type":"object","properties":{"a":{"x-iamkit-claim":"sub"}}}`,
		`{"type":"object","properties":{"a":{"x-iamkit-claim":"x"},"b":{"x-iamkit-claim":"x"}}}`,
		`{"type":"object","properties":{"a":{"x-iamkit-claim":"1x"}}}`,
	} {
		if _, err := Properties(json.RawMessage(bad)); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

const requiredSchema = `{"type":"object","additionalProperties":false,"required":["employee_no","language","team"],"properties":{
	"employee_no":{"type":"integer"},
	"language":{"type":"string","x-iamkit-self":"write"},
	"team":{"type":"string","x-iamkit-self":"read"}}}`

func TestSelfView(t *testing.T) {
	props, err := Properties(json.RawMessage(requiredSchema))
	if err != nil {
		t.Fatal(err)
	}
	// employee_no and team are missing too, but the user cannot set them.
	view := SelfView(json.RawMessage(`{}`), props)
	if len(view.Profile) != 0 || !slices.Equal(view.Missing, []string{"language"}) {
		t.Fatalf("%+v", view)
	}
	view = SelfView(json.RawMessage(`{"employee_no":7,"language":"es"}`), props)
	if len(view.Profile) != 1 || view.Missing == nil || len(view.Missing) != 0 {
		t.Fatalf("%+v", view)
	}
}

func TestSelfSchema(t *testing.T) {
	for _, c := range []struct{ name, profile, want string }{
		{"unset operator properties are waived", `{}`, `["language"]`},
		{"set ones stay required", `{"team":"a"}`, `["language","team"]`},
		{"nothing to waive", `{"team":"a","employee_no":1}`, `["employee_no","language","team"]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := SelfSchema(json.RawMessage(requiredSchema), json.RawMessage(c.profile), []string{"language"})
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Required             json.RawMessage `json:"required"`
				AdditionalProperties *bool           `json:"additionalProperties"`
			}
			if err = json.Unmarshal(out, &got); err != nil || string(got.Required) != c.want || got.AdditionalProperties == nil || *got.AdditionalProperties {
				t.Fatalf("%s %v", out, err)
			}
		})
	}
	plain := json.RawMessage(`{"type":"object"}`)
	if out, err := SelfSchema(plain, nil, nil); err != nil || string(out) != string(plain) {
		t.Fatalf("%s %v", out, err)
	}
}

func TestCreateProfile(t *testing.T) {
	create := func(profile string) Create {
		return Create{Name: "A", Email: "a@example.com", Profile: json.RawMessage(profile)}
	}
	for _, ok := range []string{``, `null`, `{}`, `{"a":1}`} {
		if err := create(ok).Validate(); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	if !create(`null`).NoProfile() || create(`{}`).NoProfile() {
		t.Fatal("null is no profile, {} is one")
	}
	for _, bad := range []string{`[1]`, `"x"`, `{"a":"` + strings.Repeat("a", 33<<10) + `"}`} {
		if err := create(bad).Validate(); err == nil {
			t.Fatalf("%.20s accepted", bad)
		}
	}
}

func TestMergeProfile(t *testing.T) {
	out, err := MergeProfile(json.RawMessage(`{"a":1,"b":2}`), json.RawMessage(`{"b":null,"c":"x"}`), nil)
	if err != nil || string(out) != `{"a":1,"c":"x"}` {
		t.Fatalf("%s %v", out, err)
	}
	if _, err = MergeProfile(nil, json.RawMessage(`{"a":1}`), []string{"b"}); err == nil {
		t.Fatal("key outside allowed accepted")
	}
	if _, err = MergeProfile(nil, json.RawMessage(`[1]`), nil); err == nil {
		t.Fatal("array accepted")
	}
	picked := PickProfile(json.RawMessage(`{"a":1,"b":2}`), []string{"b", "z"})
	if len(picked) != 1 || string(picked["b"]) != "2" {
		t.Fatalf("%v", picked)
	}
}

package userschema

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Abraxas-365/iamkit/internal/iam/user"
)

const syncSchema = `{"type":"object","additionalProperties":false,"required":["badge"],"properties":{
	"department":{"type":"string","maxLength":20,"x-iamkit-idp":true},
	"level":{"type":"integer","x-iamkit-idp":true},
	"contractor":{"type":"boolean","x-iamkit-idp":true},
	"badge":{"type":"string","x-iamkit-idp":true},
	"skills":{"type":"array","items":{"type":"string"},"x-iamkit-idp":true},
	"tier":{"enum":["gold","silver"],"x-iamkit-idp":true},
	"notes":{"type":"string","x-iamkit-idp":true},
	"nickname":{"type":"string","x-iamkit-self":"write"}}}`

func TestSyncProfile(t *testing.T) {
	schema := user.Schema{Schema: json.RawMessage(syncSchema), Version: 1}
	for name, tc := range map[string]struct {
		current, values, want string
		changed, skipped      []string
	}{
		"fills and converts": {`{"nickname":"Al"}`, `{"department":" Eng ","level":"7","contractor":"True","badge":42,"skills":"go"}`,
			`{"nickname":"Al","department":"Eng","level":7,"contractor":true,"badge":"42","skills":["go"]}`,
			[]string{"badge", "contractor", "department", "level", "skills"}, []string{}},
		"one value of a list":         {`{}`, `{"department":["Eng"]}`, `{"department":"Eng"}`, []string{"department"}, []string{}},
		"absent stays":                {`{"department":"Eng","level":7}`, `{"level":8}`, `{"department":"Eng","level":8}`, []string{"level"}, []string{}},
		"not sent clears":             {`{"department":"Eng","level":7,"skills":["go"]}`, `{"department":null,"level":"","skills":[]}`, `{}`, []string{"department", "level", "skills"}, []string{}},
		"same value changes nothing":  {`{"level": 7, "skills": ["go", "sql"]}`, `{"level":"7","skills":["go","sql"]}`, `{"level":7,"skills":["go","sql"]}`, []string{}, []string{}},
		"refused value clears":        {`{"tier":"gold"}`, `{"tier":"platinum","department":"Eng"}`, `{"department":"Eng"}`, []string{"department", "tier"}, []string{"tier"}},
		"refused value, none stored":  {`{}`, `{"level":"seven"}`, `{}`, []string{}, []string{"level"}},
		"several values for one":      {`{}`, `{"department":["Eng","Ops"]}`, `{}`, []string{}, []string{"department"}},
		"unmarked and unknown remain": {`{"nickname":"Al"}`, `{"nickname":"Mallory","role":"admin"}`, `{"nickname":"Al"}`, []string{}, []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			var values map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.values), &values); err != nil {
				t.Fatal(err)
			}
			out, err := user.SyncProfile(json.RawMessage(tc.current), schema, values, Validator{})
			if err != nil {
				t.Fatal(err)
			}
			var got, want any
			if json.Unmarshal(out.Profile, &got) != nil || json.Unmarshal([]byte(tc.want), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("profile = %s, want %s", out.Profile, tc.want)
			}
			if !reflect.DeepEqual(out.Changed, tc.changed) || !reflect.DeepEqual(out.Skipped, tc.skipped) {
				t.Errorf("changed %v skipped %v, want %v and %v", out.Changed, out.Skipped, tc.changed, tc.skipped)
			}
		})
	}
}

func TestSyncProfileKeepsTheSizeLimit(t *testing.T) {
	schema := user.Schema{Schema: json.RawMessage(syncSchema), Version: 1}
	big, _ := json.Marshal(strings.Repeat("x", 33<<10))
	out, err := user.SyncProfile(json.RawMessage(`{}`), schema, map[string]json.RawMessage{"notes": big}, Validator{})
	if err != nil || len(out.Changed) != 0 || !reflect.DeepEqual(out.Skipped, []string{"notes"}) {
		t.Fatalf("oversized value: %+v %v", out.Skipped, err)
	}
}

func TestSyncProfileWithoutSchema(t *testing.T) {
	out, err := user.SyncProfile(json.RawMessage(`{"a":1}`), user.Schema{}, map[string]json.RawMessage{"a": json.RawMessage(`2`)}, Validator{})
	if err != nil || len(out.Changed) != 0 || string(out.Profile) != `{"a":1}` {
		t.Fatalf("no schema must sync nothing: %+v %v", out, err)
	}
}

func TestIdPAnnotation(t *testing.T) {
	for body, wants := range map[string]string{
		`{"type":"string","x-iamkit-idp":true,"x-iamkit-self":"write"}`:  "cannot be filled by identity providers",
		`{"type":"string","x-iamkit-idp":"yes"}`:                         "must be true or false",
		`{"type":"string","x-iamkit-idp":true,"x-iamkit-self":"read"}`:   "",
		`{"type":"string","x-iamkit-idp":false,"x-iamkit-self":"write"}`: "",
	} {
		_, err := user.Properties(json.RawMessage(`{"type":"object","properties":{"a":` + body + `}}`))
		if wants == "" && err != nil || wants != "" && (err == nil || !strings.Contains(err.Error(), wants)) {
			t.Errorf("%s: %v, want %q", body, err, wants)
		}
	}
	schema := user.Schema{Schema: json.RawMessage(syncSchema), Version: 1}
	if err := schema.CheckMapped(user.AttributeMapping{"department": "dept"}); err != nil {
		t.Error(err)
	}
	if err := schema.CheckMapped(user.AttributeMapping{"nickname": "nick"}); err == nil {
		t.Error("an unmarked attribute was mapped")
	}
	if err := (user.Schema{}).CheckMapped(user.AttributeMapping{"department": "dept"}); err == nil {
		t.Error("mapped without a schema")
	}
}

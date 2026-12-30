package e2e_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
)

const scimEnterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

// idpSchema marks department, level and skills as filled by identity
// providers; nickname is the user's own.
func (e *Env) idpSchema() {
	e.t.Helper()
	e.Must("PUT", e.Base+"/user-schema", e.Owner, fiber.Map{"schema": fiber.Map{"type": "object", "additionalProperties": false, "properties": fiber.Map{
		"department": fiber.Map{"type": "string", "title": "Department", "maxLength": 20, "x-iamkit-idp": true, "x-iamkit-self": "read", "x-iamkit-claim": "department"},
		"level":      fiber.Map{"type": "integer", "x-iamkit-idp": true},
		"skills":     fiber.Map{"type": "array", "items": fiber.Map{"type": "string"}, "x-iamkit-idp": true},
		"nickname":   fiber.Map{"type": "string", "x-iamkit-self": "write"},
	}}}, 200)
}

// noProfileValues checks that no event carries what identity providers wrote
// to a profile: only the names of the attributes.
func (e *Env) noProfileValues(values ...string) {
	e.t.Helper()
	for _, value := range append(values, "profile.") {
		var leaked []string
		if err := e.DB.Select(&leaked, `SELECT type||' '||data::text FROM events WHERE environment_id=$1 AND strpos(data::text,$2)>0`, e.EnvID, value); err != nil {
			e.t.Fatal(err)
		}
		if len(leaked) > 0 {
			e.t.Fatalf("events carry %q: %v", value, leaked)
		}
	}
}

func (e *Env) wantProfile(user, want string) {
	e.t.Helper()
	got := e.Must("GET", e.Base+"/users/"+user, e.Owner, nil, 200).JSON["profile"]
	var expected any
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		e.t.Fatal(err)
	}
	if !reflect.DeepEqual(got, expected) {
		e.t.Fatalf("profile = %v, want %s", got, want)
	}
}

// TestProfileFromSSO: an organization's directory fills the marked profile
// attributes at every sign-in, only for users whose home organization it is.
func TestProfileFromSSO(t *testing.T) {
	e := newEnv(t, loopbackLDAP())
	dir := directory(t, true)
	dora := "uid=dora," + ldapBase
	connections := e.Base + "/federation-connections"
	body := func(mapping fiber.Map) fiber.Map {
		return fiber.Map{"organization_id": e.Org, "name": "AD", "provider": "ldap", "client_secret": "service-pass", "profile_mapping": mapping,
			"options": fiber.Map{"url": dir.URL, "bind_dn": "cn=iam,dc=example,dc=com", "user_base_dn": ldapBase, "ca_pem": dir.CA}}
	}
	mapping := fiber.Map{"department": " departmentNumber ", "level": "employeeType", "skills": "businessCategory"}

	// Nothing can be mapped until the schema marks it.
	e.Must("POST", connections, e.Owner, body(mapping), 400)
	e.Must("PUT", e.Base+"/user-schema", e.Owner, fiber.Map{"schema": fiber.Map{"type": "object", "properties": fiber.Map{"a": fiber.Map{"x-iamkit-idp": true, "x-iamkit-self": "write"}}}}, 400)
	e.idpSchema()
	e.Must("POST", connections, e.Owner, body(fiber.Map{"nickname": "displayName"}), 400)
	e.Must("POST", connections, e.Owner, body(fiber.Map{"department": "userPassword"}), 400)
	e.Must("POST", connections, e.Owner, body(fiber.Map{"department": "bad name"}), 400)
	e.Must("POST", connections, e.Owner, body(fiber.Map{"department": "2.5.4.35"}), 400)
	conn := e.ID("POST", connections, body(mapping))
	stored := e.Must("GET", connections+"/"+conn, e.Owner, nil, 200).JSON["profile_mapping"].(map[string]any)
	if stored["department"] != "departmentNumber" || len(stored) != 3 {
		t.Fatalf("mapping = %v", stored)
	}
	domain := e.ID("POST", e.Base+"/organizations/"+e.Org+"/domains", fiber.Map{"domain": "example.com"})
	e.Must("POST", e.Base+"/organizations/"+e.Org+"/domains/"+domain+"/force-verify", e.Owner, nil, 200)
	group := e.ID("POST", e.Base+"/organizations/"+e.Org+"/groups", fiber.Map{"name": "Everyone"})
	reader := e.ID("POST", e.Base+"/roles", fiber.Map{"name": "reader", "resource_id": e.Res, "permissions": []string{"invoices:read"}})
	e.Must("POST", e.Base+"/group-role-assignments", e.Owner, fiber.Map{"role_id": reader, "organization_id": e.Org, "group_id": group}, 204)
	e.Must("PATCH", connections+"/"+conn, e.Owner, fiber.Map{"jit_group_id": group}, 204)
	login := func() string {
		t.Helper()
		return e.Must("POST", "/identity/v1/federation/ldap/login", "", fiber.Map{"environment_id": e.EnvID, "organization_id": e.Org, "application_id": e.Client, "resource_id": e.Res, "connection_id": conn, "email": "dora@example.com", "password": "dora-pass"}, 200).JSON["access_token"].(string)
	}

	// The first sign-in creates the user with the attributes, converted.
	dir.SetAttribute(dora, "departmentNumber", "Engineering")
	dir.SetAttribute(dora, "employeeType", "7")
	dir.SetAttribute(dora, "businessCategory", "go", "sql")
	token := login()
	user := e.userID("dora@example.com")
	e.wantProfile(user, `{"department":"Engineering","level":7,"skills":["go","sql"]}`)
	data := e.eventData("user.profile_synced")
	if data["source"] != "sso" || data["connection_id"] != conn || toString(data["attributes"]) != `["department","level","skills"]` {
		t.Fatalf("event = %v", data)
	}

	// The user reads but cannot change it, and keeps their own attributes.
	if own := e.Must("GET", "/identity/v1/me/profile"+e.meQ(), token, nil, 200).JSON["profile"].(map[string]any); own["department"] != "Engineering" {
		t.Fatalf("own profile = %v", own)
	}
	change := func(profile fiber.Map, want int) {
		t.Helper()
		e.Must("PATCH", "/identity/v1/me/profile", token, fiber.Map{"environment_id": e.EnvID, "audience": e.Audience, "profile": profile}, want)
	}
	e.noProfileValues("Engineering", "sql")
	change(fiber.Map{"department": "CEO"}, 403)
	change(fiber.Map{"nickname": "Do"}, 200)

	// The same values again write nothing.
	synced := func() (n int) {
		t.Helper()
		if err := e.DB.Get(&n, `SELECT count(*) FROM events WHERE environment_id=$1 AND type='user.profile_synced'`, e.EnvID); err != nil {
			t.Fatal(err)
		}
		return
	}
	before := synced()
	login()
	if synced() != before {
		t.Fatal("an unchanged profile was synced again")
	}

	// A value the schema refuses never blocks the sign-in; what the
	// directory stops sending is cleared.
	dir.SetAttribute(dora, "departmentNumber", strings.Repeat("x", 21))
	dir.SetAttribute(dora, "businessCategory")
	login()
	e.wantProfile(user, `{"level":7,"nickname":"Do"}`)
	if skipped := toString(e.eventData("user.profile_synced")["skipped"]); skipped != `["department"]` {
		t.Fatalf("skipped = %s", skipped)
	}
	if changes, found := e.eventData("user.profile_synced")["changes"]; found {
		t.Fatalf("a synced profile recorded its values: %v", changes)
	}

	// Another organization's user keeps their profile (decision A).
	other := e.ID("POST", e.Base+"/organizations", fiber.Map{"name": "Globex"})
	e.Join(other, user)
	e.Must("PATCH", e.Base+"/users/"+user, e.Owner, fiber.Map{"home_organization_id": other}, 204)
	dir.SetAttribute(dora, "departmentNumber", "Foreign")
	login()
	e.wantProfile(user, `{"level":7,"nickname":"Do"}`)
	e.Must("PATCH", e.Base+"/users/"+user, e.Owner, fiber.Map{"home_organization_id": e.Org}, 204)
	login()
	e.wantProfile(user, `{"department":"Foreign","level":7,"nickname":"Do"}`)

	// Clearing the mapping keeps what was synced and stops the sync; other
	// edits keep the mapping.
	e.Must("PATCH", connections+"/"+conn, e.Owner, fiber.Map{"name": "Active Directory"}, 204)
	if got := e.Must("GET", connections+"/"+conn, e.Owner, nil, 200).JSON["profile_mapping"].(map[string]any); len(got) != 3 {
		t.Fatalf("mapping after another edit = %v", got)
	}
	e.Must("PATCH", connections+"/"+conn, e.Owner, fiber.Map{"profile_mapping": fiber.Map{}}, 204)
	dir.SetAttribute(dora, "departmentNumber", "Sales")
	login()
	e.wantProfile(user, `{"department":"Foreign","level":7,"nickname":"Do"}`)

	// A SCIM directory of the organization that maps an attribute wins over
	// single sign-on, while it has a live credential.
	e.Must("PATCH", connections+"/"+conn, e.Owner, fiber.Map{"profile_mapping": mapping}, 204)
	cred := e.Must("POST", e.Base+"/provisioning-credentials", e.Owner, fiber.Map{"name": "Directory", "organization_id": e.Org, "adopt_existing_members": true, "profile_mapping": fiber.Map{"department": scimEnterprise + ":department"}}, 201).JSON
	scim := &scimClient{e: e, header: map[string]string{"Authorization": "Bearer " + cred["secret"].(string)}}
	scim.must("POST", "/Users", `{"userName":"dora@example.com","externalId":"dora","`+scimEnterprise+`":{"department":"Directory"}}`, 201)
	dir.SetAttribute(dora, "employeeType", "8")
	login()
	e.wantProfile(user, `{"department":"Directory","level":8,"nickname":"Do"}`)
	e.Must("DELETE", e.Base+"/provisioning-credentials/"+cred["id"].(string), e.Owner, nil, 204)
	login()
	e.wantProfile(user, `{"department":"Sales","level":8,"nickname":"Do"}`)

	// An environment connection has no organization to own a profile.
	e.Must("POST", connections, e.Owner, fiber.Map{"name": "Social", "provider": "google", "client_id": "x", "client_secret": "y", "profile_mapping": fiber.Map{"department": "dept"}}, 400)
}

// TestProfileFromSCIM: create, replace and patch fill the mapped attributes,
// and reads return them where the directory keeps them.
func TestProfileFromSCIM(t *testing.T) {
	e := newEnv(t)
	e.idpSchema()
	scim, _ := newSCIM(t, e)
	path := e.Base + "/provisioning-connections/" + scim.connection + "/profile-mapping"
	e.Must("PUT", path, e.Owner, fiber.Map{}, 400)
	e.Must("PUT", path, e.Owner, fiber.Map{"profile_mapping": fiber.Map{"nickname": "nickName"}}, 400)
	e.Must("PUT", path, e.Owner, fiber.Map{"profile_mapping": fiber.Map{"department": "password"}}, 400)
	e.Must("PUT", e.Base+"/provisioning-connections/00000000-0000-0000-0000-00000000dead/profile-mapping", e.Owner, fiber.Map{"profile_mapping": fiber.Map{}}, 404)

	// Unmapped: ignored as before.
	scim.must("POST", "/Users", `{"userName":"zoe@example.com","externalId":"zoe","title":"5"}`, 201)
	e.wantProfile(e.userID("zoe@example.com"), `{}`)

	e.Must("PUT", path, e.Owner, fiber.Map{"profile_mapping": fiber.Map{"department": scimEnterprise + ":department", "level": "title", "skills": "urn:acme:2.0:User:skills"}}, 204)
	if data := e.eventData("provisioning_connection.updated"); data["organization_id"] != e.Org {
		t.Fatalf("event = %v", data)
	}
	list := e.Must("GET", e.Base+"/provisioning-credentials", e.Owner, nil, 200).Body
	if !strings.Contains(list, `"level":"title"`) {
		t.Fatalf("credentials = %s", list)
	}

	created := scim.must("POST", "/Users", `{"userName":"nina@example.com","externalId":"nina","title":"3","`+scimEnterprise+`":{"department":"Ops"},"urn:acme:2.0:User":{"skills":["go"]}}`, 201)
	id := created.JSON["id"].(string)
	e.wantProfile(id, `{"department":"Ops","level":3,"skills":["go"]}`)
	for _, res := range []scimResponse{created, scim.must("GET", "/Users/"+id, "", 200)} {
		extension, _ := res.JSON[scimEnterprise].(map[string]any)
		if extension["department"] != "Ops" || res.JSON["title"] != float64(3) || !strings.Contains(toString(res.JSON["schemas"]), scimEnterprise) {
			t.Fatalf("read back: %s", res.Body)
		}
	}
	if projected := scim.must("GET", "/Users/"+id+"?attributes="+scimEnterprise+":department", "", 200); !strings.Contains(projected.Body, "Ops") || strings.Contains(projected.Body, "skills") {
		t.Fatalf("projected: %s", projected.Body)
	}

	// PATCH touches only what it names; a refused value does not fail it.
	patch := func(ops string) {
		t.Helper()
		scim.must("PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+ops+`]}`, 200)
	}
	patch(`{"op":"replace","path":"` + scimEnterprise + `:department","value":"R&D"}`)
	e.wantProfile(id, `{"department":"R&D","level":3,"skills":["go"]}`)
	patch(`{"op":"Add","path":"urn:acme:2.0:User:skills","value":["sql"]},{"op":"Replace","value":{"title":"4","active":true}}`)
	e.wantProfile(id, `{"department":"R&D","level":4,"skills":["go","sql"]}`)
	patch(`{"op":"replace","value":{"displayName":"Nina"}}`)
	e.wantProfile(id, `{"department":"R&D","level":4,"skills":["go","sql"]}`)
	patch(`{"op":"remove","path":"title"}`)
	e.wantProfile(id, `{"department":"R&D","skills":["go","sql"]}`)
	patch(`{"op":"replace","path":"title","value":"boss"}`)
	e.wantProfile(id, `{"department":"R&D","skills":["go","sql"]}`)

	// Renaming the user in the same call still records that change, in its own
	// event, and no event carries the attributes' values.
	patch(`{"op":"replace","value":{"userName":"nina2@example.com","title":"6"}}`)
	e.wantProfile(id, `{"department":"R&D","level":6,"skills":["go","sql"]}`)
	if changes, _ := e.eventData("user.updated")["changes"].(map[string]any); len(changes) != 1 || !jsonEqual(changes["email"], []any{"nina@example.com", "nina2@example.com"}) {
		t.Fatalf("changes = %v", changes)
	}
	patch(`{"op":"replace","value":{"userName":"nina@example.com"}}`)
	e.noProfileValues("R&D", "Ops", "sql")

	// PUT is the whole resource: what it lacks is cleared.
	scim.must("PUT", "/Users/"+id, `{"userName":"nina@example.com","externalId":"nina","title":"9"}`, 200)
	e.wantProfile(id, `{"level":9}`)

	// A member whose home is another organization is neither written nor read.
	other := e.ID("POST", e.Base+"/organizations", fiber.Map{"name": "Globex"})
	e.Join(other, id)
	e.Must("PATCH", e.Base+"/users/"+id, e.Owner, fiber.Map{"home_organization_id": other}, 204)
	e.Must("PATCH", e.Base+"/users/"+id+"/profile", e.Owner, fiber.Map{"department": "Secret"}, 200)
	patch(`{"op":"replace","path":"title","value":"1"}`)
	e.wantProfile(id, `{"department":"Secret","level":9}`)
	if res := scim.must("GET", "/Users/"+id, "", 200); strings.Contains(res.Body, "Secret") {
		t.Fatalf("another organization's profile leaked: %s", res.Body)
	}
	e.Must("PATCH", e.Base+"/users/"+id, e.Owner, fiber.Map{"home_organization_id": e.Org}, 204)

	// Unmarking the attribute stops the sync without touching the mapping.
	e.Must("PUT", e.Base+"/user-schema", e.Owner, fiber.Map{"schema": fiber.Map{"type": "object"}}, 200)
	patch(`{"op":"replace","path":"title","value":"2"}`)
	e.wantProfile(id, `{"department":"Secret","level":9}`)
}

// TestProfileMappingInThePortal: an organization's administrators see the
// marked attributes only and map their own connections.
func TestProfileMappingInThePortal(t *testing.T) {
	e := newEnv(t)
	e.idpSchema()
	e.Must("POST", e.Base+"/application-resources", e.Owner, fiber.Map{"application_id": e.Client, "resource_id": e.IAMResource()}, 201)
	e.makeOrgAdmin(e.Org, e.Alice)
	alice := e.orgAdminToken(e.Org, e.AliceEmail)
	mallory := e.User("Mallory", "mallory@example.com")
	e.Join(e.Org, mallory)
	e.Must("POST", e.Base+"/role-assignments", e.Owner, fiber.Map{"organization_id": e.Org, "user_id": mallory, "role_id": e.systemRole("org_user_manager")}, 204)
	reader := e.orgAdminToken(e.Org, "mallory@example.com")
	admin := "/api/v1/environments/" + e.EnvID + "/organizations/" + e.Org + "/admin"

	attributes := e.Must("GET", admin+"/profile-attributes", alice, nil, 200)
	if strings.Contains(attributes.Body, "nickname") || len(attributes.JSON["items"].([]any)) != 3 {
		t.Fatalf("attributes = %s", attributes.Body)
	}
	first := attributes.JSON["items"].([]any)[0].(map[string]any)
	if first["name"] != "department" || first["title"] != "Department" || toString(first["types"]) != `["string"]` {
		t.Fatalf("attribute = %v", first)
	}

	mapping := fiber.Map{"department": "title"}
	issued := e.Must("POST", admin+"/directories", alice, fiber.Map{"name": "Okta", "profile_mapping": mapping}, 201).JSON
	path := admin + "/directory-connections/" + issued["connection_id"].(string) + "/profile-mapping"
	e.Must("PUT", path, reader, fiber.Map{"profile_mapping": mapping}, 403)
	e.Must("PUT", path, alice, fiber.Map{"profile_mapping": fiber.Map{"nickname": "nickName"}}, 400)
	e.Must("PUT", path, alice, fiber.Map{"profile_mapping": fiber.Map{"level": "title"}}, 204)
	if list := e.Must("GET", admin+"/directories", alice, nil, 200).Body; !strings.Contains(list, `"profile_mapping":{"level":"title"}`) {
		t.Fatalf("directories = %s", list)
	}

	globex := e.ID("POST", e.Base+"/organizations", fiber.Map{"name": "Globex"})
	foreign := e.Must("POST", e.Base+"/provisioning-credentials", e.Owner, fiber.Map{"name": "Globex", "organization_id": globex}, 201).JSON["connection_id"].(string)
	e.Must("PUT", admin+"/directory-connections/"+foreign+"/profile-mapping", alice, fiber.Map{"profile_mapping": mapping}, 404)
}

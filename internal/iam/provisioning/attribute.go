package provisioning

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
)

// CoreUserSchema is the SCIM core User schema, whose attributes are named
// without it.
const CoreUserSchema = "urn:ietf:params:scim:schemas:core:2.0:User"

// AttributePath is a SCIM attribute a connection can map to the profile:
// title, name.givenName, addresses[type eq "work"].locality or
// urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department.
// Names are case-insensitive.
type AttributePath struct {
	Schema    string // extension URN, "" for core attributes
	Attribute string
	// FilterBy and FilterValue pick one element of a multi-valued
	// attribute: type eq "work", primary eq true.
	FilterBy    string
	FilterValue string
	Sub         string
}

var attributePattern = regexp.MustCompile(`(?i)^([a-z$][a-z0-9_$-]*)(?:\[\s*(type|value|primary)\s+eq\s+(?:"([^"\\]*)"|(true|false))\s*\])?(?:\.([a-z$][a-z0-9_$-]*))?$`)

// ParseAttributePath reads a path; false when it is not one of the forms
// above.
func ParseAttributePath(raw string) (AttributePath, bool) {
	raw = strings.TrimSpace(raw)
	var p AttributePath
	if len(raw) > 4 && strings.EqualFold(raw[:4], "urn:") {
		// The URN has dots and colons: its last colon, before any filter,
		// starts the attribute.
		name, _, _ := strings.Cut(raw, "[")
		at := strings.LastIndex(name, ":")
		p.Schema, raw = raw[:at], raw[at+1:]
		if strings.EqualFold(p.Schema, CoreUserSchema) {
			p.Schema = ""
		}
	}
	m := attributePattern.FindStringSubmatch(raw)
	if m == nil {
		return AttributePath{}, false
	}
	p.Attribute, p.FilterBy, p.FilterValue, p.Sub = m[1], strings.ToLower(m[2]), m[3]+strings.ToLower(m[4]), m[5]
	return p, true
}

// ValidateProfileMapping checks the SCIM attributes that fill the profile of
// a connection's users.
func ValidateProfileMapping(m user.AttributeMapping) error {
	for _, name := range m.Names() {
		p, ok := ParseAttributePath(m[name])
		if !ok {
			return errx.Validation("profile_mapping." + name + ` must be a SCIM attribute such as title, name.givenName or urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department`)
		}
		if p.Schema == "" && strings.EqualFold(p.Attribute, "password") {
			return errx.Validation("profile_mapping." + name + " cannot read a password attribute")
		}
	}
	return nil
}

// AttributeValues reads the mapped attributes of a complete resource (create
// and replace), by profile attribute; null for those it does not have.
func AttributeValues(m user.AttributeMapping, resource map[string]any) map[string]json.RawMessage {
	return m.Values(func(source string) any {
		p, ok := ParseAttributePath(source)
		if !ok {
			return nil
		}
		value, _ := p.find(resource)
		return value
	})
}

// PatchValues is what one PATCH operation does to the mapped attributes, laid
// over values (by profile attribute, the ones earlier operations set).
// Attributes the operation does not name are left out. current are the stored
// values, which add and remove change when they are lists.
func PatchValues(m user.AttributeMapping, values, current map[string]json.RawMessage, op, path string, value any) {
	for name, source := range m {
		p, ok := ParseAttributePath(source)
		if !ok {
			continue
		}
		was := current[name]
		if v, ok := values[name]; ok {
			was = v
		}
		var stored any
		if len(was) > 0 {
			decoder := json.NewDecoder(bytes.NewReader(was))
			decoder.UseNumber() // as the operation's value is read
			_ = decoder.Decode(&stored)
		}
		next, named := p.patch(op, path, value, stored)
		if !named {
			continue
		}
		raw, err := json.Marshal(next)
		if err != nil {
			raw = json.RawMessage("null")
		}
		values[name] = raw
	}
}

// patch is the attribute's value after an operation; false when the operation
// is about something else.
func (p AttributePath) patch(op, path string, value, stored any) (any, bool) {
	remove := op == "remove"
	if path == "" {
		object, _ := value.(map[string]any)
		for _, key := range slices.Sorted(maps.Keys(object)) {
			// A path-less value names attributes as the resource does, or
			// by whole paths ("name.givenName", "urn:…:User:department").
			if next, named := p.patch(op, key, object[key], stored); named {
				return next, true
			}
		}
		return nil, false
	}
	if p.Schema != "" && strings.EqualFold(path, p.Schema) {
		if remove {
			return nil, true
		}
		object, _ := value.(map[string]any)
		return p.within(object)
	}
	q, ok := ParseAttributePath(path)
	if !ok || !strings.EqualFold(q.Schema, p.Schema) || !strings.EqualFold(q.Attribute, p.Attribute) {
		return nil, false
	}
	sameFilter := q.FilterBy == p.FilterBy && strings.EqualFold(q.FilterValue, p.FilterValue)
	switch {
	case sameFilter && strings.EqualFold(q.Sub, p.Sub):
		if remove {
			return nil, true
		}
		return p.added(op, value, stored), true
	case sameFilter && q.Sub == "": // the parent object of the mapped sub-attribute
		if remove {
			return nil, true
		}
		object, isObject := value.(map[string]any)
		if !isObject {
			return p.fromList(op, value)
		}
		v, found := member(object, p.Sub)
		return v, found
	case p.FilterBy != "" && q.FilterBy == "" && q.Sub == "": // the whole list
		if remove {
			return nil, true
		}
		return p.fromList(op, value)
	case p.FilterBy == "" && p.Sub == "" && q.FilterBy == "value" && q.Sub == "" && remove:
		list, isList := stored.([]any)
		if !isList {
			return nil, false
		}
		kept := []any{}
		for _, item := range list {
			if text, _ := scalarOf(item).(string); !strings.EqualFold(text, q.FilterValue) {
				kept = append(kept, item)
			}
		}
		return kept, true
	}
	return nil, false
}

// fromList finds the mapped element in a list a PATCH sent: replace clears an
// attribute whose element is missing, add leaves it.
func (p AttributePath) fromList(op string, value any) (any, bool) {
	v, found := p.within(map[string]any{p.Attribute: value})
	return v, found || op == "replace"
}

// added is value, or the stored list with it when op adds to a list.
func (p AttributePath) added(op string, value, stored any) any {
	have, isList := stored.([]any)
	more, adds := value.([]any)
	if op != "add" || !isList || !adds {
		return simplify(value)
	}
	out := append([]any{}, have...)
	for _, item := range simplify(more).([]any) {
		duplicate := false
		for _, old := range out {
			duplicate = duplicate || reflect.DeepEqual(old, item)
		}
		if !duplicate {
			out = append(out, item)
		}
	}
	return out
}

// find reads the attribute of a resource.
func (p AttributePath) find(resource map[string]any) (any, bool) {
	if p.Schema == "" {
		return p.within(resource)
	}
	extension, _ := member(resource, p.Schema)
	object, _ := extension.(map[string]any)
	return p.within(object)
}

// within reads the attribute of the object that holds it.
func (p AttributePath) within(object map[string]any) (any, bool) {
	value, ok := member(object, p.Attribute)
	if !ok {
		return nil, false
	}
	if list, isList := value.([]any); isList && (p.FilterBy != "" || p.Sub != "") {
		value, ok = nil, false
		for _, item := range list {
			element, _ := item.(map[string]any)
			if element != nil && p.matches(element) {
				value, ok = element, true
				break
			}
		}
	} else if p.FilterBy != "" {
		return nil, false
	}
	if !ok {
		return nil, false
	}
	if p.Sub == "" {
		return simplify(value), true
	}
	element, _ := value.(map[string]any)
	return member(element, p.Sub)
}

func (p AttributePath) matches(element map[string]any) bool {
	if p.FilterBy == "" {
		return true
	}
	value, _ := member(element, p.FilterBy)
	switch v := value.(type) {
	case string:
		return strings.EqualFold(v, p.FilterValue)
	case bool:
		return v == (p.FilterValue == "true")
	}
	return p.FilterBy == "primary" && p.FilterValue == "false" && value == nil
}

// Place puts the attribute in a resource IAMKit returns, unless the resource
// already has it.
func (p AttributePath) Place(resource map[string]any, value any) {
	object := resource
	if p.Schema != "" {
		extension, found := member(resource, p.Schema)
		object, _ = extension.(map[string]any)
		if !found || object == nil {
			object = map[string]any{}
			resource[p.Schema] = object
			schemas, _ := resource["schemas"].([]any)
			resource["schemas"] = append(schemas, p.Schema)
		}
	}
	if _, found := p.within(object); found {
		return
	}
	if p.FilterBy == "" && p.Sub == "" {
		object[p.Attribute] = value
		return
	}
	key := p.Attribute
	for have := range object {
		if strings.EqualFold(have, key) {
			key = have
		}
	}
	if p.FilterBy == "" {
		parent, _ := object[key].(map[string]any)
		if parent == nil {
			if object[key] != nil {
				return
			}
			parent = map[string]any{}
			object[key] = parent
		}
		parent[p.Sub] = value
		return
	}
	list, _ := object[key].([]any)
	for _, item := range list {
		if element, _ := item.(map[string]any); element != nil && p.matches(element) {
			if p.Sub != "" {
				element[p.Sub] = value
			}
			return
		}
	}
	element := map[string]any{p.FilterBy: p.FilterValue}
	if p.FilterBy == "primary" {
		element[p.FilterBy] = p.FilterValue == "true"
	}
	sub := p.Sub
	if sub == "" {
		sub = "value"
	}
	element[sub] = value
	object[key] = append(list, element)
}

// member reads a key ignoring case, as SCIM attribute names do.
func member(object map[string]any, name string) (any, bool) {
	if v, ok := object[name]; ok {
		return v, true
	}
	for key, v := range object {
		if strings.EqualFold(key, name) {
			return v, true
		}
	}
	return nil, false
}

// simplify turns {"value": x} elements into x, the way directories write
// multi-valued attributes and references such as the manager.
func simplify(value any) any {
	list, ok := value.([]any)
	if !ok {
		return scalarOf(value)
	}
	out := make([]any, len(list))
	for i, item := range list {
		out[i] = scalarOf(item)
	}
	return out
}

func scalarOf(value any) any {
	if object, ok := value.(map[string]any); ok {
		if v, found := member(object, "value"); found {
			return v
		}
	}
	return value
}

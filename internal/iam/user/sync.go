package user

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// Limits of a connection's profile mapping.
const (
	MaxAttributeMappings = 50
	MaxAttributeSource   = 512
)

// AttributeMapping names, by profile attribute, the identity provider's
// attribute that fills it for the users of one connection (single sign-on or
// SCIM). Only schema properties marked x-iamkit-idp are synced.
type AttributeMapping map[string]string

// Normalized trims the sources. nil stays nil: it means "not given" on an
// update.
func (m AttributeMapping) Normalized() AttributeMapping {
	if m == nil {
		return nil
	}
	out := make(AttributeMapping, len(m))
	for name, source := range m {
		out[name] = strings.TrimSpace(source)
	}
	return out
}

// Validate checks the shape of the mapping; what a source looks like depends
// on the provider and is checked by its module.
func (m AttributeMapping) Validate() error {
	if len(m) > MaxAttributeMappings {
		return errx.Validation("profile_mapping has at most 50 attributes")
	}
	for name, source := range m {
		if name == "" {
			return errx.Validation("profile_mapping needs the name of each profile attribute")
		}
		if source == "" || len(source) > MaxAttributeSource || strings.ContainsFunc(source, func(r rune) bool { return r < ' ' }) {
			return errx.Validation("profile_mapping." + name + " must name the identity provider's attribute, in at most 512 characters")
		}
	}
	return nil
}

// Names are the mapped profile attributes, in alphabetical order.
func (m AttributeMapping) Names() []string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// Values reads every mapped attribute with lookup, by profile attribute; what
// the provider did not send (nil) is null, which clears it.
func (m AttributeMapping) Values(lookup func(source string) any) map[string]json.RawMessage {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]json.RawMessage, len(m))
	for name, source := range m {
		raw, err := json.Marshal(lookup(source))
		if err != nil {
			raw = json.RawMessage("null")
		}
		out[name] = raw
	}
	return out
}

// CheckMapped refuses a mapping of attributes the schema does not mark
// x-iamkit-idp.
func (s Schema) CheckMapped(m AttributeMapping) error {
	if len(m) == 0 {
		return nil
	}
	marked, err := s.IdPProperties()
	if err != nil {
		return err
	}
	for _, name := range m.Names() {
		if !slices.ContainsFunc(marked, func(p Property) bool { return p.Name == name }) {
			return errx.Validation("profile attribute " + name + " cannot be mapped: the user schema does not mark it x-iamkit-idp")
		}
	}
	return nil
}

// IdPProperties are the properties identity providers fill, none without a
// schema.
func (s Schema) IdPProperties() ([]Property, error) {
	if s.Version == 0 {
		return []Property{}, nil
	}
	properties, err := Properties(s.Schema)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(properties, func(p Property) bool { return !p.IdP }), nil
}

// ProfileSync is what a sync does to a profile.
type ProfileSync struct {
	Profile json.RawMessage
	// Changed and Skipped name the attributes that changed and those whose
	// value the schema refused, in alphabetical order.
	Changed []string
	Skipped []string
}

// SyncProfile lays the values an identity provider sent over a profile. Only
// properties the schema marks x-iamkit-idp are touched; one that is not in
// values stays, and null, "" or [] clears it. Values are converted to the
// property's type (providers send text) and checked against the schema one by
// one: a refused value clears the attribute, since the provider no longer
// says what is stored, and never fails the sign-in or the directory's call.
func SyncProfile(current json.RawMessage, schema Schema, values map[string]json.RawMessage, validator SchemaValidator) (ProfileSync, error) {
	out := ProfileSync{Profile: current, Changed: []string{}, Skipped: []string{}}
	properties, err := schema.IdPProperties()
	if err != nil {
		return out, err
	}
	single, err := singleSchema(schema.Schema, len(properties) > 0)
	if err != nil {
		return out, err
	}
	object := map[string]json.RawMessage{}
	_ = json.Unmarshal(current, &object)
	if object == nil {
		object = map[string]json.RawMessage{}
	}
	size := len(current)
	for _, p := range properties {
		sent, ok := values[p.Name]
		if !ok {
			continue
		}
		old, had := object[p.Name]
		value, set := p.convert(sent)
		if set {
			one, err := json.Marshal(map[string]json.RawMessage{p.Name: value})
			if err != nil || !storable(value) || validator.Validate(single, one) != nil || size-len(old)+len(one) > identity.MetadataMaxSize {
				out.Skipped = append(out.Skipped, p.Name)
				set = false
			}
		}
		switch {
		case set && !(had && sameJSON(old, value)):
			object[p.Name] = value
			size += len(value) - len(old) + len(p.Name) + 4
		case !set && had:
			delete(object, p.Name)
		default:
			continue
		}
		out.Changed = append(out.Changed, p.Name)
	}
	if len(out.Changed) == 0 {
		return out, nil
	}
	if out.Profile, err = json.Marshal(object); err != nil {
		return out, errx.Wrap(err, "encode profile", errx.TypeInternal)
	}
	return out, nil
}

// singleSchema is the schema one property is checked against: the rules about
// other properties go, since the profile may not have them yet.
func singleSchema(schema json.RawMessage, needed bool) (json.RawMessage, error) {
	if !needed {
		return nil, nil
	}
	object := map[string]json.RawMessage{}
	if err := json.Unmarshal(schema, &object); err != nil {
		return nil, errx.Validation("schema must be a JSON object")
	}
	for _, key := range []string{"$ref", "required", "minProperties", "dependentRequired", "dependentSchemas", "allOf", "anyOf", "oneOf", "not", "if", "then", "else"} {
		delete(object, key)
	}
	out, err := json.Marshal(object)
	if err != nil {
		return nil, errx.Wrap(err, "encode user schema", errx.TypeInternal)
	}
	return out, nil
}

// convert turns a provider's value into the property's type and reports
// whether there is one. What cannot be converted is returned as sent, for the
// schema to refuse.
func (p Property) convert(raw json.RawMessage) (json.RawMessage, bool) {
	value, ok := decode(raw)
	if !ok || value == nil {
		return nil, false
	}
	if s, isText := value.(string); isText {
		if value = strings.TrimSpace(s); value == "" {
			return nil, false
		}
	}
	list, isList := value.([]any)
	if isList && len(list) == 0 {
		return nil, false
	}
	switch {
	case isList && slices.Contains(p.Types, "array"):
		items := make([]any, len(list))
		for i, item := range list {
			items[i] = scalar(item, p.Items)
		}
		value = items
	case isList && len(list) == 1:
		value = scalar(list[0], p.Types)
	case isList:
	case slices.Contains(p.Types, "array") && !slices.Contains(p.Types, kindOf(value)):
		value = []any{scalar(value, p.Items)}
	default:
		value = scalar(value, p.Types)
	}
	out, err := json.Marshal(value)
	return out, err == nil
}

// scalar converts between text, numbers and booleans when none of types is
// what the value already is.
func scalar(value any, types []string) any {
	kind := kindOf(value)
	if len(types) == 0 || slices.Contains(types, kind) || kind == "integer" && slices.Contains(types, "number") {
		return value
	}
	switch v := value.(type) {
	case string:
		if slices.Contains(types, "integer") {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				return n
			}
		}
		if slices.Contains(types, "number") {
			if n, err := strconv.ParseFloat(v, 64); err == nil && !math.IsInf(n, 0) && !math.IsNaN(n) {
				return n
			}
		}
		if slices.Contains(types, "boolean") {
			switch strings.ToLower(v) {
			case "true":
				return true
			case "false":
				return false
			}
		}
	case json.Number:
		if slices.Contains(types, "string") {
			return v.String()
		}
	case bool:
		if slices.Contains(types, "string") {
			return strconv.FormatBool(v)
		}
	}
	return value
}

// kindOf is the JSON Schema type of a decoded value.
func kindOf(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number:
		if _, err := v.Int64(); err == nil {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	}
	return "object"
}

// decode reads one JSON value keeping every digit of its numbers.
func decode(raw json.RawMessage) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	return value, decoder.Decode(&value) == nil
}

func sameJSON(a, b json.RawMessage) bool {
	x, okX := decode(a)
	y, okY := decode(b)
	return okX && okY && reflect.DeepEqual(x, y)
}

// maxValueDepth bounds the nesting of a synced value.
const maxValueDepth = 16

// storable reports whether the database takes the value: it refuses NUL
// characters and numbers out of range, which would fail the sign-in.
func storable(raw json.RawMessage) bool {
	value, ok := decode(raw)
	return ok && storableValue(value, maxValueDepth)
}

func storableValue(value any, depth int) bool {
	if depth == 0 {
		return false
	}
	switch v := value.(type) {
	case string:
		return !strings.ContainsRune(v, 0)
	case json.Number:
		_, err := v.Float64()
		return err == nil
	case []any:
		for _, item := range v {
			if !storableValue(item, depth-1) {
				return false
			}
		}
	case map[string]any:
		for key, item := range v {
			if strings.ContainsRune(key, 0) || !storableValue(item, depth-1) {
				return false
			}
		}
	}
	return true
}

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestMessagesAreCurrent fails when errors.json no longer matches the errx
// calls: run make api-errors and translate what is new.
func TestMessagesAreCurrent(t *testing.T) {
	if testing.Short() {
		t.Skip("loads every package")
	}
	root := filepath.Join("..", "..")
	want, _, err := Generate(root)
	if err != nil {
		t.Fatal(err)
	}
	var messages []string
	if err := json.Unmarshal(want, &messages); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{
		"API key not found",                                    // a literal
		"{{0}} must be at most {{1}} characters",               // a concatenation
		"password must be {{0}}-{{1}} characters long",         // Sprintf in a map
		"the user already holds this role in the organization", // through a helper
		"invalid verification code",                            // a constant
	} {
		if !slices.Contains(messages, m) {
			t.Errorf("missing %q", m)
		}
	}
	got, err := os.ReadFile(filepath.Join(root, Output))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal(Output + " is stale: run make api-errors, then translate the new messages in errors.es.json")
	}
}

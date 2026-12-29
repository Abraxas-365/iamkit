package authsecret

import (
	"bytes"
	"strings"
	"testing"
)

func TestSuccessor(t *testing.T) {
	g := Generator{}
	raw, _, err := g.Generate("ik_refresh_")
	if err != nil {
		t.Fatal(err)
	}
	salt, err := g.Salt()
	if err != nil {
		t.Fatal(err)
	}
	next, hash := g.Successor("ik_refresh_", raw, salt)
	if !strings.HasPrefix(next, "ik_refresh_") || len(next) != len(raw) || !bytes.Equal(hash, g.Hash(next)) {
		t.Fatalf("successor %q of %q", next, raw)
	}
	if again, _ := g.Successor("ik_refresh_", raw, salt); again != next {
		t.Fatal("successor is not stable")
	}
	// Neither the spent token nor the stored salt gives it alone.
	other, _ := g.Salt()
	if got, _ := g.Successor("ik_refresh_", raw, other); got == next {
		t.Fatal("the salt does not matter")
	}
	if got, _ := g.Successor("ik_refresh_", next, salt); got == next {
		t.Fatal("the token does not matter")
	}
}

package authsecret

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"

	"github.com/Abraxas-365/iamkit/internal/cryptox"
	"github.com/Abraxas-365/iamkit/internal/errx"
)

type Generator struct{ cryptox.Generator }

func (Generator) Code() (string, error) {
	number, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		return "", errx.Wrap(err, "generate challenge code", errx.TypeInternal)
	}
	return fmt.Sprintf("%08d", number), nil
}

func (Generator) Salt() ([]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, errx.Wrap(err, "credential generation failed", errx.TypeInternal)
	}
	return salt, nil
}

// Successor is HMAC-SHA256 keyed by raw (256 random bits) over the salt.
func (Generator) Successor(prefix, raw string, salt []byte) (string, []byte) {
	mac := hmac.New(sha256.New, []byte(raw))
	mac.Write(salt)
	next := prefix + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return next, cryptox.Hash(next)
}

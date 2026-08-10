package apikey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

const (
	keyPrefix  = "dbk_"
	secretSize = 32
)

var ErrInvalid = errors.New("invalid API key")

type Codec struct {
	pepper []byte
}

func NewCodec(pepper string) Codec {
	return Codec{pepper: []byte(pepper)}
}

func (c Codec) Generate(id string) (value string, prefix string, hash []byte, err error) {
	secretBytes := make([]byte, secretSize)
	if _, err = rand.Read(secretBytes); err != nil {
		return "", "", nil, err
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	value = keyPrefix + id + "_" + secret
	prefix = keyPrefix + id + "_"
	return value, prefix, c.hash(id, secret), nil
}

func (c Codec) Parse(value string) (id, secret string, err error) {
	if !strings.HasPrefix(value, keyPrefix) {
		return "", "", ErrInvalid
	}
	parts := strings.SplitN(strings.TrimPrefix(value, keyPrefix), "_", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", ErrInvalid
	}
	decoded, decodeErr := base64.RawURLEncoding.DecodeString(parts[1])
	if decodeErr != nil || len(decoded) != secretSize {
		return "", "", ErrInvalid
	}
	return parts[0], parts[1], nil
}

func (c Codec) Verify(id, secret string, expected []byte) bool {
	return hmac.Equal(c.hash(id, secret), expected)
}

func (c Codec) hash(id, secret string) []byte {
	mac := hmac.New(sha256.New, c.pepper)
	_, _ = mac.Write([]byte(id))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(secret))
	return mac.Sum(nil)
}

package apikey

import (
	"bytes"
	"testing"
)

func TestCodecGenerateParseAndVerify(t *testing.T) {
	codec := NewCodec("01234567890123456789012345678901")
	value, prefix, hash, err := codec.Generate("abcdefghijklmnopqrstuvwx12")
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if value == "" || prefix == "" || bytes.Contains(hash, []byte(value)) {
		t.Fatalf("Generate() returned invalid credential material")
	}
	id, secret, err := codec.Parse(value)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if id != "abcdefghijklmnopqrstuvwx12" {
		t.Fatalf("Parse() id = %q", id)
	}
	if !codec.Verify(id, secret, hash) {
		t.Fatal("Verify() rejected generated credential")
	}
	if codec.Verify(id, secret+"x", hash) {
		t.Fatal("Verify() accepted modified secret")
	}
}

func TestCodecRejectsMalformedKeys(t *testing.T) {
	codec := NewCodec("01234567890123456789012345678901")
	for _, value := range []string{
		"",
		"invalid",
		"dbk_missing-secret",
		"dbk_id_not-base64!",
		"dbk_id_c2hvcnQ",
	} {
		if _, _, err := codec.Parse(value); err == nil {
			t.Errorf("Parse(%q) succeeded", value)
		}
	}
}

func TestCodecPepperSeparatesHashes(t *testing.T) {
	first := NewCodec("11111111111111111111111111111111")
	second := NewCodec("22222222222222222222222222222222")
	value, _, hash, err := first.Generate("abcdefghijklmnopqrstuvwx12")
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	id, secret, err := first.Parse(value)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if second.Verify(id, secret, hash) {
		t.Fatal("Verify() accepted a hash produced with another pepper")
	}
}

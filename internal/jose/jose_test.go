package jose

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

func TestStrictInputs(t *testing.T) {
	if _, err := UnB64("YWJj\nZGVm"); err == nil {
		t.Error("base64 with a line feed accepted")
	}
	if _, err := UnB64("YWJj\rZGVm"); err == nil {
		t.Error("base64 with a carriage return accepted")
	}
	// The eight small-order points of Curve25519 in Edwards form (RFC 8032
	// encodings); none may serve as a public key.
	small := []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	}
	for _, h := range small {
		raw, _ := hex.DecodeString(h)
		if SoundKey(raw) {
			t.Errorf("small-order key %s accepted", h)
		}
		if _, err := (JWK{Kty: "OKP", Crv: "Ed25519", X: B64(raw)}).Key(); err == nil {
			t.Errorf("small-order JWK %s accepted", h)
		}
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	if !SoundKey(pub) {
		t.Error("an ordinary key was refused")
	}
}

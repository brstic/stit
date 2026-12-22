package relay

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/brstic/stit/internal/jose"
)

// Admitting clients that show no key does not admit one that shows another.
func TestKeylessClients(t *testing.T) {
	key := func(b byte) ed25519.PublicKey {
		return ed25519.NewKeyFromSeed(append(make([]byte, 31), b)).Public().(ed25519.PublicKey)
	}
	shown := func(k ed25519.PublicKey) *tls.ConnectionState {
		return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: k}}}
	}
	jkt := jose.Thumbprint(key(1))
	for _, c := range []struct {
		name    string
		keyless bool
		cs      *tls.ConnectionState
		want    string
	}{
		{"none", false, &tls.ConnectionState{}, ReasonNoClientKey},
		{"none, admitted", true, &tls.ConnectionState{}, ""},
		{"another", false, shown(key(2)), ReasonClientKey},
		{"another, keyless admitted", true, shown(key(2)), ReasonClientKey},
		{"its own", false, shown(key(1)), ""},
	} {
		if got := (&Relay{KeylessClients: c.keyless}).checkClientKey(c.cs, jkt); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

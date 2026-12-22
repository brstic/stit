package control

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"

	"github.com/brstic/stit/examples"
)

// maker is a manufacturer of hardware keys.
type maker struct {
	t   *testing.T
	crt *x509.Certificate
	key *ecdsa.PrivateKey
}

func newMaker(t *testing.T, name string) maker {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Unix(0, 0), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	return maker{t, crt, k}
}

func (m maker) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.crt.Raw})
}

// batch is the certificate and key a series of one model carries; model nil
// leaves out which model it is.
func (m maker) batch(model []byte) ([]byte, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), BasicConstraintsValid: true, NotBefore: time.Unix(0, 0), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		Subject: pkix.Name{Country: []string{"SE"}, Organization: []string{"Maker"}, OrganizationalUnit: []string{"Authenticator Attestation"}, CommonName: "Series 1"}}
	if model != nil {
		v, _ := asn1.Marshal(model)
		tpl.ExtraExtensions = []pkix.Extension{{Id: oidAAGUID, Value: v}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, m.crt, k.Public(), m.key)
	if err != nil {
		m.t.Fatal(err)
	}
	return der, k
}

// registerWith registers x with a statement of a maker instead of the
// authenticator's own.
func (k keyring) registerWith(x key, crt []byte, by *ecdsa.PrivateKey) Result {
	k.t.Helper()
	b := k.do("POST", "/v1/passkeys/register/begin", nil)
	if b.Status != 200 {
		return b
	}
	if !strings.Contains(string(b.Raw), `"attestation":"direct"`) {
		k.t.Fatalf("no attestation asked for: %s", b.Raw)
	}
	o, err := virtualwebauthn.ParseAttestationOptions(string(b.Raw))
	if err != nil {
		k.t.Fatal(err)
	}
	var resp map[string]any
	json.Unmarshal([]byte(virtualwebauthn.CreateAttestationResponse(consoleRP, x.auth, x.cred, *o)), &resp)
	inner := resp["response"].(map[string]any)
	raw, _ := base64.RawURLEncoding.DecodeString(inner["attestationObject"].(string))
	client, _ := base64.RawURLEncoding.DecodeString(inner["clientDataJSON"].(string))
	var object map[string]any
	if err := webauthncbor.Unmarshal(raw, &object); err != nil {
		k.t.Fatal(err)
	}
	ch := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, object["authData"].([]byte)...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, by, digest[:])
	if err != nil {
		k.t.Fatal(err)
	}
	object["attStmt"] = map[string]any{"alg": -7, "sig": sig, "x5c": []any{crt}}
	raw, err = webauthncbor.Marshal(object)
	if err != nil {
		k.t.Fatal(err)
	}
	inner["attestationObject"] = base64.RawURLEncoding.EncodeToString(raw)
	return k.do("POST", "/v1/passkeys/register/finish", resp)
}

const (
	modelA = "2fc0579f-8113-47ea-b116-bb5a8db9202a"
	modelB = "d8522d9f-575b-4866-88a9-ba99fa02f35b"
)

func newKeyOf(t *testing.T, model string) key {
	h, err := ParseAAGUID(model)
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(false)
	copy(k.auth.Aaguid[:], unhex(t, h))
	return k
}

func unhex(t *testing.T, s string) []byte {
	n, ok := new(big.Int).SetString(s, 16)
	if !ok {
		t.Fatal(s)
	}
	return n.FillBytes(make([]byte, 16))
}

// Only a key a listed maker vouches for, of a listed model, is a hardware
// key; what a key says about itself is worth nothing.
func TestHardwareKeysAreThoseTheirMakerVouchesFor(t *testing.T) {
	h := withKeys(t, 2)
	good, other := newMaker(t, "Good Keys"), newMaker(t, "Anybody")
	att, err := NewKeyAttestation(good.pem(), map[string]string{modelA: "Good Key 5"})
	if err != nil {
		t.Fatal(err)
	}
	h.Server.Config.WebAuthn.Attestation = att
	h.NewInstance(connector(1)).Sync()
	number, hash, _ := h.Propose(examples.Workshop("target"))
	approve := func() Result { return h.Approve("vera", number, hash) }
	a, b := newKeyOf(t, modelA).auth.Aaguid, newKeyOf(t, modelB).auth.Aaguid
	vera := keyring{t, h, "token-vera"}

	first := newKeyOf(t, modelA)
	crt, by := good.batch(a[:])
	r := vera.registerWith(first, crt, by)
	want(t, r, 201, "")
	if r.Body["hardware"] != true {
		t.Fatalf("a key with its maker's word: %s", r.Raw)
	}
	want(t, vera.stepUp(first), 200, "")

	// None of these is one.
	soft := newKeyOf(t, modelA)
	for name, reg := range map[string]func() Result{
		"its own word":         func() Result { return vera.register(soft) },
		"an unknown maker":     func() Result { c, k := other.batch(a[:]); return vera.registerWith(newKeyOf(t, modelA), c, k) },
		"a model not listed":   func() Result { c, k := good.batch(b[:]); return vera.registerWith(newKeyOf(t, modelB), c, k) },
		"no model named":       func() Result { c, k := good.batch(nil); return vera.registerWith(newKeyOf(t, modelA), c, k) },
		"a key that is synced": func() Result { x := newKey(true); x.auth.Aaguid = a; return vera.registerWith(x, crt, by) },
	} {
		r := reg()
		want(t, r, 201, "")
		if r.Body["hardware"] != false {
			t.Errorf("%s: counted as a hardware key", name)
		}
	}
	// The certificate of one model for a key that says it is another, and a
	// signature by somebody who only has the certificate.
	want(t, vera.registerWith(newKeyOf(t, modelB), crt, by), 403, "passkey_invalid")
	_, stranger := other.batch(a[:])
	want(t, vera.registerWith(newKeyOf(t, modelA), crt, stranger), 403, "passkey_invalid")

	want(t, approve(), 403, "spare_key_required")
	want(t, vera.registerWith(newKeyOf(t, modelA), crt, by), 201, "")
	// Two there are, but the change was confirmed with neither.
	want(t, vera.stepUp(soft), 200, "")
	want(t, approve(), 403, "hardware_key_required")
	want(t, vera.stepUp(first), 200, "")
	names := 0
	list := vera.do("GET", "/v1/passkeys", nil)
	for _, x := range list.Body["passkeys"].([]any) {
		if x.(map[string]any)["model"] == "Good Key 5" {
			names++
		}
	}
	// The synced key is of that model too, which does not make it one.
	if names != 3 || list.Body["attestation"] != true {
		t.Errorf("keys shown with their model: %d, %s", names, list.Raw)
	}
	// A model that turns out to be bad is taken off the list and ends at once.
	h.Server.Config.WebAuthn.Attestation, _ = NewKeyAttestation(good.pem(), map[string]string{modelB: "Good Key Bio"})
	want(t, approve(), 403, "spare_key_required")
	h.Server.Config.WebAuthn.Attestation = att
	want(t, approve(), 201, "")
}

func TestMakersOfKeysAreCheckedWhenTheyAreRead(t *testing.T) {
	m := newMaker(t, "Good Keys")
	leaf, _ := m.batch(nil)
	models := map[string]string{modelA: "x"}
	for name, c := range map[string]struct {
		pem    []byte
		models map[string]string
	}{
		"no certificate":        {[]byte("nothing"), models},
		"not a CA":              {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), models},
		"no model":              {m.pem(), nil},
		"not an AAGUID":         {m.pem(), map[string]string{"yubikey": "x"}},
		"the AAGUID of nothing": {m.pem(), map[string]string{"00000000-0000-0000-0000-000000000000": "x"}},
	} {
		if _, err := NewKeyAttestation(c.pem, c.models); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

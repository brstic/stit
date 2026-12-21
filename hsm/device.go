// Package hsm signs with Ed25519 keys that never leave a PKCS#11 device.
//
// The device's library is a vendor's native code and the PIN opens every key
// on the token, so both live in a process of their own, stit-hsm: it serves
// "sign this" on a Unix socket, and each key only to the users named for it.
// The control plane, the cosigner and the licence signer run as different
// users and reach only their own keys; none of them loads the library or
// knows the PIN. It is a separate Go module because the binding needs cgo.
package hsm

import (
	"crypto/ed25519"
	"encoding/asn1"
	"errors"
	"fmt"
	"sync"

	"github.com/miekg/pkcs11"
)

// PKCS#11 v3.0 numbers the binding does not name.
const (
	ckkECEdwards           = 0x00000040
	ckmECEdwardsKeyPairGen = 0x00001055
	ckmEDDSA               = 0x00001057
)

// oid 1.3.101.112 as DER; some devices want the curve's printable name.
var ed25519Params = [][]byte{{0x06, 0x03, 0x2b, 0x65, 0x70}, append([]byte{0x13, 0x0c}, "edwards25519"...)}

// Device is an open token.
type Device struct {
	module, token, pin string

	mu   sync.Mutex
	ctx  *pkcs11.Ctx
	sess pkcs11.SessionHandle
	keys map[string]*deviceKey
}

type deviceKey struct {
	priv pkcs11.ObjectHandle
	pub  ed25519.PublicKey
}

// Open loads the vendor's library and logs in to the token with the label.
func Open(module, token, pin string) (*Device, error) {
	d := &Device{module: module, token: token, pin: pin}
	d.ctx = pkcs11.New(module)
	if d.ctx == nil {
		return nil, fmt.Errorf("hsm: %s is not a PKCS#11 library", module)
	}
	if err := d.ctx.Initialize(); err != nil && !is(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
		d.ctx.Destroy()
		return nil, fmt.Errorf("hsm: initialise: %w", err)
	}
	if err := d.login(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func is(err error, codes ...uint) bool {
	var e pkcs11.Error
	if !errors.As(err, &e) {
		return false
	}
	for _, c := range codes {
		if uint(e) == c {
			return true
		}
	}
	return false
}

// login finds the token by its label - slot numbers change between starts -
// and opens the one session everything is done in. The caller holds d.mu or
// has the only reference.
func (d *Device) login() error {
	slots, err := d.ctx.GetSlotList(true)
	if err != nil {
		return fmt.Errorf("hsm: slots: %w", err)
	}
	var found []uint
	for _, s := range slots {
		if ti, err := d.ctx.GetTokenInfo(s); err == nil && ti.Label == d.token {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return fmt.Errorf("hsm: %d tokens are labelled %q, want one", len(found), d.token)
	}
	sess, err := d.ctx.OpenSession(found[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("hsm: session: %w", err)
	}
	if err := d.ctx.Login(sess, pkcs11.CKU_USER, d.pin); err != nil && !is(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
		d.ctx.CloseSession(sess)
		return fmt.Errorf("hsm: login: %w", err)
	}
	d.sess, d.keys = sess, map[string]*deviceKey{}
	return nil
}

// Close logs out and unloads the library.
func (d *Device) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx == nil {
		return
	}
	d.ctx.Logout(d.sess)
	d.ctx.CloseSession(d.sess)
	d.ctx.Finalize()
	d.ctx.Destroy()
	d.ctx = nil
}

func (d *Device) find(class uint, label string) ([]pkcs11.ObjectHandle, error) {
	tmpl := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, class), pkcs11.NewAttribute(pkcs11.CKA_LABEL, label)}
	if err := d.ctx.FindObjectsInit(d.sess, tmpl); err != nil {
		return nil, err
	}
	objs, _, err := d.ctx.FindObjects(d.sess, 4)
	if ferr := d.ctx.FindObjectsFinal(d.sess); err == nil {
		err = ferr
	}
	return objs, err
}

// load finds the key pair of a label and refuses one the device could give
// away: its private half must be sensitive and not extractable.
func (d *Device) load(label string) (*deviceKey, error) {
	if k := d.keys[label]; k != nil {
		return k, nil
	}
	privs, err := d.find(pkcs11.CKO_PRIVATE_KEY, label)
	if err != nil {
		return nil, err
	}
	pubs, err := d.find(pkcs11.CKO_PUBLIC_KEY, label)
	if err != nil {
		return nil, err
	}
	if len(privs) != 1 || len(pubs) != 1 {
		return nil, fmt.Errorf("hsm: %d private and %d public keys are labelled %q, want one of each", len(privs), len(pubs), label)
	}
	attrs, err := d.ctx.GetAttributeValue(d.sess, privs[0], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil)})
	if err != nil {
		return nil, err
	}
	flag := func(b []byte) bool { return len(b) > 0 && b[0] != 0 }
	kt := pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, uint(ckkECEdwards)).Value
	switch {
	case string(attrs[0].Value) != string(kt):
		return nil, fmt.Errorf("hsm: key %q is not an Edwards curve key", label)
	case !flag(attrs[1].Value) || flag(attrs[2].Value):
		return nil, fmt.Errorf("hsm: key %q could leave the device (it must be sensitive and not extractable)", label)
	}
	pt, err := d.ctx.GetAttributeValue(d.sess, pubs[0], []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil)})
	if err != nil {
		return nil, err
	}
	point := pt[0].Value
	if len(point) != ed25519.PublicKeySize {
		// The standard wraps the point in an OCTET STRING.
		var raw []byte
		if rest, err := asn1.Unmarshal(point, &raw); err != nil || len(rest) != 0 || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("hsm: key %q is not Ed25519", label)
		}
		point = raw
	}
	k := &deviceKey{priv: privs[0], pub: append(ed25519.PublicKey(nil), point...)}
	d.keys[label] = k
	return k, nil
}

// again runs fn, once more after a new login when the session was lost (the
// device restarted, was unplugged, or timed the login out).
func (d *Device) again(fn func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx == nil {
		return errors.New("hsm: closed")
	}
	err := fn()
	if !is(err, pkcs11.CKR_SESSION_HANDLE_INVALID, pkcs11.CKR_SESSION_CLOSED, pkcs11.CKR_USER_NOT_LOGGED_IN, pkcs11.CKR_DEVICE_REMOVED,
		pkcs11.CKR_DEVICE_ERROR, pkcs11.CKR_TOKEN_NOT_PRESENT, pkcs11.CKR_KEY_HANDLE_INVALID, pkcs11.CKR_OBJECT_HANDLE_INVALID) {
		return err
	}
	d.ctx.CloseSession(d.sess)
	if err := d.login(); err != nil {
		return err
	}
	return fn()
}

// Public returns the public half of the key with the label.
func (d *Device) Public(label string) (ed25519.PublicKey, error) {
	var pub ed25519.PublicKey
	err := d.again(func() error {
		k, err := d.load(label)
		if err == nil {
			pub = k.pub
		}
		return err
	})
	return pub, err
}

// Sign makes a pure Ed25519 signature and checks it before it is handed out.
func (d *Device) Sign(label string, msg []byte) ([]byte, error) {
	var sig []byte
	err := d.again(func() error {
		k, err := d.load(label)
		if err != nil {
			return err
		}
		if err := d.ctx.SignInit(d.sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEDDSA, nil)}, k.priv); err != nil {
			return err
		}
		if sig, err = d.ctx.Sign(d.sess, msg); err != nil {
			return err
		}
		if !ed25519.Verify(k.pub, msg, sig) {
			return fmt.Errorf("hsm: the device returned a signature that key %q does not verify", label)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// Generate creates a key pair inside the device that cannot leave it. An
// existing label is never reused: every instance pins the old key.
func (d *Device) Generate(label string) (ed25519.PublicKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
		objs, err := d.find(class, label)
		if err != nil {
			return nil, err
		}
		if len(objs) > 0 {
			return nil, fmt.Errorf("hsm: a key labelled %q exists already", label)
		}
	}
	id := []byte(label)
	var err error
	for _, params := range ed25519Params {
		_, _, err = d.ctx.GenerateKeyPair(d.sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmECEdwardsKeyPairGen, nil)},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY), pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, uint(ckkECEdwards)),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
				pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, params), pkcs11.NewAttribute(pkcs11.CKA_LABEL, label), pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			},
			[]*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY), pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, uint(ckkECEdwards)),
				pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true), pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
				pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, label), pkcs11.NewAttribute(pkcs11.CKA_ID, id),
			})
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("hsm: generate: %w", err)
	}
	k, err := d.load(label)
	if err != nil {
		return nil, err
	}
	return k.pub, nil
}

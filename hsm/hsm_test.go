package hsm

import (
	"context"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/run"
)

// token makes a fresh SoftHSM token and returns the open device.
func token(t *testing.T) *Device {
	t.Helper()
	module := os.Getenv("STIT_PKCS11_MODULE")
	if module == "" {
		t.Skip("set STIT_PKCS11_MODULE to SoftHSM's library to run against a device")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	if out, err := exec.Command("softhsm2-util", "--init-token", "--free", "--label", "stit", "--so-pin", "87654321", "--pin", "12345678").CombinedOutput(); err != nil {
		t.Fatalf("softhsm2-util: %v %s", err, out)
	}
	if _, err := Open(module, "stit", "00000000"); err == nil {
		t.Fatal("opened with a wrong PIN")
	}
	if _, err := Open(module, "other", "12345678"); err == nil {
		t.Fatal("opened a token that does not exist")
	}
	d, err := Open(module, "stit", "12345678")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

func serve(t *testing.T, d *Device, ks map[string]KeyConfig) (string, *Server) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "stit-hsm") // a socket path is short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Device: d, Keys: ks}
	h := s.HTTPServer()
	go h.Serve(ln)
	t.Cleanup(func() { h.Close() })
	return path, s
}

func TestControlPlaneKeysInTheDevice(t *testing.T) {
	d := token(t)
	me := []int{os.Getuid()}
	served, names := map[string]KeyConfig{}, map[string]string{}
	for _, p := range []string{keys.Grant, keys.Lease, keys.Revocation, keys.Bundle, keys.Audit, keys.Cosign} {
		if _, err := d.Generate("stit-" + p); err != nil {
			t.Fatal(err)
		}
		served[p], names[p] = KeyConfig{Label: "stit-" + p, Users: me}, p
	}
	if _, err := d.Generate("stit-" + keys.Grant); err == nil {
		t.Fatal("a key was replaced")
	}
	socket, s := serve(t, d, served)
	// The way the control plane loads its keys.
	k, err := run.LoadControlKeys("", nil, &config.HSM{Socket: socket, Keys: names})
	if err != nil {
		t.Fatal(err)
	}
	var files []keys.PublicFile
	for _, key := range []*keys.Key{k.Grant, k.Lease, k.Revocation, k.Bundle, k.Audit} {
		if key.Private != nil || key.Remote == nil {
			t.Fatalf("%s is not kept in the device", key.Purpose)
		}
		files = append(files, keys.PublicOf(key))
	}
	// A token and an envelope, verified with the public halves alone.
	tok, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: "test", Kid: k.Grant.ID}, []byte(`{"sub":"mila"}`), k.Grant.Signer())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jose.Parse(tok, "test")
	if err != nil || !ed25519.Verify(k.Grant.Public(), []byte(tok[:strings.LastIndex(tok, ".")]), parsed.Signature) {
		t.Fatalf("the token does not verify: %v", err)
	}
	big := make([]byte, 2<<20) // a bundle for thousands of rules
	env := dsse.New("application/vnd.stit.test", big)
	if err := env.Sign(k.Bundle.ID, k.Bundle.Signer()); err != nil {
		t.Fatal(err)
	}
	sig, _ := jose.UnB64(env.Signatures[0].Sig)
	if !ed25519.Verify(k.Bundle.Public(), dsse.PAE(env.PayloadType, big), sig) {
		t.Fatal("the envelope does not verify")
	}
	// The trust file is made from the public halves alone.
	if _, err := keys.TrustFrom("stit.test", "stit-control", files); err == nil {
		t.Fatal("a trust file without the cosigner's key")
	}
	cosign, err := keys.FromHSM(context.Background(), &keys.HSMKey{Socket: socket, Name: keys.Cosign}, keys.Cosign)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := keys.TrustFrom("stit.test", "stit-control", append(files, keys.PublicOf(cosign)))
	if err != nil || trust.BundleThreshold != 2 {
		t.Fatalf("trust: %+v %v", trust, err)
	}
	if n := s.Stats()["signature:grant"]; n != 1 {
		t.Fatalf("counted %d signatures", n)
	}
	// The device loses its session: the next signature logs in again.
	d.mu.Lock()
	d.ctx.CloseSession(d.sess)
	d.mu.Unlock()
	if _, err := k.Lease.Signer().Sign(nil, []byte("after a restart"), nil); err != nil {
		t.Fatalf("after a lost session: %v", err)
	}
}

func TestOnlyNamedUsersReachAKey(t *testing.T) {
	d := token(t)
	for _, l := range []string{"mine", "theirs"} {
		if _, err := d.Generate(l); err != nil {
			t.Fatal(err)
		}
	}
	socket, s := serve(t, d, map[string]KeyConfig{"mine": {Label: "mine", Users: []int{os.Getuid()}}, "theirs": {Label: "theirs", Users: []int{os.Getuid() + 1}}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := keys.FromHSM(ctx, &keys.HSMKey{Socket: socket, Name: "mine"}, keys.Grant); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"theirs", "absent", "../mine"} {
		if _, err := keys.FromHSM(ctx, &keys.HSMKey{Socket: socket, Name: name}, keys.Grant); err == nil {
			t.Fatalf("%s was served", name)
		}
	}
	if s.Stats()["refused"] < 2 {
		t.Fatalf("refusals are not counted: %v", s.Stats())
	}
	// A second process does not take the socket over.
	if _, err := Listen(socket); err == nil {
		t.Fatal("the socket was taken over")
	}
}

func TestKeysThatCouldLeaveTheDeviceAreRefused(t *testing.T) {
	d := token(t)
	_, _, err := d.ctx.GenerateKeyPair(d.sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmECEdwardsKeyPairGen, nil)},
		[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true), pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, ed25519Params[0]), pkcs11.NewAttribute(pkcs11.CKA_LABEL, "loose")},
		[]*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true), pkcs11.NewAttribute(pkcs11.CKA_SIGN, true), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, false), pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, true), pkcs11.NewAttribute(pkcs11.CKA_LABEL, "loose")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Public("loose"); err == nil || !strings.Contains(err.Error(), "could leave the device") {
		t.Fatalf("an extractable key is served: %v", err)
	}
	if _, err := d.Sign("loose", []byte("x")); err == nil {
		t.Fatal("an extractable key signs")
	}
}

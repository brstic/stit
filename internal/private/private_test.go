package private

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// open lets everybody read a file.
func open(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		// *S-1-1-0 is Everyone, whatever the language of the system.
		if out, err := exec.Command("icacls", path, "/grant", "*S-1-1-0:R").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyTheOwnerReadsASecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := Write(path, []byte("one"), os.O_EXCL); err != nil {
		t.Fatal(err)
	}
	if err := Check(path); err != nil {
		t.Fatalf("a file just written: %v", err)
	}
	if err := Write(path, nil, os.O_EXCL); !os.IsExist(err) {
		t.Fatalf("an existing file was taken as new: %v", err)
	}
	open(t, path)
	if err := Check(path); err == nil {
		t.Fatal("a file that everybody reads was accepted")
	}
	if err := Write(path, []byte("2"), os.O_TRUNC); err != nil {
		t.Fatal(err)
	}
	if err := Check(path); err != nil {
		t.Fatalf("writing again did not close it: %v", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "2" {
		t.Fatalf("content: %q", raw)
	}
}

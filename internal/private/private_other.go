//go:build !windows

package private

import (
	"fmt"
	"os"
)

func restrict(path string) error { return os.Chmod(path, 0o600) }

// Check refuses a file that others can read or change.
func Check(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is readable by others (mode %o); make it 0600", path, st.Mode().Perm())
	}
	return nil
}

// Package private keeps files that hold secrets readable by their owner only,
// in the way the operating system has for it.
package private

import (
	"os"
)

// Write creates or replaces a file only its owner may read. The restriction
// is in place before the content is.
func Write(path string, data []byte, flag int) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|flag, 0o600)
	if err != nil {
		return err
	}
	if err := restrict(path); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

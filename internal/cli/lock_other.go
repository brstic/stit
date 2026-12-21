//go:build !unix

package cli

import "errors"

func lockFile(string) (func(), error) {
	return nil, errors.New("updates are supported on Linux only")
}

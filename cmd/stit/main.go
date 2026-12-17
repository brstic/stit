// Command stit is the operator's and the user's tool: the deployment CA and
// key set, sign-in, device registration, policy review and release, private
// access through a relay, revocation and the audit trail.
//
// Run `stit help` for the commands.
package main

import (
	"os"

	"github.com/brstic/stit/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], &cli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}))
}

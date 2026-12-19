// Command terraform-provider-stit is the Terraform and OpenTofu provider of
// STIT.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/brstic/stit/terraform/provider"
)

var version = "dev"

func main() {
	debug := flag.Bool("debug", false, "run with support for debuggers")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/brstic/stit",
		Debug:   *debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}

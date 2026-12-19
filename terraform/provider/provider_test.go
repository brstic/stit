package provider

import (
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/store"
)

var factories = map[string]func() (tfprotov6.ProviderServer, error){
	"stit": providerserver.NewProtocol6WithError(New("test")()),
}

var (
	regexpHash        = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	regexpNotApproved = regexp.MustCompile(`(?i)approv`)
)

// hcl escapes template sequences of policy source inside a heredoc.
func hcl(s string) string {
	s = strings.ReplaceAll(s, "${", "$${")
	return strings.ReplaceAll(s, "%{", "%%{")
}

// The provider against a real control plane (in memory) and a real
// Terraform or OpenTofu binary: propose, approve (a person, outside
// Terraform), release, change, read.
func TestAccPolicyLifecycle(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		if path, err := exec.LookPath("tofu"); err == nil {
			t.Setenv("TF_ACC_TERRAFORM_PATH", path)
		} else if _, err := exec.LookPath("terraform"); err != nil {
			t.Skip("needs terraform or tofu")
		}
		t.Setenv("TF_ACC", "1")
	}
	// The provider runs in this process; Terraform reattaches to it under
	// this address (required_providers below).
	t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "hashicorp")
	t.Setenv("TF_ACC_PROVIDER_HOST", "registry.terraform.io")
	h := control.NewHarness(store.NewMemory(), time.Now())
	h.Real = true
	srv := httptest.NewServer(h.API)
	defer srv.Close()

	src := string(examples.Workshop("target"))
	changed := strings.Replace(src, "maxSessionSeconds: 1800", "maxSessionSeconds: 1200", 1)
	// One provider per step, with the token of the person doing that step:
	// in-process provider servers share one configuration across aliases.
	config := func(source string, release bool) string {
		token := "token-olga" // service owner: proposes
		if release {
			token = "token-oto" // operator: releases
		}
		cfg := fmt.Sprintf(`
terraform {
  required_providers {
    stit = { source = "registry.terraform.io/hashicorp/stit" }
  }
}
provider "stit" {
  endpoint = %q
  token    = %q
}
resource "stit_policy" "workshop" {
  summary = "managed by terraform"
  source  = <<-EOT
%s
EOT
}
data "stit_policy_revision" "first" {
  number     = 1
  depends_on = [stit_policy.workshop]
}
`, srv.URL, token, hcl(source))
		if release {
			cfg += `
resource "stit_release" "workshop" {
  revision = stit_policy.workshop.number
  hash     = stit_policy.workshop.hash
}
`
		}
		return cfg
	}
	var firstHash string
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{
				// Proposed by the pipeline; nobody approved it yet.
				Config: config(src, false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("stit_policy.workshop", "number", "1"),
					resource.TestCheckResourceAttr("stit_policy.workshop", "state", "proposed"),
					resource.TestCheckResourceAttr("stit_policy.workshop", "approvals", "0"),
					resource.TestCheckResourceAttr("stit_policy.workshop", "environment", "production"),
					resource.TestMatchResourceAttr("stit_policy.workshop", "hash", regexpHash),
					func(s *terraform.State) error {
						firstHash = s.RootModule().Resources["stit_policy.workshop"].Primary.Attributes["hash"]
						return nil
					},
				),
			},
			{
				// A release without the second person's approval is refused.
				Config:      config(src, true),
				ExpectError: regexpNotApproved,
			},
			{
				// A person approves exactly this hash, with a device key.
				PreConfig: func() {
					if r := h.Approve("vera", 1, firstHash); r.Status != 201 {
						t.Fatalf("approval: %d %s", r.Status, r.Raw)
					}
				},
				Config: config(src, true),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("stit_release.workshop", "revision", "1"),
					resource.TestCheckResourceAttrSet("stit_release.workshop", "state"),
					resource.TestCheckResourceAttrPair("data.stit_policy_revision.first", "hash", "stit_policy.workshop", "hash"),
					resource.TestCheckResourceAttr("data.stit_policy_revision.first", "approvals", "1"),
				),
			},
			{
				// A change of the source proposes a new revision.
				Config: config(changed, false),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("stit_policy.workshop", "number", "2"),
					resource.TestCheckResourceAttr("stit_policy.workshop", "state", "proposed"),
				),
			},
		},
	})
}

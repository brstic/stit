// Package provider is the Terraform (and OpenTofu) provider of STIT.
//
// It manages what an automation may do in STIT's policy lifecycle and
// nothing more:
//
//   - stit_policy proposes a policy revision from source. Revisions are
//     immutable: a change of the source proposes a new one.
//   - stit_release starts the staged rollout of an approved revision.
//   - the stit_policy_revision data source reads a revision.
//
// Approval is not a resource on purpose: a revision is approved by another
// person, signed with that person's device key, never by the pipeline that
// proposed it. A release made through Terraform still needs that approval
// and an operator token with a fresh, strong sign-in.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// New returns the provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &stitProvider{version: version} }
}

type stitProvider struct{ version string }

type providerModel struct {
	Endpoint    types.String `tfsdk:"endpoint"`
	Token       types.String `tfsdk:"token"`
	CAFile      types.String `tfsdk:"ca_file"`
	Environment types.String `tfsdk:"environment"`
}

func (p *stitProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "stit"
	resp.Version = p.version
}

func (p *stitProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "STIT: propose policy revisions and release approved ones.",
		Attributes: map[string]schema.Attribute{
			"endpoint":    schema.StringAttribute{Optional: true, Description: "Base URL of the control plane's user API (env STIT_CONTROL)."},
			"token":       schema.StringAttribute{Optional: true, Sensitive: true, Description: "Bearer token from the organisation's identity provider (env STIT_TOKEN)."},
			"ca_file":     schema.StringAttribute{Optional: true, Description: "PEM file with the CA of the control plane's certificate (env STIT_CA_FILE)."},
			"environment": schema.StringAttribute{Optional: true, Description: "Default environment (default production)."},
		},
	}
}

func pick(v types.String, env, def string) string {
	if !v.IsNull() && !v.IsUnknown() && v.ValueString() != "" {
		return v.ValueString()
	}
	if s := os.Getenv(env); s != "" {
		return s
	}
	return def
}

func (p *stitProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	endpoint := pick(m.Endpoint, "STIT_CONTROL", "")
	token := pick(m.Token, "STIT_TOKEN", "")
	if endpoint == "" || token == "" {
		resp.Diagnostics.AddError("STIT provider is not configured", "endpoint and token are required (or STIT_CONTROL and STIT_TOKEN).")
		return
	}
	c, err := newClient(endpoint, token, pick(m.CAFile, "STIT_CA_FILE", ""), pick(m.Environment, "STIT_ENVIRONMENT", "production"))
	if err != nil {
		resp.Diagnostics.AddError("STIT provider configuration", err.Error())
		return
	}
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *stitProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{newPolicyResource, newReleaseResource}
}

func (p *stitProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{newRevisionDataSource}
}

// forEnv returns a client for env (the provider default when empty).
func (c *client) forEnv(env types.String) *client {
	if env.IsNull() || env.IsUnknown() || env.ValueString() == "" {
		return c
	}
	cp := *c
	cp.environment = env.ValueString()
	return &cp
}

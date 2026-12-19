package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func configured(data any, add func(string, string)) *client {
	if data == nil {
		return nil
	}
	c, ok := data.(*client)
	if !ok {
		add("unexpected provider data", fmt.Sprintf("%T", data))
		return nil
	}
	return c
}

func replace() []planmodifier.String {
	return []planmodifier.String{stringplanmodifier.RequiresReplace()}
}

// ---- stit_policy -------------------------------------------------------------

type policyResource struct{ c *client }

type policyModel struct {
	ID          types.String `tfsdk:"id"`
	Environment types.String `tfsdk:"environment"`
	Source      types.String `tfsdk:"source"`
	Summary     types.String `tfsdk:"summary"`
	Number      types.Int64  `tfsdk:"number"`
	Hash        types.String `tfsdk:"hash"`
	State       types.String `tfsdk:"state"`
	Approvals   types.Int64  `tfsdk:"approvals"`
}

func newPolicyResource() resource.Resource { return &policyResource{} }

func (r *policyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy"
}

func (r *policyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A policy revision proposed from source. Revisions are immutable: changing the source proposes a new revision. Destroying the resource only forgets it; revisions stay in STIT's history.",
		Attributes: map[string]schema.Attribute{
			"id":          schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"environment": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: append(replace(), stringplanmodifier.UseStateForUnknown())},
			"source":      schema.StringAttribute{Required: true, PlanModifiers: replace(), Description: "Policy documents (YAML), as `stit policy propose` reads them."},
			"summary":     schema.StringAttribute{Optional: true, PlanModifiers: replace()},
			"number":      schema.Int64Attribute{Computed: true, PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()}},
			"hash":        schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}, Description: "Hash of the compiled policy; the approver signs it and a release names it."},
			"state":       schema.StringAttribute{Computed: true, Description: "proposed, approved, rolling or active."},
			"approvals":   schema.Int64Attribute{Computed: true},
		},
	}
}

func (r *policyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = configured(req.ProviderData, resp.Diagnostics.AddError)
}

type revisionJSON struct {
	Environment string `json:"environment"`
	Number      int64  `json:"number"`
	Hash        string `json:"hash"`
	State       string `json:"state"`
	Summary     string `json:"summary"`
	Approvals   []any  `json:"approvals"`
}

func (r *policyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c := r.c.forEnv(m.Environment)
	var out struct {
		Environment string `json:"environment"`
		Number      int64  `json:"number"`
		Hash        string `json:"hash"`
	}
	if _, err := c.do(ctx, http.MethodPost, "/v1/policies", map[string]string{"source": m.Source.ValueString(), "summary": m.Summary.ValueString(), "environment": c.environment}, &out); err != nil {
		resp.Diagnostics.AddError("proposing the policy", err.Error())
		return
	}
	m.Environment = types.StringValue(out.Environment)
	m.Number = types.Int64Value(out.Number)
	m.Hash = types.StringValue(out.Hash)
	m.ID = types.StringValue(out.Environment + "/" + strconv.FormatInt(out.Number, 10))
	if err := r.refresh(ctx, c, &m); err != nil {
		resp.Diagnostics.AddError("reading the proposed revision", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *policyResource) refresh(ctx context.Context, c *client, m *policyModel) error {
	var v revisionJSON
	if _, err := c.do(ctx, http.MethodGet, "/v1/policies/"+strconv.FormatInt(m.Number.ValueInt64(), 10), nil, &v); err != nil {
		return err
	}
	if v.Hash != m.Hash.ValueString() {
		return fmt.Errorf("revision %d has hash %s, expected %s", v.Number, v.Hash, m.Hash.ValueString())
	}
	m.State = types.StringValue(v.State)
	m.Approvals = types.Int64Value(int64(len(v.Approvals)))
	return nil
}

func (r *policyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.refresh(ctx, r.c.forEnv(m.Environment), &m); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("reading the revision", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *policyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	// Every user-set attribute requires replacement; only computed values
	// change here.
	var m policyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.refresh(ctx, r.c.forEnv(m.Environment), &m); err != nil {
		resp.Diagnostics.AddError("reading the revision", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *policyResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
	// Revisions are history and are never deleted.
}

// ---- stit_release ------------------------------------------------------------

type releaseResource struct{ c *client }

type releaseModel struct {
	ID          types.String `tfsdk:"id"`
	Environment types.String `tfsdk:"environment"`
	Revision    types.Int64  `tfsdk:"revision"`
	Hash        types.String `tfsdk:"hash"`
	Stages      types.List   `tfsdk:"stages"`
	State       types.String `tfsdk:"state"`
	Percent     types.Int64  `tfsdk:"percent"`
}

func newReleaseResource() resource.Resource { return &releaseResource{} }

func (r *releaseResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_release"
}

func (r *releaseResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The staged rollout of an approved revision. It needs another person's approval of exactly this hash and an operator token with a fresh, strong sign-in. Destroying the resource only forgets it; to roll back, release the previous revision.",
		Attributes: map[string]schema.Attribute{
			"id":          schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"environment": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: append(replace(), stringplanmodifier.UseStateForUnknown())},
			"revision":    schema.Int64Attribute{Required: true, PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()}},
			"hash":        schema.StringAttribute{Required: true, PlanModifiers: replace(), Description: "The hash that was reviewed; a release of anything else is refused."},
			"stages":      schema.ListAttribute{ElementType: types.Int64Type, Optional: true, PlanModifiers: []planmodifier.List{listplanmodifier.RequiresReplace()}, Description: "Rollout percentages ending at 100 (default: the control plane's)."},
			"state":       schema.StringAttribute{Computed: true},
			"percent":     schema.Int64Attribute{Computed: true},
		},
	}
}

func (r *releaseResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = configured(req.ProviderData, resp.Diagnostics.AddError)
}

type releaseJSON struct {
	ID          string `json:"id"`
	Environment string `json:"environment"`
	State       string `json:"state"`
}

func (r *releaseResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m releaseModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c := r.c.forEnv(m.Environment)
	body := map[string]any{"revision": m.Revision.ValueInt64(), "hash": m.Hash.ValueString(), "environment": c.environment}
	if !m.Stages.IsNull() && !m.Stages.IsUnknown() {
		var stages []int64
		resp.Diagnostics.Append(m.Stages.ElementsAs(ctx, &stages, false)...)
		body["stages"] = stages
	}
	var out map[string]any
	if _, err := c.do(ctx, http.MethodPost, "/v1/releases", body, &out); err != nil {
		resp.Diagnostics.AddError("releasing the revision", err.Error())
		return
	}
	id, _ := out["id"].(string)
	if rel, ok := out["release"].(map[string]any); ok && id == "" {
		id, _ = rel["id"].(string)
	}
	if id == "" {
		resp.Diagnostics.AddError("releasing the revision", "the answer named no release")
		return
	}
	m.ID = types.StringValue(id)
	m.Environment = types.StringValue(c.environment)
	if err := r.refresh(ctx, c, &m); err != nil {
		resp.Diagnostics.AddError("reading the release", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *releaseResource) refresh(ctx context.Context, c *client, m *releaseModel) error {
	var v struct {
		Release releaseJSON `json:"release"`
		Percent int64       `json:"percent"`
	}
	if _, err := c.do(ctx, http.MethodGet, "/v1/releases/"+m.ID.ValueString(), nil, &v); err != nil {
		return err
	}
	m.State = types.StringValue(v.Release.State)
	m.Percent = types.Int64Value(v.Percent)
	return nil
}

func (r *releaseResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m releaseModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.refresh(ctx, r.c.forEnv(m.Environment), &m); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("reading the release", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *releaseResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m releaseModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.refresh(ctx, r.c.forEnv(m.Environment), &m); err != nil {
		resp.Diagnostics.AddError("reading the release", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *releaseResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {}

// ---- data source stit_policy_revision -----------------------------------------

type revisionDataSource struct{ c *client }

type revisionDSModel struct {
	Environment types.String `tfsdk:"environment"`
	Number      types.Int64  `tfsdk:"number"`
	Hash        types.String `tfsdk:"hash"`
	State       types.String `tfsdk:"state"`
	Summary     types.String `tfsdk:"summary"`
	Approvals   types.Int64  `tfsdk:"approvals"`
}

func newRevisionDataSource() datasource.DataSource { return &revisionDataSource{} }

func (d *revisionDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_policy_revision"
}

func (d *revisionDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "A policy revision by number.",
		Attributes: map[string]dschema.Attribute{
			"environment": dschema.StringAttribute{Optional: true, Computed: true},
			"number":      dschema.Int64Attribute{Required: true},
			"hash":        dschema.StringAttribute{Computed: true},
			"state":       dschema.StringAttribute{Computed: true},
			"summary":     dschema.StringAttribute{Computed: true},
			"approvals":   dschema.Int64Attribute{Computed: true},
		},
	}
}

func (d *revisionDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.c = configured(req.ProviderData, resp.Diagnostics.AddError)
}

func (d *revisionDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m revisionDSModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c := d.c.forEnv(m.Environment)
	var v revisionJSON
	if _, err := c.do(ctx, http.MethodGet, "/v1/policies/"+strconv.FormatInt(m.Number.ValueInt64(), 10), nil, &v); err != nil {
		resp.Diagnostics.AddError("reading the revision", err.Error())
		return
	}
	m.Environment = types.StringValue(c.environment)
	m.Hash, m.State, m.Summary = types.StringValue(v.Hash), types.StringValue(v.State), types.StringValue(v.Summary)
	m.Approvals = types.Int64Value(int64(len(v.Approvals)))
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

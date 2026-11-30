package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/manifold-security/terraform-provider-manifold/internal/client"
)

var _ datasource.DataSourceWithConfigure = &budgetPoliciesDataSource{}

type budgetPoliciesDataSource struct {
	client *client.Manifold
}

type budgetPoliciesModel struct {
	Policies types.List `tfsdk:"policies"`
}

type budgetPolicyModel struct {
	ID      types.String `tfsdk:"id"`
	Title   types.String `tfsdk:"title"`
	Action  types.String `tfsdk:"action"`
	Enabled types.Bool   `tfsdk:"enabled"`
	Limit   types.Object `tfsdk:"limit"`
}

var budgetLimitAttrTypes = map[string]attr.Type{
	"period":      types.StringType,
	"measure":     types.StringType,
	"scope":       types.StringType,
	"scope_value": types.StringType,
	"unit":        types.StringType,
	"value":       types.Int64Type,
	"strict":      types.BoolType,
	"below":       types.Int64Type,
}

var budgetPolicyAttrTypes = map[string]attr.Type{
	"id":      types.StringType,
	"title":   types.StringType,
	"action":  types.StringType,
	"enabled": types.BoolType,
	"limit":   types.ObjectType{AttrTypes: budgetLimitAttrTypes},
}

func NewBudgetPoliciesDataSource() datasource.DataSource {
	return &budgetPoliciesDataSource{}
}

func (d *budgetPoliciesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_budget_policies"
}

func (d *budgetPoliciesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists budget policies: the enabled governance policies whose condition reads a person's model usage, with the limit each one compares. " +
			"The people a policy fired on are left out, as they change constantly and belong in the dashboard. Fails when cost tracking isn't enabled on the instance. Needs the `read:org` scope.",
		Attributes: map[string]schema.Attribute{
			"policies": schema.ListNestedAttribute{
				MarkdownDescription: "Every budget policy, ordered by title.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id": schema.StringAttribute{
							MarkdownDescription: "The governance policy's identifier, usable with `manifold_governance_policy`.",
							Computed:            true,
						},
						"title":   schema.StringAttribute{Computed: true},
						"action":  schema.StringAttribute{Computed: true},
						"enabled": schema.BoolAttribute{Computed: true},
						"limit": schema.SingleNestedAttribute{
							MarkdownDescription: "The usage limit the policy's condition compares; null when it compares no usage measure to a number.",
							Computed:            true,
							Attributes: map[string]schema.Attribute{
								"period": schema.StringAttribute{
									MarkdownDescription: "Calendar UTC period the measure totals: `day`, `week` or `month`.",
									Computed:            true,
								},
								"measure": schema.StringAttribute{
									MarkdownDescription: "The usage field compared, e.g. `tokens` or `usd_cents`.",
									Computed:            true,
								},
								"scope": schema.StringAttribute{
									MarkdownDescription: "The dimension the policy pins (`agent`, `vendor`, `model` or `platform`); empty when it pins none.",
									Computed:            true,
								},
								"scope_value": schema.StringAttribute{
									MarkdownDescription: "The value the scope is pinned to; empty without a scope.",
									Computed:            true,
								},
								"unit": schema.StringAttribute{
									MarkdownDescription: "`tokens` or `usd`; `usd` limits are in US cents.",
									Computed:            true,
								},
								"value": schema.Int64Attribute{
									MarkdownDescription: "The lower bound the policy fires at.",
									Computed:            true,
								},
								"strict": schema.BoolAttribute{
									MarkdownDescription: "Whether the bound is `>` rather than `>=`.",
									Computed:            true,
								},
								"below": schema.Int64Attribute{
									MarkdownDescription: "Upper bound of a band; null when the policy has none.",
									Computed:            true,
								},
							},
						},
					},
				},
			},
		},
	}
}

func (d *budgetPoliciesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Manifold)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("Expected *client.Manifold, got %T.", req.ProviderData))
		return
	}
	d.client = c
}

func (d *budgetPoliciesDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	r, err := d.client.ListBudgetPoliciesWithResponse(ctx)
	if err == nil && r.JSON200 == nil {
		err = client.NewAPIError(r.StatusCode(), r.Body)
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to list budget policies", err)
		return
	}

	items := make([]budgetPolicyModel, 0, len(r.JSON200.Data))
	for _, p := range r.JSON200.Data {
		limit, diags := budgetLimitValue(p.Limit)
		resp.Diagnostics.Append(diags...)
		items = append(items, budgetPolicyModel{
			ID:      types.StringValue(p.PolicyId.String()),
			Title:   types.StringValue(p.Title),
			Action:  types.StringValue(string(p.Action)),
			Enabled: types.BoolValue(p.Enabled),
			Limit:   limit,
		})
	}
	if resp.Diagnostics.HasError() {
		return
	}
	list, diags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: budgetPolicyAttrTypes}, items)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &budgetPoliciesModel{Policies: list})...)
}

func budgetLimitValue(l *client.BudgetLimit) (types.Object, diag.Diagnostics) {
	if l == nil {
		return types.ObjectNull(budgetLimitAttrTypes), nil
	}
	return types.ObjectValue(budgetLimitAttrTypes, map[string]attr.Value{
		"period":      types.StringValue(string(l.Period)),
		"measure":     types.StringValue(l.Measure),
		"scope":       types.StringValue(l.Scope),
		"scope_value": types.StringValue(l.ScopeValue),
		"unit":        types.StringValue(string(l.Unit)),
		"value":       types.Int64Value(l.Value),
		"strict":      types.BoolValue(l.Strict),
		"below":       types.Int64PointerValue(l.Below),
	})
}

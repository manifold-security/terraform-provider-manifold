package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/manifold-security/terraform-provider-manifold/internal/client"
)

var _ datasource.DataSourceWithConfigure = &listPriceDataSource{}

type listPriceDataSource struct {
	client *client.Manifold
}

type listPriceModel struct {
	Model         types.String `tfsdk:"model"`
	At            types.String `tfsdk:"at"`
	MatchedModel  types.String `tfsdk:"matched_model"`
	EffectiveFrom types.String `tfsdk:"effective_from"`
	Source        types.String `tfsdk:"source"`
	Rates         types.Object `tfsdk:"rates"`
}

func NewListPriceDataSource() datasource.DataSource {
	return &listPriceDataSource{}
}

func (d *listPriceDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_list_price"
}

func (d *listPriceDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Looks up the list price a call to a model is priced from when no negotiated rate applies, matching the model the way cost tracking matches calls. " +
			"Fails when no list price matches or cost tracking isn't enabled on the instance. Needs the `read:org` scope.",
		Attributes: map[string]schema.Attribute{
			"model": schema.StringAttribute{
				MarkdownDescription: "The model as agents report it. Tried as given, then without a `[1m]`-style suffix, after the last `/`, with version dots as dashes, then under the vendor's prefixes; `matched_model` names the one that matched.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 256)},
			},
			"at": schema.StringAttribute{
				MarkdownDescription: "RFC 3339 instant to price at. Defaults to now, so the result can change between runs.",
				Optional:            true,
				Validators:          []validator.String{rfc3339Validator{}},
			},
			"matched_model": schema.StringAttribute{
				MarkdownDescription: "The list price's own model id, the key the lookup matched.",
				Computed:            true,
			},
			"effective_from": schema.StringAttribute{
				MarkdownDescription: "RFC 3339 instant this price took effect.",
				Computed:            true,
			},
			"source": schema.StringAttribute{
				MarkdownDescription: "Where the price comes from: `litellm`, or `embedded` for the snapshot shipped with Manifold.",
				Computed:            true,
			},
			"rates": modelRatesDataSourceAttribute(),
		},
	}
}

func (d *listPriceDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *listPriceDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg listPriceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	params := client.GetListPriceParams{Model: cfg.Model.ValueString()}
	if !cfg.At.IsNull() {
		at, err := time.Parse(time.RFC3339, cfg.At.ValueString())
		if err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("at"), "Invalid timestamp", err.Error())
			return
		}
		params.At = &at
	}

	r, err := d.client.GetListPriceWithResponse(ctx, &params)
	if err == nil && r.JSON200 == nil {
		err = client.NewAPIError(r.StatusCode(), r.Body)
	}
	if client.HasCode(err, client.CodeListPriceNotFound) {
		resp.Diagnostics.AddAttributeError(path.Root("model"), "No list price for model",
			fmt.Sprintf("No list price matches %q at that time. Check the spelling against manifold_cost_models, or price it with a manifold_negotiated_rate.", cfg.Model.ValueString()))
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to look up list price", err)
		return
	}

	p := r.JSON200
	rates, diags := modelRatesObject(ctx, p.Rates)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	cfg.MatchedModel = types.StringValue(p.MatchedModel)
	cfg.EffectiveFrom = timestamp(p.EffectiveFrom)
	cfg.Source = types.StringValue(p.Source)
	cfg.Rates = rates
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

package provider

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/manifold-security/terraform-provider-manifold/internal/client"
)

var _ datasource.DataSourceWithConfigure = &costModelsDataSource{}

type costModelsDataSource struct {
	client *client.Manifold
}

type costModelsModel struct {
	Query  types.String `tfsdk:"query"`
	From   types.String `tfsdk:"from"`
	To     types.String `tfsdk:"to"`
	Models types.List   `tfsdk:"models"`
}

type costModelModel struct {
	Model            types.String `tfsdk:"model"`
	Vendor           types.String `tfsdk:"vendor"`
	Basis            types.String `tfsdk:"basis"`
	NegotiatedRateID types.String `tfsdk:"negotiated_rate_id"`
	ListPriceModel   types.String `tfsdk:"list_price_model"`
}

var costModelAttrTypes = map[string]attr.Type{
	"model":              types.StringType,
	"vendor":             types.StringType,
	"basis":              types.StringType,
	"negotiated_rate_id": types.StringType,
	"list_price_model":   types.StringType,
}

const isoDate = "2006-01-02"

var isoDateRegexp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func NewCostModelsDataSource() datasource.DataSource {
	return &costModelsDataSource{}
}

func (d *costModelsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_cost_models"
}

func (d *costModelsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	date := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{
			MarkdownDescription: desc,
			Optional:            true,
			Validators:          []validator.String{stringvalidator.RegexMatches(isoDateRegexp, "must be a date such as 2026-01-31")},
		}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Lists the models your organization's usage reported over a period, with how each is priced now. " +
			"Useful for spelling a `manifold_negotiated_rate` model exactly as agents report it, or for finding models with no price. " +
			"Spend and token totals are left out; they are reporting data and belong in the dashboard. " +
			"Fails when cost tracking isn't enabled on the instance. Needs the `read:org` scope.",
		Attributes: map[string]schema.Attribute{
			"query": schema.StringAttribute{
				MarkdownDescription: "Only models whose id or vendor contains this, case-insensitively and literally.",
				Optional:            true,
				Validators:          []validator.String{stringvalidator.LengthAtMost(256)},
			},
			"from": date("First UTC day of usage to look at, included, as `YYYY-MM-DD`. Defaults to 29 days before `to`."),
			"to":   date("Last UTC day of usage to look at, included, as `YYYY-MM-DD`. Defaults to today, so the result can change between runs. The period spans at most 400 days."),
			"models": schema.ListNestedAttribute{
				MarkdownDescription: "One entry per model and vendor, ordered by model.",
				Computed:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"model": schema.StringAttribute{
							MarkdownDescription: "The model as agents report it.",
							Computed:            true,
						},
						"vendor": schema.StringAttribute{
							MarkdownDescription: "The vendor the usage reports; empty when it reports none.",
							Computed:            true,
						},
						"basis": schema.StringAttribute{
							MarkdownDescription: "How a metered call to the model is priced now: `negotiated` (a negotiated rate is in effect), `list` (a list price matches) or `unpriced` (neither, so metered calls cost nothing).",
							Computed:            true,
						},
						"negotiated_rate_id": schema.StringAttribute{
							MarkdownDescription: "The negotiated rate in effect now; null when none is. A rate whose `effective_from` is still ahead doesn't count.",
							Computed:            true,
						},
						"list_price_model": schema.StringAttribute{
							MarkdownDescription: "The list price's model id the model matches, as `manifold_list_price` returns it in `matched_model`; null when none matches.",
							Computed:            true,
						},
					},
				},
			},
		},
	}
}

func (d *costModelsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *costModelsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg costModelsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	sort, order := client.CostModelSortModel, client.Asc
	params := client.ListCostModelsParams{
		Q:         cfg.Query.ValueStringPointer(),
		Sort:      &sort,
		SortOrder: &order,
	}
	params.From = optionalDate(cfg.From, "from", &resp.Diagnostics)
	params.To = optionalDate(cfg.To, "to", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	models, err := d.client.ListAllCostModels(ctx, params)
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to list cost models", err)
		return
	}

	items := make([]costModelModel, 0, len(models))
	for _, m := range models {
		item := costModelModel{
			Model:            types.StringValue(m.Model),
			Vendor:           types.StringValue(m.Vendor),
			Basis:            types.StringValue(string(m.Basis)),
			NegotiatedRateID: types.StringNull(),
			ListPriceModel:   types.StringNull(),
		}
		if m.NegotiatedRateId != nil {
			item.NegotiatedRateID = types.StringValue(m.NegotiatedRateId.String())
		}
		if m.ListPrice != nil {
			item.ListPriceModel = types.StringValue(m.ListPrice.MatchedModel)
		}
		items = append(items, item)
	}
	list, diags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: costModelAttrTypes}, items)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	cfg.Models = list
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

func optionalDate(v types.String, attr string, diags *diag.Diagnostics) *openapi_types.Date {
	if v.IsNull() {
		return nil
	}
	t, err := time.Parse(isoDate, v.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root(attr), "Invalid date", err.Error())
		return nil
	}
	return &openapi_types.Date{Time: t}
}

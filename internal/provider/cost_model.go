package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/float64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/manifold-security/terraform-provider-manifold/internal/client"
)

const costTrackingDisabledDetail = "Cost tracking is not enabled on this Manifold instance, so negotiated rates, list prices, cost models and budget policies are unavailable. Enable cost tracking for the instance, or remove the cost configuration."

// addAPIError reports err under summary, replacing the API's generic 404 when cost tracking is off.
func addAPIError(diags *diag.Diagnostics, summary string, err error) {
	if client.HasCode(err, client.CodeCostTrackingDisabled) {
		diags.AddError("Cost tracking is not enabled", costTrackingDisabledDetail)
		return
	}
	diags.AddError(summary, err.Error())
}

type modelRatesModel struct {
	Input          types.Float64 `tfsdk:"input"`
	Output         types.Float64 `tfsdk:"output"`
	CacheRead      types.Float64 `tfsdk:"cache_read"`
	CacheWrite5m   types.Float64 `tfsdk:"cache_write_5m"`
	CacheWrite1h   types.Float64 `tfsdk:"cache_write_1h"`
	FastMultiplier types.Float64 `tfsdk:"fast_multiplier"`
	UsMultiplier   types.Float64 `tfsdk:"us_multiplier"`
	Tiers          types.List    `tfsdk:"tiers"`
}

type rateTierModel struct {
	AboveInputTokens types.Int64   `tfsdk:"above_input_tokens"`
	Input            types.Float64 `tfsdk:"input"`
	Output           types.Float64 `tfsdk:"output"`
	CacheRead        types.Float64 `tfsdk:"cache_read"`
	CacheWrite5m     types.Float64 `tfsdk:"cache_write_5m"`
	CacheWrite1h     types.Float64 `tfsdk:"cache_write_1h"`
}

var rateTierAttrTypes = map[string]attr.Type{
	"above_input_tokens": types.Int64Type,
	"input":              types.Float64Type,
	"output":             types.Float64Type,
	"cache_read":         types.Float64Type,
	"cache_write_5m":     types.Float64Type,
	"cache_write_1h":     types.Float64Type,
}

var modelRatesAttrTypes = map[string]attr.Type{
	"input":           types.Float64Type,
	"output":          types.Float64Type,
	"cache_read":      types.Float64Type,
	"cache_write_5m":  types.Float64Type,
	"cache_write_1h":  types.Float64Type,
	"fast_multiplier": types.Float64Type,
	"us_multiplier":   types.Float64Type,
	"tiers":           types.ListType{ElemType: types.ObjectType{AttrTypes: rateTierAttrTypes}},
}

const ratesDescription = "Token prices in US dollars per million tokens. Reasoning tokens are priced as output. A price left out falls back to the model's list price; failing that, cache reads and 5-minute cache writes are priced at `input` and 1-hour cache writes at `cache_write_5m`."

var rateDescriptions = map[string]string{
	"input":              "Price per million input tokens.",
	"output":             "Price per million output tokens, reasoning included.",
	"cache_read":         "Price per million cache-read tokens.",
	"cache_write_5m":     "Price per million 5-minute cache-write tokens.",
	"cache_write_1h":     "Price per million 1-hour cache-write tokens.",
	"fast_multiplier":    "Scales token prices for a call served in fast mode. Manifold uses 2 when neither this nor the list price sets one.",
	"us_multiplier":      "Scales token prices for a call served by US-only inference. Manifold uses 1.1 when neither this nor the list price sets one.",
	"tiers":              "Long-context prices, by ascending threshold. The highest tier a request exceeds prices the whole request.",
	"above_input_tokens": "The tier applies when a request's input, cache-read and cache-write tokens together exceed this.",
}

func tierCacheDescription(name string) string {
	return rateDescriptions[name] + " Defaults to the base price."
}

func price(required bool) rschema.Float64Attribute {
	return rschema.Float64Attribute{
		Required:   required,
		Optional:   !required,
		Validators: []validator.Float64{float64validator.Between(0, 10000)},
	}
}

func withDescription(a rschema.Float64Attribute, desc string) rschema.Float64Attribute {
	a.MarkdownDescription = desc
	return a
}

func modelRatesResourceAttribute() rschema.SingleNestedAttribute {
	multiplier := func(name string) rschema.Float64Attribute {
		return rschema.Float64Attribute{
			MarkdownDescription: rateDescriptions[name],
			Optional:            true,
			Validators:          []validator.Float64{float64validator.Between(1, 100)},
		}
	}
	return rschema.SingleNestedAttribute{
		MarkdownDescription: ratesDescription,
		Required:            true,
		Attributes: map[string]rschema.Attribute{
			"input":           withDescription(price(true), rateDescriptions["input"]),
			"output":          withDescription(price(true), rateDescriptions["output"]),
			"cache_read":      withDescription(price(false), rateDescriptions["cache_read"]),
			"cache_write_5m":  withDescription(price(false), rateDescriptions["cache_write_5m"]),
			"cache_write_1h":  withDescription(price(false), rateDescriptions["cache_write_1h"]),
			"fast_multiplier": multiplier("fast_multiplier"),
			"us_multiplier":   multiplier("us_multiplier"),
			"tiers": rschema.ListNestedAttribute{
				MarkdownDescription: rateDescriptions["tiers"],
				Optional:            true,
				Validators:          []validator.List{listvalidator.SizeBetween(1, 8)},
				NestedObject: rschema.NestedAttributeObject{
					Attributes: map[string]rschema.Attribute{
						"above_input_tokens": rschema.Int64Attribute{
							MarkdownDescription: rateDescriptions["above_input_tokens"],
							Required:            true,
							Validators:          []validator.Int64{int64validator.AtLeast(1)},
						},
						"input":          withDescription(price(true), rateDescriptions["input"]),
						"output":         withDescription(price(true), rateDescriptions["output"]),
						"cache_read":     withDescription(price(false), tierCacheDescription("cache_read")),
						"cache_write_5m": withDescription(price(false), tierCacheDescription("cache_write_5m")),
						"cache_write_1h": withDescription(price(false), tierCacheDescription("cache_write_1h")),
					},
				},
			},
		},
	}
}

func modelRatesDataSourceAttribute() dsschema.SingleNestedAttribute {
	computed := func(name string) dsschema.Float64Attribute {
		return dsschema.Float64Attribute{MarkdownDescription: rateDescriptions[name], Computed: true}
	}
	return dsschema.SingleNestedAttribute{
		MarkdownDescription: ratesDescription,
		Computed:            true,
		Attributes: map[string]dsschema.Attribute{
			"input":           computed("input"),
			"output":          computed("output"),
			"cache_read":      computed("cache_read"),
			"cache_write_5m":  computed("cache_write_5m"),
			"cache_write_1h":  computed("cache_write_1h"),
			"fast_multiplier": computed("fast_multiplier"),
			"us_multiplier":   computed("us_multiplier"),
			"tiers": dsschema.ListNestedAttribute{
				MarkdownDescription: rateDescriptions["tiers"],
				Computed:            true,
				NestedObject: dsschema.NestedAttributeObject{
					Attributes: map[string]dsschema.Attribute{
						"above_input_tokens": dsschema.Int64Attribute{MarkdownDescription: rateDescriptions["above_input_tokens"], Computed: true},
						"input":              computed("input"),
						"output":             computed("output"),
						"cache_read":         dsschema.Float64Attribute{MarkdownDescription: tierCacheDescription("cache_read"), Computed: true},
						"cache_write_5m":     dsschema.Float64Attribute{MarkdownDescription: tierCacheDescription("cache_write_5m"), Computed: true},
						"cache_write_1h":     dsschema.Float64Attribute{MarkdownDescription: tierCacheDescription("cache_write_1h"), Computed: true},
					},
				},
			},
		},
	}
}

func modelRatesFromObject(ctx context.Context, obj types.Object) (client.ModelRates, diag.Diagnostics) {
	var m modelRatesModel
	diags := obj.As(ctx, &m, basetypes.ObjectAsOptions{})
	if diags.HasError() {
		return client.ModelRates{}, diags
	}
	out := client.ModelRates{
		Input:          m.Input.ValueFloat64(),
		Output:         m.Output.ValueFloat64(),
		CacheRead:      m.CacheRead.ValueFloat64Pointer(),
		CacheWrite5m:   m.CacheWrite5m.ValueFloat64Pointer(),
		CacheWrite1h:   m.CacheWrite1h.ValueFloat64Pointer(),
		FastMultiplier: m.FastMultiplier.ValueFloat64Pointer(),
		UsMultiplier:   m.UsMultiplier.ValueFloat64Pointer(),
	}
	if !m.Tiers.IsNull() {
		var tiers []rateTierModel
		diags.Append(m.Tiers.ElementsAs(ctx, &tiers, false)...)
		ts := make([]client.ModelRateTier, 0, len(tiers))
		for _, t := range tiers {
			ts = append(ts, client.ModelRateTier{
				AboveInputTokens: t.AboveInputTokens.ValueInt64(),
				Input:            t.Input.ValueFloat64(),
				Output:           t.Output.ValueFloat64(),
				CacheRead:        t.CacheRead.ValueFloat64Pointer(),
				CacheWrite5m:     t.CacheWrite5m.ValueFloat64Pointer(),
				CacheWrite1h:     t.CacheWrite1h.ValueFloat64Pointer(),
			})
		}
		out.Tiers = &ts
	}
	return out, diags
}

func modelRatesObject(ctx context.Context, r client.ModelRates) (types.Object, diag.Diagnostics) {
	tierType := types.ObjectType{AttrTypes: rateTierAttrTypes}
	tiers := types.ListNull(tierType)
	var diags diag.Diagnostics
	if r.Tiers != nil && len(*r.Tiers) > 0 {
		ms := make([]rateTierModel, 0, len(*r.Tiers))
		for _, t := range *r.Tiers {
			ms = append(ms, rateTierModel{
				AboveInputTokens: types.Int64Value(t.AboveInputTokens),
				Input:            types.Float64Value(t.Input),
				Output:           types.Float64Value(t.Output),
				CacheRead:        types.Float64PointerValue(t.CacheRead),
				CacheWrite5m:     types.Float64PointerValue(t.CacheWrite5m),
				CacheWrite1h:     types.Float64PointerValue(t.CacheWrite1h),
			})
		}
		tiers, diags = types.ListValueFrom(ctx, tierType, ms)
	}
	obj, d := types.ObjectValueFrom(ctx, modelRatesAttrTypes, modelRatesModel{
		Input:          types.Float64Value(r.Input),
		Output:         types.Float64Value(r.Output),
		CacheRead:      types.Float64PointerValue(r.CacheRead),
		CacheWrite5m:   types.Float64PointerValue(r.CacheWrite5m),
		CacheWrite1h:   types.Float64PointerValue(r.CacheWrite1h),
		FastMultiplier: types.Float64PointerValue(r.FastMultiplier),
		UsMultiplier:   types.Float64PointerValue(r.UsMultiplier),
		Tiers:          tiers,
	})
	diags.Append(d...)
	return obj, diags
}

// sameInstant keeps the configured spelling of a timestamp when the API returns the same instant normalized.
func sameInstant(prior types.String, t time.Time) types.String {
	if p, err := time.Parse(time.RFC3339, prior.ValueString()); err == nil && p.Equal(t) {
		return prior
	}
	return timestamp(t)
}

type rfc3339Validator struct{}

func (rfc3339Validator) Description(context.Context) string {
	return "must be an RFC 3339 timestamp such as 2026-01-01T00:00:00Z"
}

func (v rfc3339Validator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v rfc3339Validator) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := time.Parse(time.RFC3339, req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid timestamp",
			fmt.Sprintf("%q %s.", req.ConfigValue.ValueString(), v.Description(ctx)))
	}
}

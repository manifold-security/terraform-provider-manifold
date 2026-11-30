package provider

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/manifold-security/terraform-provider-manifold/internal/client"
)

var (
	_ resource.ResourceWithConfigure   = &negotiatedRateResource{}
	_ resource.ResourceWithImportState = &negotiatedRateResource{}
)

type negotiatedRateResource struct {
	client *client.Manifold
}

type negotiatedRateModel struct {
	ID            types.String `tfsdk:"id"`
	Model         types.String `tfsdk:"model"`
	EffectiveFrom types.String `tfsdk:"effective_from"`
	Rates         types.Object `tfsdk:"rates"`
	Note          types.String `tfsdk:"note"`
	CreatedAt     types.String `tfsdk:"created_at"`
}

func NewNegotiatedRateResource() resource.Resource {
	return &negotiatedRateResource{}
}

func (r *negotiatedRateResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_negotiated_rate"
}

func (r *negotiatedRateResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}

	resp.Schema = schema.Schema{
		MarkdownDescription: "A price your organization negotiated for a model, in effect from `effective_from` until the model's next rate takes over. " +
			"Cost tracking prices each call at the rate for its model in effect when the call was made, and falls back to the list price for anything the rate leaves out. " +
			"A model holds at most one rate per `effective_from`.\n\n" +
			"Rates apply retroactively: an `effective_from` in the past, or deleting a rate, makes Manifold's daily usage reconcile reprice recently recorded calls. " +
			"The API has no `ETag`/`If-Match` on rates, so an update replaces whatever the rate holds at apply time, including edits made elsewhere since the last refresh.\n\n" +
			"Needs the `read:org` and `write:org` scopes and cost tracking enabled on the instance.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The rate's identifier, a server-assigned UUID.",
				Computed:            true,
				PlanModifiers:       keep,
			},
			"model": schema.StringAttribute{
				MarkdownDescription: "The model as agents report it, e.g. `example-model`. Matched exactly; see the `manifold_cost_models` data source for the names in use.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.LengthBetween(1, 256)},
			},
			"effective_from": schema.StringAttribute{
				MarkdownDescription: "RFC 3339 instant the rate applies from, e.g. `2026-01-01T00:00:00Z`. A past instant reprices calls already recorded.",
				Required:            true,
				Validators:          []validator.String{rfc3339Validator{}},
			},
			"rates": modelRatesResourceAttribute(),
			"note": schema.StringAttribute{
				MarkdownDescription: "Free text, e.g. the agreement the rate comes from. Defaults to empty.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				Validators:          []validator.String{stringvalidator.LengthAtMost(1024)},
			},
			"created_at": schema.StringAttribute{
				MarkdownDescription: "RFC 3339 creation timestamp.",
				Computed:            true,
				PlanModifiers:       keep,
			},
		},
	}
}

func (r *negotiatedRateResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Manifold)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("Expected *client.Manifold, got %T.", req.ProviderData))
		return
	}
	r.client = c
}

func (r *negotiatedRateResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan negotiatedRateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, diags := rateWrite(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.CreateNegotiatedRateWithResponse(ctx, body)
	if err == nil && out.JSON201 == nil {
		err = client.NewAPIError(out.StatusCode(), out.Body)
	}
	if err != nil {
		r.writeError(&resp.Diagnostics, "Unable to create negotiated rate", plan, err)
		return
	}
	setRateState(ctx, *out.JSON201, plan, &resp.State, &resp.Diagnostics)
}

func (r *negotiatedRateResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state negotiatedRateModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := uuid.Parse(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("id"), "Invalid negotiated rate id", err.Error())
		return
	}

	out, err := r.client.GetNegotiatedRateWithResponse(ctx, id)
	if err == nil && out.JSON200 == nil {
		err = client.NewAPIError(out.StatusCode(), out.Body)
	}
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to read negotiated rate", err)
		return
	}
	setRateState(ctx, *out.JSON200, state, &resp.State, &resp.Diagnostics)
}

func (r *negotiatedRateResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan negotiatedRateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, diags := rateWrite(ctx, plan)
	resp.Diagnostics.Append(diags...)
	id, err := uuid.Parse(plan.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("id"), "Invalid negotiated rate id", err.Error())
	}
	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.UpdateNegotiatedRateWithResponse(ctx, id, body)
	if err == nil && out.JSON200 == nil {
		err = client.NewAPIError(out.StatusCode(), out.Body)
	}
	if client.IsNotFound(err) {
		resp.Diagnostics.AddError("Negotiated rate no longer exists",
			fmt.Sprintf("Rate %s was deleted outside Terraform after the last refresh. Run plan again to recreate it.", id))
		return
	}
	if err != nil {
		r.writeError(&resp.Diagnostics, "Unable to update negotiated rate", plan, err)
		return
	}
	setRateState(ctx, *out.JSON200, plan, &resp.State, &resp.Diagnostics)
}

func (r *negotiatedRateResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state negotiatedRateModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := uuid.Parse(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("id"), "Invalid negotiated rate id", err.Error())
		return
	}

	out, err := r.client.DeleteNegotiatedRateWithResponse(ctx, id)
	if err == nil && out.StatusCode() != http.StatusNoContent {
		err = client.NewAPIError(out.StatusCode(), out.Body)
	}
	if client.IsNotFound(err) {
		return
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Unable to delete negotiated rate", err)
	}
}

func (r *negotiatedRateResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id, err := uuid.Parse(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import id", fmt.Sprintf("Expected a negotiated rate UUID, got %q.", req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id.String())...)
}

func (r *negotiatedRateResource) writeError(diags *diag.Diagnostics, summary string, plan negotiatedRateModel, err error) {
	if client.HasCode(err, client.CodeNegotiatedRateExists) {
		diags.AddError("Negotiated rate already exists",
			fmt.Sprintf("Model %q already has a rate taking effect at %s, and a model holds one rate per effective_from. Import that rate, or pick another effective_from.",
				plan.Model.ValueString(), plan.EffectiveFrom.ValueString()))
		return
	}
	addAPIError(diags, summary, err)
}

func rateWrite(ctx context.Context, m negotiatedRateModel) (client.NegotiatedRateWrite, diag.Diagnostics) {
	var diags diag.Diagnostics
	from, err := time.Parse(time.RFC3339, m.EffectiveFrom.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root("effective_from"), "Invalid timestamp", err.Error())
		return client.NegotiatedRateWrite{}, diags
	}
	rates, d := modelRatesFromObject(ctx, m.Rates)
	diags.Append(d...)
	return client.NegotiatedRateWrite{
		Model:         m.Model.ValueString(),
		EffectiveFrom: from,
		Rates:         rates,
		Note:          m.Note.ValueStringPointer(),
	}, diags
}

func setRateState(ctx context.Context, rate client.NegotiatedRate, prior negotiatedRateModel, state stateSetter, diags *diag.Diagnostics) {
	rates, d := modelRatesObject(ctx, rate.Rates)
	diags.Append(d...)
	if diags.HasError() {
		return
	}
	diags.Append(state.Set(ctx, &negotiatedRateModel{
		ID:            types.StringValue(rate.Id.String()),
		Model:         types.StringValue(rate.Model),
		EffectiveFrom: sameInstant(prior.EffectiveFrom, rate.EffectiveFrom),
		Rates:         rates,
		Note:          types.StringValue(rate.Note),
		CreatedAt:     timestamp(rate.CreatedAt),
	})...)
}

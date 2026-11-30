package provider

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

const rateType = "manifold_negotiated_rate"

func rateConfig(effectiveFrom string, rates map[string]any, note any) map[string]any {
	return map[string]any{
		"model":          "example-model",
		"effective_from": effectiveFrom,
		"rates":          rates,
		"note":           note,
	}
}

func rateID(t *testing.T, s resourceState) string {
	t.Helper()
	id, ok := attrOf(t, s.value, "id").(string)
	if !ok {
		t.Fatalf("id = %v, want a string", attrOf(t, s.value, "id"))
	}
	return id
}

func TestRateLifecycle(t *testing.T) {
	h := resourceHarness{newHarness(t), rateType}

	// The API normalizes to UTC; the configured offset is kept so the next plan is empty.
	config := rateConfig("2026-01-01T01:00:00+01:00", map[string]any{
		"input":  1.5,
		"output": 7.25,
		"tiers":  []map[string]any{{"above_input_tokens": int64(200000), "input": 3.0, "output": 11.0}},
	}, "Example agreement")
	state, diags := h.create(config)
	h.noErrors(diags)

	id := rateID(t, state)
	stored := h.api.rates[id]
	if stored == nil || stored.EffectiveFrom.Format("15:04Z07:00") != "00:00Z" {
		t.Fatalf("stored rate = %+v, want it effective from midnight UTC", stored)
	}
	if got := attrOf(t, state.value, "effective_from"); got != "2026-01-01T01:00:00+01:00" {
		t.Errorf("effective_from = %v, want the configured spelling", got)
	}
	if got := attrOf(t, state.value, "rates", "tiers", 0, "output"); got != 11.0 {
		t.Errorf("tier output = %v", got)
	}
	if got := attrOf(t, state.value, "rates", "cache_read"); got != nil {
		t.Errorf("cache_read = %v, want null when unset", got)
	}

	refreshed, diags := h.read(state)
	h.noErrors(diags)
	planned, _, resp := h.plan(refreshed, config)
	h.noErrors(resp.Diagnostics)
	if !planned.value.Equal(refreshed.value) {
		t.Errorf("plan = %s, want no change from %s", planned.value, refreshed.value)
	}

	// Dropping the note and tiers sends a full replacement with them cleared, under the same id.
	updated, diags := h.apply(refreshed, rateConfig("2026-02-01T00:00:00Z", map[string]any{"input": 1.0, "output": 5.0}, nil))
	h.noErrors(diags)
	if n := h.api.count("PUT /cost/rates/" + id); n != 1 {
		t.Fatalf("sent %d PUTs, want 1", n)
	}
	if n := h.api.count("POST /cost/rates"); n != 1 {
		t.Errorf("sent %d POSTs, want the update in place", n)
	}
	put := h.api.rateWrites[len(h.api.rateWrites)-1]
	if put["note"] != "" || put["model"] != "example-model" {
		t.Errorf("PUT body = %v, want every field with note cleared", put)
	}
	if rates, ok := put["rates"].(map[string]any); !ok || rates["tiers"] != nil {
		t.Errorf("PUT rates = %v, want tiers left out", rates)
	}
	if got := attrOf(t, updated.value, "id"); got != id {
		t.Errorf("id = %v, want %s", got, id)
	}
	if got := attrOf(t, updated.value, "note"); got != "" {
		t.Errorf("note = %v, want empty", got)
	}

	_, diags = h.apply(updated, nil)
	h.noErrors(diags)
	if _, ok := h.api.rates[id]; ok {
		t.Error("rate still exists after destroy")
	}
}

func TestRateCreateConflict(t *testing.T) {
	h := resourceHarness{newHarness(t), rateType}
	config := rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0}, nil)
	_, diags := h.create(config)
	h.noErrors(diags)

	_, diags = h.create(config)
	msg := errorText(diags)
	for _, want := range []string{"Negotiated rate already exists", `"example-model"`, "Import"} {
		if !strings.Contains(msg, want) {
			t.Errorf("errors = %q, want %q", msg, want)
		}
	}
}

func TestRateDeletedOutsideTerraform(t *testing.T) {
	h := resourceHarness{newHarness(t), rateType}
	state, diags := h.create(rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0}, nil))
	h.noErrors(diags)
	id := rateID(t, state)

	delete(h.api.rates, id)
	read, diags := h.read(state)
	h.noErrors(diags)
	if !read.value.IsNull() {
		t.Errorf("state = %s, want it removed", read.value)
	}

	// Destroying a rate that is already gone succeeds.
	_, diags = h.apply(state, nil)
	h.noErrors(diags)
}

func TestRateWithoutCostTracking(t *testing.T) {
	h := resourceHarness{newHarness(t), rateType}
	state, diags := h.create(rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0}, nil))
	h.noErrors(diags)

	// cost_tracking_disabled is a 404, but must not read as the rate being gone.
	h.api.noCost = true
	read, diags := h.read(state)
	if msg := errorText(diags); !strings.Contains(msg, "Cost tracking is not enabled") {
		t.Errorf("read errors = %q, want the cost tracking error", msg)
	}
	if read.value.IsNull() {
		t.Error("state removed, want it kept")
	}
	if _, diags = h.apply(state, nil); !strings.Contains(errorText(diags), "Cost tracking is not enabled") {
		t.Errorf("destroy errors = %q, want the cost tracking error", errorText(diags))
	}
	if _, diags = h.create(rateConfig("2026-03-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0}, nil)); !strings.Contains(errorText(diags), "Cost tracking is not enabled") {
		t.Errorf("create errors = %q, want the cost tracking error", errorText(diags))
	}
}

func TestRateRetries(t *testing.T) {
	h := resourceHarness{newHarness(t), rateType}
	h.api.failWith("POST /cost/rates", http.StatusServiceUnavailable)
	config := rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0}, nil)
	if _, diags := h.create(config); !strings.Contains(errorText(diags), "HTTP 503") {
		t.Fatalf("errors = %q, want the 503 surfaced, as a replayed create could duplicate", errorText(diags))
	}

	state, diags := h.create(config)
	h.noErrors(diags)
	id := rateID(t, state)
	h.api.failWith("PUT /cost/rates/"+id, http.StatusServiceUnavailable)
	_, diags = h.apply(state, rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 3.0}, nil))
	h.noErrors(diags)
	if n := h.api.count("PUT /cost/rates/" + id); n != 2 {
		t.Errorf("sent %d PUTs, want a retry, as a full replacement is safe to replay", n)
	}
}

func TestRateImport(t *testing.T) {
	h := resourceHarness{newHarness(t), rateType}
	created, diags := h.create(rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0, "us_multiplier": 1.2}, "Example"))
	h.noErrors(diags)
	id := rateID(t, created)

	imported, diags := h.importState(id)
	h.noErrors(diags)
	if !imported.value.Equal(created.value) {
		t.Errorf("imported = %s, want %s", imported.value, created.value)
	}

	if _, diags := h.importState("not-a-uuid"); !strings.Contains(errorText(diags), "Invalid import id") {
		t.Errorf("errors = %q, want an invalid id error", errorText(diags))
	}
	if read, diags := h.importState(uuid.NewString()); errorText(diags) != "" || !read.value.IsNull() {
		t.Errorf("import of a missing rate = %s %q, want it left for Terraform to reject", read.value, errorText(diags))
	}
}

func TestRateValidation(t *testing.T) {
	h := resourceHarness{newHarness(t), rateType}
	cases := map[string]struct {
		config map[string]any
		want   string
	}{
		"timestamp":  {rateConfig("2026-01-01", map[string]any{"input": 1.0, "output": 2.0}, nil), "Invalid timestamp"},
		"price":      {rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": -1.0, "output": 2.0}, nil), "between 0"},
		"multiplier": {rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0, "fast_multiplier": 0.5}, nil), "between 1"},
		"no tiers":   {rateConfig("2026-01-01T00:00:00Z", map[string]any{"input": 1.0, "output": 2.0, "tiers": []map[string]any{}}, nil), "at least 1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := h.schemas.ResourceSchemas[rateType]
			resp, err := h.srv.ValidateResourceConfig(t.Context(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName: rateType,
				Config:   h.dynamic(h.value(s, tc.config)),
			})
			if err != nil {
				t.Fatal(err)
			}
			if msg := errorText(resp.Diagnostics); !strings.Contains(msg, tc.want) {
				t.Errorf("errors = %q, want %q", msg, tc.want)
			}
		})
	}
	if n := len(h.api.rateWrites); n != 0 {
		t.Errorf("sent %d writes, want none", n)
	}
}

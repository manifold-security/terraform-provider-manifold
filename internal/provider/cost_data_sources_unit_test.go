package provider

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/manifold-security/terraform-provider-manifold/internal/client"
)

func TestBudgetPoliciesDataSource(t *testing.T) {
	h := newHarness(t)
	below := int64(2000)
	withLimit, without := uuid.New(), uuid.New()
	h.api.budgets = []client.BudgetPolicy{
		{
			PolicyId: withLimit,
			Title:    "Example budget",
			Action:   "block",
			Enabled:  true,
			Limit:    &client.BudgetLimit{Period: "month", Measure: "usd_cents", Unit: "usd", Value: 1000, Below: &below},
			People:   []client.BudgetPerson{{Email: "person@example.com"}},
		},
		{PolicyId: without, Title: "Example budget without a limit", Action: "alert", Enabled: true, People: []client.BudgetPerson{}},
	}

	state, diags := h.readData("manifold_budget_policies", nil)
	h.noErrors(diags)
	if got := attrOf(t, state, "policies", 0, "id"); got != withLimit.String() {
		t.Errorf("id = %v", got)
	}
	if got := attrOf(t, state, "policies", 0, "limit", "period"); got != "month" {
		t.Errorf("limit.period = %v", got)
	}
	if got := attrOf(t, state, "policies", 1, "limit"); got != nil {
		t.Errorf("limit = %v, want null for a policy that compares no usage", got)
	}
	if strings.Contains(state.String(), "person@example.com") {
		t.Error("state carries the people a policy fired on")
	}
}

func TestCostDataSourcesWithoutCostTracking(t *testing.T) {
	h := newHarness(t)
	h.api.noCost = true

	for name, config := range map[string]map[string]any{
		"manifold_budget_policies": nil,
		"manifold_cost_models":     nil,
		"manifold_list_price":      {"model": "example-model"},
	} {
		_, diags := h.readData(name, config)
		if msg := errorText(diags); !strings.Contains(msg, "Cost tracking is not enabled") {
			t.Errorf("%s errors = %q, want the cost tracking error", name, msg)
		}
	}
}

func TestListPriceDataSource(t *testing.T) {
	h := newHarness(t)
	cacheRead := 0.1
	h.api.listPrices["vendor/example-model"] = client.ListPrice{
		Model:         "vendor/example-model",
		MatchedModel:  "example-model",
		EffectiveFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Source:        "embedded",
		Rates:         client.ModelRates{Input: 2, Output: 8, CacheRead: &cacheRead},
	}

	state, diags := h.readData("manifold_list_price", map[string]any{"model": "vendor/example-model", "at": "2026-06-01T12:00:00+02:00"})
	h.noErrors(diags)
	if got := attrOf(t, state, "matched_model"); got != "example-model" {
		t.Errorf("matched_model = %v", got)
	}
	if got := attrOf(t, state, "rates", "cache_read"); got != 0.1 {
		t.Errorf("rates.cache_read = %v", got)
	}
	if got := attrOf(t, state, "rates", "tiers"); got != nil {
		t.Errorf("rates.tiers = %v, want null", got)
	}
	if got := h.api.lastQuery.Get("at"); got == "" {
		t.Error("at not sent")
	}

	_, diags = h.readData("manifold_list_price", map[string]any{"model": "unknown-model"})
	if msg := errorText(diags); !strings.Contains(msg, "No list price for model") {
		t.Errorf("errors = %q, want a no-list-price error", msg)
	}
}

func TestCostModelsDataSource(t *testing.T) {
	h := newHarness(t)
	rateID := uuid.New()
	for _, m := range []string{"example-a", "example-b", "example-c"} {
		h.api.costModels = append(h.api.costModels, client.CostModelUsage{Model: m, Vendor: "example", Basis: "unpriced"})
	}
	h.api.costModels[0].Basis = "negotiated"
	h.api.costModels[0].NegotiatedRateId = &rateID
	h.api.costModels[1].Basis = "list"
	h.api.costModels[1].ListPrice = &client.ListPrice{MatchedModel: "example-b-1"}

	state, diags := h.readData("manifold_cost_models", map[string]any{"query": "example", "from": "2026-01-01", "to": "2026-01-31"})
	h.noErrors(diags)
	if n := attrOf(t, state, "models"); n != 3 {
		t.Fatalf("got %v models, want every page", n)
	}
	if got := attrOf(t, state, "models", 0, "negotiated_rate_id"); got != rateID.String() {
		t.Errorf("negotiated_rate_id = %v", got)
	}
	if got := attrOf(t, state, "models", 1, "list_price_model"); got != "example-b-1" {
		t.Errorf("list_price_model = %v", got)
	}
	if got := attrOf(t, state, "models", 2, "negotiated_rate_id"); got != nil {
		t.Errorf("negotiated_rate_id = %v, want null", got)
	}
	q := h.api.lastQuery
	if q.Get("q") != "example" || q.Get("from") != "2026-01-01" || q.Get("to") != "2026-01-31" || q.Get("sort") != "model" || q.Get("sort_order") != "asc" {
		t.Errorf("query = %v", q)
	}
}

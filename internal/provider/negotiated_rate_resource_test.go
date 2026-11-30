package provider

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/manifold-security/terraform-provider-manifold/internal/client"
)

const rateAddr = "manifold_negotiated_rate.test"

// Fixtures use a made-up tf-acc- model and a far-future effective_from, so they never reprice real usage.
func rateAccConfig(model, effectiveFrom, rates, extra string) string {
	return fmt.Sprintf(`
resource "manifold_negotiated_rate" "test" {
  model          = %q
  effective_from = %q
  rates          = %s
  %s
}
`, model, effectiveFrom, rates, extra)
}

func TestAccNegotiatedRateResource_lifecycle(t *testing.T) {
	model := accPrefix + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	sameID := statecheck.CompareValue(compare.ValuesSame())
	var c *client.Manifold

	full := `{
    input           = 1.5
    output          = 7.5
    cache_read      = 0.15
    cache_write_5m  = 1.875
    fast_multiplier = 2
    tiers = [{
      above_input_tokens = 200000
      input              = 3
      output             = 11.25
    }]
  }`

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			c = mustAccClient(t)
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             func(s *terraform.State) error { return checkRatesDestroyed(t.Context(), c, s) },
		Steps: []resource.TestStep{
			{
				Config: rateAccConfig(model, "2099-01-01T00:00:00Z", `{ input = 1, output = 2 }`, ""),
				ConfigStateChecks: []statecheck.StateCheck{
					sameID.AddStateValue(rateAddr, tfjsonpath.New("id")),
					statecheck.ExpectKnownValue(rateAddr, tfjsonpath.New("note"), knownvalue.StringExact("")),
					statecheck.ExpectKnownValue(rateAddr, tfjsonpath.New("rates").AtMapKey("tiers"), knownvalue.Null()),
				},
			},
			{
				ResourceName:      rateAddr,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: rateAccConfig(model, "2099-02-01T01:00:00+01:00", full, `note = "Created by terraform-provider-manifold acceptance tests."`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(rateAddr, plancheck.ResourceActionUpdate)},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					sameID.AddStateValue(rateAddr, tfjsonpath.New("id")),
					statecheck.ExpectKnownValue(rateAddr, tfjsonpath.New("effective_from"), knownvalue.StringExact("2099-02-01T01:00:00+01:00")),
					statecheck.ExpectKnownValue(rateAddr, tfjsonpath.New("rates").AtMapKey("tiers").AtSliceIndex(0).AtMapKey("output"), knownvalue.Float64Exact(11.25)),
				},
			},
			{
				// Dropping optional prices and the note replaces the rate with them cleared.
				Config: rateAccConfig(model, "2099-02-01T00:00:00Z", `{ input = 1, output = 2 }`, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(rateAddr, plancheck.ResourceActionUpdate)},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					sameID.AddStateValue(rateAddr, tfjsonpath.New("id")),
					statecheck.ExpectKnownValue(rateAddr, tfjsonpath.New("note"), knownvalue.StringExact("")),
					statecheck.ExpectKnownValue(rateAddr, tfjsonpath.New("rates").AtMapKey("cache_read"), knownvalue.Null()),
				},
			},
			{
				PreConfig: func() { deleteRatesOutOfBand(t, c, model) },
				Config:    rateAccConfig(model, "2099-02-01T00:00:00Z", `{ input = 1, output = 2 }`, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(rateAddr, plancheck.ResourceActionCreate)},
				},
			},
		},
	})
}

func TestAccNegotiatedRateResource_conflict(t *testing.T) {
	model := accPrefix + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
	var c *client.Manifold
	config := fmt.Sprintf(`
resource "manifold_negotiated_rate" "first" {
  model          = %[1]q
  effective_from = "2099-01-01T00:00:00Z"
  rates          = { input = 1, output = 2 }
}

resource "manifold_negotiated_rate" "second" {
  model          = %[1]q
  effective_from = "2099-01-01T00:00:00Z"
  rates          = { input = 3, output = 4 }

  depends_on = [manifold_negotiated_rate.first]
}
`, model)

	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			testAccPreCheck(t)
			c = mustAccClient(t)
		},
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             func(s *terraform.State) error { return checkRatesDestroyed(t.Context(), c, s) },
		Steps: []resource.TestStep{
			{
				Config:      config,
				ExpectError: regexp.MustCompile(`Negotiated rate already exists`),
			},
		},
	})
}

func checkRatesDestroyed(ctx context.Context, c *client.Manifold, s *terraform.State) error {
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "manifold_negotiated_rate" {
			continue
		}
		id, err := uuid.Parse(rs.Primary.ID)
		if err != nil {
			return err
		}
		r, err := c.GetNegotiatedRateWithResponse(ctx, id)
		if err != nil {
			return err
		}
		if r.StatusCode() != 404 {
			return fmt.Errorf("negotiated rate %s still exists (HTTP %d)", id, r.StatusCode())
		}
	}
	return nil
}

func deleteRatesOutOfBand(t *testing.T, c *client.Manifold, model string) {
	t.Helper()
	if err := deleteRates(t.Context(), c, func(m string) bool { return m == model }); err != nil {
		t.Fatal(err)
	}
}

func deleteRates(ctx context.Context, c *client.Manifold, match func(model string) bool) error {
	r, err := c.ListNegotiatedRatesWithResponse(ctx, &client.ListNegotiatedRatesParams{})
	if err != nil {
		return err
	}
	if r.JSON200 == nil {
		return client.NewAPIError(r.StatusCode(), r.Body)
	}
	for _, rate := range r.JSON200.Data {
		if !match(rate.Model) {
			continue
		}
		d, err := c.DeleteNegotiatedRateWithResponse(ctx, rate.Id)
		if err != nil {
			return err
		}
		if s := d.StatusCode(); s != 204 && s != 404 {
			return fmt.Errorf("deleting rate %s: %w", rate.Id, client.NewAPIError(s, d.Body))
		}
	}
	return nil
}

func TestAccCostDataSources(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				// The tenant may hold no usage or budget policies, so these only check that each list reads.
				Config: `
data "manifold_budget_policies" "all" {}

data "manifold_cost_models" "all" {}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.manifold_budget_policies.all", tfjsonpath.New("policies"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue("data.manifold_cost_models.all", tfjsonpath.New("models"), knownvalue.NotNull()),
				},
			},
			{
				Config: `
data "manifold_list_price" "missing" {
  model = "tf-acc-no-such-model"
}
`,
				ExpectError: regexp.MustCompile(`No list price for model`),
			},
		},
	})
}

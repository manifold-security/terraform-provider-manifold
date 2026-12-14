# Prices are made up; use the ones from your own agreement.
resource "manifold_negotiated_rate" "example" {
  model          = "example-model"
  effective_from = "2027-01-01T00:00:00Z"
  note           = "Example agreement, 2027 renewal."

  rates = {
    input          = 2.5
    output         = 12
    cache_read     = 0.25
    cache_write_5m = 3

    tiers = [{
      above_input_tokens = 200000
      input              = 5
      output             = 18
    }]
  }
}

